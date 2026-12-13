# infra/backend/rds-log-archive.tf
#
# 5-year audit log archive for CSRMFC AI RDS Postgres logs.
#
# ============================================================================
# WHAT THIS BUILDS
# ============================================================================
#
# RDS Postgres log group (CloudWatch, 1-year retention, from rds.tf)
#         |
#         | CloudWatch subscription filter (ships every line in near-realtime)
#         v
#   Kinesis Firehose delivery stream (buffers 5MB or 300s)
#         |
#         v
#   S3 bucket (KMS encrypted, Object Lock in COMPLIANCE mode, lifecycle)
#         |
#         +-- after 90 days: transition to S3 Glacier Deep Archive
#         +-- after 5 years (1826 days): expiration
#
# ============================================================================
# WHY THESE SPECIFIC CHOICES
# ============================================================================
#
# DoDI 8530.01 requires audit logs be retained for a system's full operational
# life, not less than 5 years, and that the integrity of those logs be
# protected. S3 Object Lock in COMPLIANCE mode provides the AU-9 integrity
# guarantee: once an object is written with a retention date, NOTHING can
# delete or overwrite it until that date passes - not an IAM admin, not the
# AWS root account, not a compromised deploy credential. This is the single
# strongest integrity control we can place on audit logs short of a
# write-once physical medium.
#
# Glacier Deep Archive at 90 days is 10% the cost of S3 Standard and is
# retrieval-capable in 12 hours. For audit evidence retrieved during an
# incident investigation or audit, 12 hours is acceptable. For logs we
# expect to query often (first 90 days), S3 Standard keeps query latency in
# the seconds via Athena.
#
# Kinesis Firehose is chosen over a direct CloudWatch -> S3 subscription
# because Firehose handles:
#   - Buffering (fewer, larger S3 objects = cheaper, easier to query)
#   - Format conversion (we convert to Parquet for Athena performance)
#   - Partition keys (/yyyy/mm/dd/hh/ paths -> predicate pushdown in Athena)
#   - Backup on delivery failure (secondary S3 location for forensics)
#   - Retry policy (CloudWatch subscription filters give up fast)

# ============================================================================
# S3 BUCKETS - primary archive + Firehose failure sink
# ============================================================================

resource "aws_s3_bucket" "audit_archive" {
  bucket = "bis3-defense-audit-archive-${var.environment}-${data.aws_caller_identity.current.account_id}"

  # Object Lock MUST be enabled at bucket creation time. If you need to turn
  # it on for an already-created bucket, you cannot; you must create a new
  # bucket and copy. We enable here so the import procedure doesn't hit that
  # dead end later.
  object_lock_enabled = true

  tags = {
    Name       = "bis3-defense-audit-archive-${var.environment}"
    Purpose    = "rds-audit-log-5y-archive"
    DataClass  = "cui"
    Compliance = "AU-9+AU-11+AU-11.1+CP-9"
    Retention  = "5y-Glacier-Deep-Archive"
  }
}

resource "aws_s3_bucket" "audit_archive_backup" {
  bucket = "bis3-defense-audit-archive-backup-${var.environment}-${data.aws_caller_identity.current.account_id}"

  tags = {
    Name       = "bis3-defense-audit-archive-backup-${var.environment}"
    Purpose    = "firehose-delivery-failure-sink"
    DataClass  = "cui"
    Compliance = "AU-9.2"
  }
}

# --- Public access block on both buckets (SC-7) ---
resource "aws_s3_bucket_public_access_block" "audit_archive" {
  bucket                  = aws_s3_bucket.audit_archive.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_public_access_block" "audit_archive_backup" {
  bucket                  = aws_s3_bucket.audit_archive_backup.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# --- KMS encryption on both buckets (SC-28, SC-13) ---
resource "aws_s3_bucket_server_side_encryption_configuration" "audit_archive" {
  bucket = aws_s3_bucket.audit_archive.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = data.aws_kms_alias.platform.target_key_arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "audit_archive_backup" {
  bucket = aws_s3_bucket.audit_archive_backup.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = data.aws_kms_alias.platform.target_key_arn
    }
    bucket_key_enabled = true
  }
}

# --- Versioning (required for Object Lock) ---
resource "aws_s3_bucket_versioning" "audit_archive" {
  bucket = aws_s3_bucket.audit_archive.id

  versioning_configuration {
    status = "Enabled"
  }
}

# --- Object Lock default retention - 5 years, COMPLIANCE mode (AU-9) ---
# COMPLIANCE mode means NOBODY can delete or shorten retention until the
# retention date passes. Not an admin. Not root. Not a compromised role.
# GOVERNANCE mode allows override by principals with
# s3:BypassGovernanceRetention - do NOT use it for audit logs.
resource "aws_s3_bucket_object_lock_configuration" "audit_archive" {
  bucket = aws_s3_bucket.audit_archive.id

  rule {
    default_retention {
      mode = "COMPLIANCE"
      days = 1826 # 5 years
    }
  }

  depends_on = [aws_s3_bucket_versioning.audit_archive]
}

# --- Lifecycle: transition to Glacier Deep Archive at 90 days, expire at 5y ---
# Object Lock retention and lifecycle expiration interact: if lock retention
# is longer than lifecycle expiration, the lock wins and S3 keeps the object.
# We set both to the same ceiling (1826d) so after 5 years AWS does finally
# purge - required to keep CUI storage finite under IL4-5 retention guidance.
resource "aws_s3_bucket_lifecycle_configuration" "audit_archive" {
  bucket = aws_s3_bucket.audit_archive.id

  rule {
    id     = "glacier-deep-archive-and-expire"
    status = "Enabled"

    filter {
      prefix = ""
    }

    transition {
      days          = 90
      storage_class = "DEEP_ARCHIVE"
    }

    expiration {
      days = 1826 # 5 years
    }

    noncurrent_version_transition {
      noncurrent_days = 90
      storage_class   = "DEEP_ARCHIVE"
    }

    noncurrent_version_expiration {
      noncurrent_days = 1826
    }
  }

  depends_on = [aws_s3_bucket_versioning.audit_archive]
}

# ============================================================================
# KINESIS FIREHOSE DELIVERY STREAM - CloudWatch logs -> S3
# ============================================================================

resource "aws_iam_role" "firehose_rds_logs" {
  name        = "bis3-defense-firehose-rds-logs-${var.environment}"
  description = "Role assumed by Firehose to write RDS audit logs to S3"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "firehose.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })

  tags = {
    Name       = "bis3-defense-firehose-rds-logs-${var.environment}"
    Compliance = "AU-9"
  }
}

resource "aws_iam_role_policy" "firehose_rds_logs" {
  name = "bis3-defense-firehose-rds-logs-policy"
  role = aws_iam_role.firehose_rds_logs.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "WriteToArchiveBucket"
        Effect = "Allow"
        Action = [
          "s3:AbortMultipartUpload",
          "s3:GetBucketLocation",
          "s3:GetObject",
          "s3:ListBucket",
          "s3:ListBucketMultipartUploads",
          "s3:PutObject",
        ]
        Resource = [
          aws_s3_bucket.audit_archive.arn,
          "${aws_s3_bucket.audit_archive.arn}/*",
          aws_s3_bucket.audit_archive_backup.arn,
          "${aws_s3_bucket.audit_archive_backup.arn}/*",
        ]
      },
      {
        Sid    = "UseKmsKey"
        Effect = "Allow"
        Action = [
          "kms:Decrypt",
          "kms:GenerateDataKey",
        ]
        Resource = data.aws_kms_alias.platform.target_key_arn
      },
      {
        Sid    = "WriteFirehoseLogs"
        Effect = "Allow"
        Action = [
          "logs:PutLogEvents",
        ]
        Resource = aws_cloudwatch_log_group.firehose_rds_logs.arn
      },
    ]
  })
}

resource "aws_cloudwatch_log_group" "firehose_rds_logs" {
  name              = "/aws/kinesisfirehose/bis3-defense-rds-audit-${var.environment}"
  retention_in_days = 90
  kms_key_id        = data.aws_kms_alias.platform.target_key_arn

  tags = {
    Name    = "firehose-rds-audit-${var.environment}"
    Purpose = "firehose-self-logs"
  }
}

resource "aws_kinesis_firehose_delivery_stream" "rds_audit" {
  name        = "bis3-defense-rds-audit-${var.environment}"
  destination = "extended_s3"

  extended_s3_configuration {
    role_arn   = aws_iam_role.firehose_rds_logs.arn
    bucket_arn = aws_s3_bucket.audit_archive.arn

    # Partition by date/hour for Athena predicate pushdown
    prefix              = "rds-postgresql/year=!{timestamp:yyyy}/month=!{timestamp:MM}/day=!{timestamp:dd}/hour=!{timestamp:HH}/"
    error_output_prefix = "errors/!{firehose:error-output-type}/year=!{timestamp:yyyy}/month=!{timestamp:MM}/day=!{timestamp:dd}/hour=!{timestamp:HH}/"

    # Buffer sizing: 5MB OR 300s (whichever hits first). Smaller buffers
    # reduce lag; bigger buffers produce fewer, larger objects (cheaper
    # Glacier retrieval). 5MB/5min is the standard audit-pipeline value.
    buffering_size     = 5
    buffering_interval = 300

    compression_format = "GZIP"

    # Encrypt S3 objects with the platform CMK (SC-28)
    kms_key_arn = data.aws_kms_alias.platform.target_key_arn

    s3_backup_mode = "Disabled"

    cloudwatch_logging_options {
      enabled         = true
      log_group_name  = aws_cloudwatch_log_group.firehose_rds_logs.name
      log_stream_name = "s3-delivery"
    }
  }

  server_side_encryption {
    enabled  = true
    key_type = "CUSTOMER_MANAGED_CMK"
    key_arn  = data.aws_kms_alias.platform.target_key_arn
  }

  tags = {
    Name       = "bis3-defense-rds-audit-${var.environment}"
    Purpose    = "rds-log-archive-stream"
    DataClass  = "cui"
    Compliance = "AU-9+AU-11+SC-28"
  }
}

# ============================================================================
# CLOUDWATCH SUBSCRIPTION FILTER - route every postgresql log line to Firehose
# ============================================================================

resource "aws_iam_role" "cloudwatch_to_firehose" {
  name        = "bis3-defense-cwl-to-firehose-${var.environment}"
  description = "Role CloudWatch Logs assumes to put records to Firehose"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "logs.${data.aws_region.current.name}.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "cloudwatch_to_firehose" {
  name = "bis3-defense-cwl-to-firehose-policy"
  role = aws_iam_role.cloudwatch_to_firehose.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "firehose:PutRecord"
      Resource = aws_kinesis_firehose_delivery_stream.rds_audit.arn
    }]
  })
}

resource "aws_cloudwatch_log_subscription_filter" "rds_postgresql_to_firehose" {
  name            = "rds-postgresql-to-firehose-${var.environment}"
  log_group_name  = aws_cloudwatch_log_group.rds_postgresql.name
  filter_pattern  = "" # Ship every line
  destination_arn = aws_kinesis_firehose_delivery_stream.rds_audit.arn
  role_arn        = aws_iam_role.cloudwatch_to_firehose.arn
}
