# infra/backend/flow-logs.tf
#
# VPC Flow Logs for the BIS3 Defense Lambda VPC.
#
# ============================================================================
# WHAT THIS BUILDS
# ============================================================================
#
# aws_vpc.main (Lambdas run here)
#      |
#      | Flow logs emitted every 60s
#      v
# CloudWatch Log Group (KMS, 365d retention - 1-year online tier)
#      |
#      | CloudWatch subscription filter (every line)
#      v
# Kinesis Firehose delivery stream (5MB / 300s buffer, GZIP)
#      |
#      v
# S3 bucket (SHARED with RDS audit archive - vpc-flow-logs/ prefix,
#           Object Lock COMPLIANCE, lifecycle to Glacier Deep Archive at 90d,
#           5-year retention per DoDI 8530.01)
#
# ============================================================================
# WHY THESE CHOICES
# ============================================================================
#
# traffic_type = "ALL" - logs both ACCEPT and REJECT. REJECT lines are the
# "someone tried to reach X and we said no" signal that detects reconnaissance
# and lateral-movement attempts. ACCEPT lines prove exactly where egress
# traffic went (critical for exfil investigations).
#
# max_aggregation_interval = 60 - 60s buckets produce sub-minute detection
# latency. The default (600s) is too coarse for IR work.
#
# Custom log_format - includes all 20 standard v5 fields PLUS pkt-srcaddr
# and pkt-dstaddr so we see the ORIGINAL IPs inside NAT'd traffic (not just
# the NAT gateway's public IP). Critical for tracing egress through the
# NAT gateway back to the Lambda ENI that initiated it.
#
# Shared S3 bucket (aws_s3_bucket.audit_archive from rds-log-archive.tf) -
# reuses the existing Object Lock + lifecycle policy without introducing
# bucket-sprawl. The vpc-flow-logs/ prefix cleanly separates the data for
# Athena queries. Both streams enjoy the same AU-9 integrity guarantees.
#
# ============================================================================
# FEDERAL COMPLIANCE
# ============================================================================
#   AU-12       Audit Record Generation (every ENI logs every flow)
#   AU-12(1)    System-wide Time Correlation (timestamps on every record)
#   AU-11       Audit Record Retention (1y online + 5y archive)
#   AU-9        Protection of Audit Information (Object Lock COMPLIANCE)
#   SI-4        Information System Monitoring (continuous flow observation)
#   SI-4(2)     Automated Tools for Real-Time Analysis (CloudWatch -> GuardDuty)
#   SI-4(4)     Inbound and Outbound Communications Traffic
#   SC-7(9)     Restrict Threatening Outgoing Communications Traffic
#   AC-4(26)    Audit Filtering Actions
#   CMMC L2     AU.L2-3.3.1, AU.L2-3.3.2, SI.L2-3.14.6
#   FedRAMP High RA-5 companion + CA-7 continuous monitoring

# ============================================================================
# CLOUDWATCH LOG GROUP - 1-year online tier
# ============================================================================

resource "aws_cloudwatch_log_group" "vpc_flow_logs" {
  name              = "/aws/vpc-flow-logs/bis3-defense-${var.environment}"
  retention_in_days = 365
  kms_key_id        = data.aws_kms_alias.platform.target_key_arn

  tags = {
    Name       = "vpc-flow-logs-${var.environment}"
    Purpose    = "vpc-flow-online-tier"
    Compliance = "AU-11+AU-12+SC-13+SC-28"
    Retention  = "365d-online+5y-archive"
  }
}

# ============================================================================
# IAM ROLE - VPC Flow Logs service -> CloudWatch
# ============================================================================

resource "aws_iam_role" "vpc_flow_logs" {
  name        = "bis3-defense-vpc-flow-logs-${var.environment}"
  description = "Role assumed by VPC Flow Logs service to write to CloudWatch"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "vpc-flow-logs.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })

  tags = {
    Name       = "bis3-defense-vpc-flow-logs-${var.environment}"
    Compliance = "AU-12+AC-6"
  }
}

resource "aws_iam_role_policy" "vpc_flow_logs" {
  name = "bis3-defense-vpc-flow-logs-policy"
  role = aws_iam_role.vpc_flow_logs.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "WriteFlowLogs"
        Effect = "Allow"
        Action = [
          "logs:CreateLogStream",
          "logs:PutLogEvents",
          "logs:DescribeLogGroups",
          "logs:DescribeLogStreams",
        ]
        # Scoped to THIS log group only (least privilege, AC-6).
        Resource = [
          aws_cloudwatch_log_group.vpc_flow_logs.arn,
          "${aws_cloudwatch_log_group.vpc_flow_logs.arn}:*",
        ]
      },
    ]
  })
}

# ============================================================================
# THE FLOW LOG ITSELF
# ============================================================================

resource "aws_flow_log" "vpc" {
  # Attached to the whole VPC - captures every ENI in every subnet.
  vpc_id = aws_vpc.main.id

  # Both ACCEPT and REJECT (recon + exfil both leave records).
  traffic_type = "ALL"

  # 60s buckets for sub-minute detection latency. Default is 600s (10 min)
  # which is too coarse for IR work.
  max_aggregation_interval = 60

  log_destination_type = "cloud-watch-logs"
  log_destination      = aws_cloudwatch_log_group.vpc_flow_logs.arn
  iam_role_arn         = aws_iam_role.vpc_flow_logs.arn

  # v5 custom format - all 20 standard fields + original pre-NAT src/dst
  # addresses. pkt-srcaddr and pkt-dstaddr are critical for tracing egress
  # through the NAT gateway back to the Lambda ENI that initiated it.
  #
  # The $${...} escaping is Terraform's way of passing literal ${...} to
  # the VPC Flow Logs service (which does its own templating).
  log_format = join(" ", [
    "$${version}",
    "$${account-id}",
    "$${interface-id}",
    "$${srcaddr}",
    "$${dstaddr}",
    "$${srcport}",
    "$${dstport}",
    "$${protocol}",
    "$${packets}",
    "$${bytes}",
    "$${start}",
    "$${end}",
    "$${action}",
    "$${log-status}",
    "$${vpc-id}",
    "$${subnet-id}",
    "$${instance-id}",
    "$${tcp-flags}",
    "$${type}",
    "$${pkt-srcaddr}",
    "$${pkt-dstaddr}",
    "$${region}",
    "$${az-id}",
    "$${sublocation-type}",
    "$${sublocation-id}",
    "$${pkt-src-aws-service}",
    "$${pkt-dst-aws-service}",
    "$${flow-direction}",
    "$${traffic-path}",
  ])

  tags = {
    Name       = "bis3-defense-vpc-flow-log-${var.environment}"
    Purpose    = "vpc-network-audit"
    Compliance = "AU-12+SI-4+SI-4.4+SC-7.9+AC-4.26"
  }
}

# ============================================================================
# FIREHOSE DELIVERY STREAM - ship flow logs to the shared S3 archive
# ============================================================================
#
# Reuses the audit_archive bucket defined in rds-log-archive.tf, with a
# vpc-flow-logs/ prefix to separate from rds-postgresql/ records. Object
# Lock COMPLIANCE + Glacier Deep Archive lifecycle both apply.

resource "aws_iam_role" "firehose_vpc_logs" {
  name        = "bis3-defense-firehose-vpc-logs-${var.environment}"
  description = "Role assumed by Firehose to write VPC flow logs to S3"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "firehose.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })

  tags = {
    Name       = "bis3-defense-firehose-vpc-logs-${var.environment}"
    Compliance = "AU-9"
  }
}

resource "aws_iam_role_policy" "firehose_vpc_logs" {
  name = "bis3-defense-firehose-vpc-logs-policy"
  role = aws_iam_role.firehose_vpc_logs.id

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
        Sid      = "WriteFirehoseLogs"
        Effect   = "Allow"
        Action   = ["logs:PutLogEvents"]
        Resource = aws_cloudwatch_log_group.firehose_vpc_logs.arn
      },
    ]
  })
}

resource "aws_cloudwatch_log_group" "firehose_vpc_logs" {
  name              = "/aws/kinesisfirehose/bis3-defense-vpc-flow-${var.environment}"
  retention_in_days = 90
  kms_key_id        = data.aws_kms_alias.platform.target_key_arn

  tags = {
    Name    = "firehose-vpc-flow-${var.environment}"
    Purpose = "firehose-self-logs"
  }
}

resource "aws_kinesis_firehose_delivery_stream" "vpc_flow" {
  name        = "bis3-defense-vpc-flow-${var.environment}"
  destination = "extended_s3"

  extended_s3_configuration {
    role_arn   = aws_iam_role.firehose_vpc_logs.arn
    bucket_arn = aws_s3_bucket.audit_archive.arn

    # Partition by date/hour for Athena predicate pushdown. Shared bucket
    # with RDS logs - the top-level prefix keeps the streams separable.
    prefix              = "vpc-flow-logs/year=!{timestamp:yyyy}/month=!{timestamp:MM}/day=!{timestamp:dd}/hour=!{timestamp:HH}/"
    error_output_prefix = "errors/vpc-flow/!{firehose:error-output-type}/year=!{timestamp:yyyy}/month=!{timestamp:MM}/day=!{timestamp:dd}/hour=!{timestamp:HH}/"

    # 5MB / 5min buffer - same as RDS stream for operational consistency.
    buffering_size     = 5
    buffering_interval = 300

    compression_format = "GZIP"
    kms_key_arn        = data.aws_kms_alias.platform.target_key_arn

    s3_backup_mode = "Disabled"

    cloudwatch_logging_options {
      enabled         = true
      log_group_name  = aws_cloudwatch_log_group.firehose_vpc_logs.name
      log_stream_name = "s3-delivery"
    }
  }

  server_side_encryption {
    enabled  = true
    key_type = "CUSTOMER_MANAGED_CMK"
    key_arn  = data.aws_kms_alias.platform.target_key_arn
  }

  tags = {
    Name       = "bis3-defense-vpc-flow-${var.environment}"
    Purpose    = "vpc-flow-archive-stream"
    Compliance = "AU-9+AU-11+SC-28"
  }
}

# ============================================================================
# CLOUDWATCH SUBSCRIPTION FILTER - CloudWatch -> Firehose -> S3
# ============================================================================

resource "aws_iam_role" "cloudwatch_vpc_to_firehose" {
  name        = "bis3-defense-cwl-vpc-to-firehose-${var.environment}"
  description = "Role CloudWatch Logs assumes to PutRecord into Firehose"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "logs.${data.aws_region.current.name}.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "cloudwatch_vpc_to_firehose" {
  name = "bis3-defense-cwl-vpc-to-firehose-policy"
  role = aws_iam_role.cloudwatch_vpc_to_firehose.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "firehose:PutRecord"
      Resource = aws_kinesis_firehose_delivery_stream.vpc_flow.arn
    }]
  })
}

resource "aws_cloudwatch_log_subscription_filter" "vpc_flow_to_firehose" {
  name            = "vpc-flow-to-firehose-${var.environment}"
  log_group_name  = aws_cloudwatch_log_group.vpc_flow_logs.name
  filter_pattern  = "" # Ship every line
  destination_arn = aws_kinesis_firehose_delivery_stream.vpc_flow.arn
  role_arn        = aws_iam_role.cloudwatch_vpc_to_firehose.arn
}

# ============================================================================
# OUTPUTS
# ============================================================================

output "vpc_flow_logs_log_group_name" {
  description = "CloudWatch log group receiving VPC flow logs (1-year retention)"
  value       = aws_cloudwatch_log_group.vpc_flow_logs.name
}

output "vpc_flow_logs_log_group_arn" {
  description = "ARN of the VPC flow logs CloudWatch log group"
  value       = aws_cloudwatch_log_group.vpc_flow_logs.arn
}

output "vpc_flow_log_id" {
  description = "ID of the VPC Flow Log resource"
  value       = aws_flow_log.vpc.id
}

output "vpc_flow_firehose_stream_name" {
  description = "Kinesis Firehose stream shipping VPC flow logs to the shared S3 archive"
  value       = aws_kinesis_firehose_delivery_stream.vpc_flow.name
}
