# infra/backend/rds.tf
#
# RDS Postgres instance for CSRMFC AI - per-tenant data store accessed by the
# audit-logs, poam, and sprs Lambdas.
#
# IMPORTANT - this file brings an EXISTING RDS instance under Terraform
# management via `terraform import`, it does not create one from scratch. The
# RDS instance was created manually in the console (pre-H-4) and holds
# development data. Importing via Terraform fixes:
#   - CM-2  Baseline Configuration (IaC under version control)
#   - CM-3  Configuration Change Control (diffs reviewed in PRs)
#   - CM-6  Configuration Settings (parameter group pinned)
#   - CM-8  Information System Component Inventory (TF state = inventory)
#   - SI-2  Flaw Remediation (engine_version managed in code)
#   - SA-11 Developer Testing and Evaluation (plan previews drift)
#
# The import procedure is in RDS-IMPORT.md. DO NOT `terraform apply` this
# file before completing the import - a fresh apply would create a SECOND
# RDS instance alongside the existing one and both would carry the same
# db_name claim.
#
# ============================================================================
# DOD / FEDRAMP-HIGH / CMMC-L3 / DOD CC SRG IL4-5 LOGGING POSTURE
# ============================================================================
#
# This configuration targets the strictest regulatory floor across all three
# compliance regimes the CSRMFC AI platform is being built to:
#
# Retention (AU-11 + DoDI 8530.01):
#   - Online/queryable in CloudWatch Logs: 365 days (1 year)
#   - Total retention via S3 archive + Glacier Deep Archive: 5 years
#   - RDS automated backups: 35 days (AWS maximum) + manual snapshots for
#     anything longer (handled out-of-band by AWS Backup, defined separately)
#
# Content capture (AU-3 + AU-3(1) + AU-2(3)):
#   - pgaudit extension enabled with pgaudit.log = 'all' - captures every
#     SESSION-level event (connect, disconnect, DDL, DML, functions, misc,
#     read, write, role). This is how we satisfy AU-3(1) "full text of
#     commands" for FedRAMP High and AU-2(3) auditable-CUI-access for CMMC
#     L2/L3.
#   - log_connections + log_disconnections - session audit
#   - log_statement = 'ddl' at the engine level - baseline DDL audit even if
#     pgaudit is accidentally detached
#   - log_min_duration_statement = 1000 - flag long-running queries that
#     could indicate exfil attempts
#   - log_line_prefix encodes timestamp + user + database + application +
#     source IP + session ID for correlation with API Gateway + Cognito logs
#   - Enhanced Monitoring 60s interval - AU-12 continuous monitoring
#   - Performance Insights 2-year retention (prod) - AU-11 + CA-7
#
# Integrity + protection (AU-9):
#   - KMS encryption at rest (platform CMK)
#   - SSL/TLS enforced in-transit (rds.force_ssl = 1)
#   - Audit log table itself is append-only hash-chained (per-app logic in
#     backend-lambdas/_shared/hash_chain.py) - cross-reference with
#     migration 004_audit_log_hash_chain.sql
#   - CloudWatch log groups KMS-encrypted and separate from Lambda log
#     groups - reduces blast radius of a leaked IAM role

# ============================================================================
# DB SUBNET GROUP - all three private subnets for Multi-AZ failover
# ============================================================================

resource "aws_db_subnet_group" "main" {
  name        = "bis3-defense-rds-${var.environment}"
  description = "Private subnet group for CSRMFC AI RDS (${var.environment})"
  subnet_ids  = aws_subnet.private[*].id

  tags = {
    Name       = "bis3-defense-rds-${var.environment}"
    Purpose    = "rds-subnet-group"
    Compliance = "SC-7+SC-7.3"
  }
}

# ============================================================================
# SECURITY GROUP - ingress ONLY from Lambda SG on 5432
# ============================================================================

resource "aws_security_group" "rds" {
  name        = "bis3-defense-rds-sg-${var.environment}"
  description = "RDS Postgres SG - ingress from Lambda SG only"
  vpc_id      = aws_vpc.main.id

  tags = {
    Name       = "bis3-defense-rds-sg-${var.environment}"
    Purpose    = "rds-security-group"
    Compliance = "SC-7+AC-3"
  }
}

resource "aws_vpc_security_group_ingress_rule" "rds_from_lambda" {
  security_group_id = aws_security_group.rds.id

  description                  = "Postgres 5432 inbound from Lambda SG"
  from_port                    = 5432
  to_port                      = 5432
  ip_protocol                  = "tcp"
  referenced_security_group_id = aws_security_group.lambda.id

  tags = {
    Name = "rds-ingress-5432-from-lambda"
  }
}

resource "aws_vpc_security_group_egress_rule" "lambda_to_rds_5432" {
  security_group_id = aws_security_group.lambda.id

  description                  = "Postgres 5432 egress from Lambda to RDS SG"
  from_port                    = 5432
  to_port                      = 5432
  ip_protocol                  = "tcp"
  referenced_security_group_id = aws_security_group.rds.id

  tags = {
    Name = "lambda-egress-5432-to-rds"
  }
}

# ============================================================================
# PARAMETER GROUP - pgaudit + SSL enforcement + content-capture logging
# ============================================================================
#
# pgaudit must be in shared_preload_libraries and that only takes effect after
# a reboot. The import procedure in RDS-IMPORT.md walks through this: enable
# pgaudit in the console on the existing instance, reboot during the Sunday
# maintenance window, THEN import. Alternatively, accept a one-time controlled
# reboot after import when apply attaches this parameter group.

resource "aws_db_parameter_group" "main" {
  name        = "bis3-defense-rds-pg16-${var.environment}"
  family      = "postgres16"
  description = "CSRMFC AI Postgres 16 - pgaudit, SSL enforced, DoD AU-3(1) logging"

  # --- Enforce TLS on every connection - SC-8(1) ---
  parameter {
    name         = "rds.force_ssl"
    value        = "1"
    apply_method = "pending-reboot" # matches what RDS records; avoids perpetual apply_method drift
  }

  # --- pgaudit (AU-2(3), AU-3(1) - FedRAMP High content requirement) ---
  # Loads the pgaudit extension at startup. Apply method pending-reboot because
  # shared_preload_libraries can only change during process start.
  parameter {
    name         = "shared_preload_libraries"
    value        = "pgaudit,pg_stat_statements"
    apply_method = "pending-reboot"
  }

  # Which operations pgaudit logs at session level:
  #   READ  - SELECT / COPY FROM
  #   WRITE - INSERT / UPDATE / DELETE / COPY TO / TRUNCATE
  #   FUNCTION - Function calls (including DO blocks)
  #   ROLE  - GRANT / REVOKE / CREATE/ALTER/DROP ROLE
  #   DDL   - any DDL not in ROLE
  #   MISC  - all other commands (DISCARD, FETCH, CHECKPOINT, etc.)
  # 'all' is the FedRAMP-High-correct value. Volume impact is material on
  # the audit_log INSERT path; mitigated by subscription filter -> Firehose
  # -> S3 archive (see rds-log-archive.tf).
  parameter {
    name  = "pgaudit.log"
    value = "all"
  }

  # Log the actual parameter values bound to prepared statements. WARNING:
  # this logs every value - treat CloudWatch log groups as CUI containers.
  # Required for AU-3(1) content requirement.
  parameter {
    name  = "pgaudit.log_parameter"
    value = "1"
  }

  # Don't log pgaudit-generated catalog lookups themselves (noise).
  parameter {
    name  = "pgaudit.log_catalog"
    value = "0"
  }

  # NOTE: pgaudit.log_client was previously declared here but AWS RDS
  # Postgres 16 does not expose this parameter. Client-side audit record
  # routing isn't surfaced through the RDS parameter group API. The main
  # audit capture via pgaudit.log = 'all' above still writes to the
  # Postgres server log, which CloudWatch pulls. application_name is
  # still available via log_line_prefix's %a token above.

  # Prefix each pgaudit line with a stable marker so CloudWatch filters
  # can route it. We ship it as 'AUDIT' which is the default.
  parameter {
    name  = "pgaudit.log_statement_once"
    value = "1"
  }

  # --- Baseline engine logging - belt + suspenders in case pgaudit is ever
  #     accidentally detached (defense in depth). ---
  parameter {
    name  = "log_connections"
    value = "1"
  }
  parameter {
    name  = "log_disconnections"
    value = "1"
  }
  parameter {
    name  = "log_statement"
    value = "ddl"
  }
  parameter {
    name  = "log_min_duration_statement"
    value = "1000"
  }

  # Structured log line prefix - one place to correlate with API Gateway
  # access logs + Cognito CloudTrail. Fields: ISO-8601 UTC timestamp, user,
  # database, application, source IP (host), session ID, process ID.
  parameter {
    name  = "log_line_prefix"
    value = "%m:%r:%u@%d:[%p]:%l:%e:%s:%v:%x:%c:%q%a:"
  }

  # Keep the server timezone fixed so every timestamp downstream is UTC.
  parameter {
    name         = "timezone"
    value        = "UTC"
    apply_method = "pending-reboot" # matches what RDS records; avoids perpetual apply_method drift
  }

  # Standardize checkpoint logging for IR-4 - incident response wants
  # checkpoint/WAL timing in postmortems.
  parameter {
    name         = "log_checkpoints"
    value        = "1"
    apply_method = "pending-reboot" # matches what RDS records; avoids perpetual apply_method drift
  }

  # Lock waits > 1 second are worth investigating. AU-2.
  parameter {
    name  = "log_lock_waits"
    value = "1"
  }
  parameter {
    name  = "deadlock_timeout"
    value = "1000"
  }

  tags = {
    Name       = "bis3-defense-rds-pg16-${var.environment}"
    Compliance = "SC-8+SC-8.1+AU-2+AU-2.3+AU-3+AU-3.1"
  }

  lifecycle {
    create_before_destroy = true
  }
}

# ============================================================================
# ENHANCED MONITORING IAM ROLE - required for monitoring_interval > 0
# ============================================================================

resource "aws_iam_role" "rds_monitoring" {
  name        = "bis3-defense-rds-monitoring-${var.environment}"
  description = "Role assumed by RDS for Enhanced Monitoring metrics"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "monitoring.rds.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })

  tags = {
    Name       = "bis3-defense-rds-monitoring-${var.environment}"
    Compliance = "AU-12+SI-4"
  }
}

resource "aws_iam_role_policy_attachment" "rds_monitoring" {
  role       = aws_iam_role.rds_monitoring.name
  policy_arn = "arn:aws-us-gov:iam::aws:policy/service-role/AmazonRDSEnhancedMonitoringRole"
}

# ============================================================================
# CLOUDWATCH LOG GROUPS - AU-11 retention (1 year online) + KMS encryption
# ============================================================================
#
# RDS emits logs to CloudWatch when enabled_cloudwatch_logs_exports is set on
# the instance. AWS auto-creates these log groups with NO retention policy
# (indefinite) and NO KMS key. That's both a cost problem AND a compliance
# problem - pre-creating the groups here forces our policy on them before
# they ever receive data.
#
# Retention is 365 days (1-year online), after which the subscription filter
# below ships lines to S3 for the 5-year archive (DoDI 8530.01).

resource "aws_cloudwatch_log_group" "rds_postgresql" {
  name              = "/aws/rds/instance/csrmfc-${var.environment}/postgresql"
  retention_in_days = 365
  kms_key_id        = data.aws_kms_alias.platform.target_key_arn

  tags = {
    Name       = "rds-postgresql-${var.environment}"
    Purpose    = "rds-audit-log-online-tier"
    DataClass  = "cui"
    Compliance = "AU-11+SC-13+SC-28"
    Retention  = "365d-online+5y-archive"
  }
}

resource "aws_cloudwatch_log_group" "rds_upgrade" {
  name              = "/aws/rds/instance/csrmfc-${var.environment}/upgrade"
  retention_in_days = 365
  kms_key_id        = data.aws_kms_alias.platform.target_key_arn

  tags = {
    Name       = "rds-upgrade-${var.environment}"
    Purpose    = "rds-upgrade-events"
    Compliance = "AU-11+CM-3"
  }
}

# ============================================================================
# THE RDS INSTANCE
# ============================================================================

resource "aws_db_instance" "main" {
  identifier = "csrmfc-${var.environment}"

  # --- Engine ---
  engine                      = "postgres"
  engine_version              = local.env.rds_engine_version
  auto_minor_version_upgrade  = true
  allow_major_version_upgrade = false

  # --- Compute + storage ---
  instance_class        = local.env.rds_instance_class
  allocated_storage     = local.env.rds_allocated_storage
  max_allocated_storage = local.env.rds_max_allocated_storage
  storage_type          = "gp3"
  storage_encrypted     = true
  kms_key_id            = data.aws_kms_alias.platform.target_key_arn
  # gp3 requires allocated_storage >= 400 GB before iops/storage_throughput
  # can be explicitly set. Below 400 GB AWS applies baseline 3000 IOPS /
  # 125 MB/s automatically, which matches our target config for dev/staging.
  iops                  = local.env.rds_allocated_storage >= 400 ? local.env.rds_iops : null
  storage_throughput    = local.env.rds_allocated_storage >= 400 ? local.env.rds_storage_throughput : null

  # --- Credentials (AWS-managed master secret) ---
  # AWS writes the master password directly to Secrets Manager, encrypts it
  # with our platform CMK, and rotates it on the schedule it recommends.
  # The password never appears in Terraform state or any human-readable
  # location. IA-5.
  username                      = "csrmfc_admin"
  manage_master_user_password   = true
  master_user_secret_kms_key_id = data.aws_kms_alias.platform.target_key_arn

  # --- Database + port ---
  db_name = "csrmfc"
  port    = 5432

  # --- Network ---
  db_subnet_group_name   = aws_db_subnet_group.main.name
  vpc_security_group_ids = [aws_security_group.rds.id]
  publicly_accessible    = false
  multi_az               = local.env.rds_multi_az
  network_type           = "IPV4"

  # --- Backup - CP-9 ---
  backup_retention_period = local.env.rds_backup_retention
  backup_window           = "06:00-07:00"
  copy_tags_to_snapshot   = true
  skip_final_snapshot     = false
  final_snapshot_identifier = "bis3-defense-rds-${var.environment}-final-snapshot"
  delete_automated_backups  = false
  deletion_protection       = local.env.rds_deletion_protection

  # --- Maintenance ---
  maintenance_window = "sun:07:00-sun:08:00"
  apply_immediately  = var.environment != "prod"

  # --- Monitoring (AU-12 continuous monitoring) ---
  monitoring_interval = 60
  monitoring_role_arn = aws_iam_role.rds_monitoring.arn

  performance_insights_enabled          = true
  performance_insights_retention_period = local.env.rds_pi_retention
  performance_insights_kms_key_id       = data.aws_kms_alias.platform.target_key_arn

  # --- Logging (AU-2, AU-3, AU-11) ---
  # Pre-created log groups above own retention + KMS; this just enables export.
  enabled_cloudwatch_logs_exports = ["postgresql", "upgrade"]

  # --- Parameter group (owns pgaudit, SSL, log_statement, log_line_prefix) ---
  parameter_group_name = aws_db_parameter_group.main.name

  # --- IAM database auth (AC-3) ---
  iam_database_authentication_enabled = true

  tags = {
    Name       = "csrmfc-${var.environment}"
    Purpose    = "application-database"
    DataClass  = "cui"
    Compliance = "SC-28+SC-28.1+SC-8+CP-9+AU-2+AU-11"
  }

  lifecycle {
    prevent_destroy = true

    ignore_changes = [
      final_snapshot_identifier,
      username,
    ]
  }

  depends_on = [
    aws_iam_role_policy_attachment.rds_monitoring,
    aws_db_parameter_group.main,
    aws_db_subnet_group.main,
    aws_security_group.rds,
    aws_cloudwatch_log_group.rds_postgresql,
    aws_cloudwatch_log_group.rds_upgrade,
  ]
}

# ============================================================================
# SECRETS MANAGER RESOURCE POLICY - scope the AWS-managed master secret
# ============================================================================

resource "aws_secretsmanager_secret_policy" "rds_master" {
  secret_arn = aws_db_instance.main.master_user_secret[0].secret_arn

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AllowLambdaRolesReadMaster"
        Effect = "Allow"
        Principal = {
          AWS = [
            data.aws_iam_role.lambda_auth.arn,
            data.aws_iam_role.lambda_admin.arn,
          ]
        }
        Action = [
          "secretsmanager:GetSecretValue",
          "secretsmanager:DescribeSecret",
        ]
        # N-M-5: scope explicitly to this secret's ARN. Resource="*" inside
        # a resource-policy is already limited by the attachment point, but
        # explicit scoping defends against the policy being reattached to
        # a different (or wider) secret in a future refactor.
        Resource = aws_db_instance.main.master_user_secret[0].secret_arn
      },
    ]
  })
}
