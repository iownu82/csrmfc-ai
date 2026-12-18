# ============================================================================
# Phase A: one-shot database migration Lambda (bis3-defense-db-migrate)
# ============================================================================
#
# Applies backend-lambdas/_shared/migrations/*.sql to the RDS instance from
# INSIDE the VPC (there is no bastion and no SSM path to RDS), creates the
# app roles' SCRAM passwords from their Secrets Manager secrets, and tags
# each app secret DbRoleProvisioned/DbRoleProvisionedAt/DbRoleName (the
# rotation guard's precondition; see docs/operations/runbook.md).
#
# Invoked MANUALLY only (aws lambda invoke); no API route, no schedule, no
# event source. Holds the RDS master credential, so it should be removed
# after Phase A (see backend-lambdas/db-migrate/DEPLOY.md "Teardown").
#
# Package: built by backend-lambdas/db-migrate/build.sh into
# .terraform-build/db-migrate-pkg (handler + migrations + psycopg wheel for
# manylinux_2_28 aarch64). Run the build before plan/apply.
#
# Federal compliance:
#   AC-6    Least privilege - own role; master secret read-only, app secrets
#           read + DescribeSecret + TagResource only
#   CM-3    Configuration change control - checksummed schema_migrations
#   IA-5    Authenticator management - SCRAM verifiers, never plaintext
#   SC-7    Boundary protection - private subnets, no inbound path
#   AU-9    Protection of audit information - KMS log group, 365 days

locals {
  db_app_roles = ["audit_app", "poam_app", "sprs_app"]
}

data "aws_secretsmanager_secret" "db_app" {
  for_each = toset(local.db_app_roles)
  name     = "bis3-defense/${var.environment}/rds/${each.key}"
}

data "archive_file" "db_migrate" {
  type        = "zip"
  source_dir  = "${path.module}/.terraform-build/db-migrate-pkg"
  output_path = "${path.module}/.terraform-build/db-migrate.zip"
}

resource "aws_cloudwatch_log_group" "db_migrate" {
  name              = "/aws/lambda/bis3-defense-db-migrate"
  retention_in_days = 365
  kms_key_id        = data.aws_kms_alias.platform.target_key_arn
}

resource "aws_iam_role" "db_migrate" {
  name = "bis3-defense-db-migrate-${var.environment}"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "db_migrate" {
  # checkov:skip=CKV_AWS_290:ENI permissions are an unavoidable AWS requirement for VPC Lambdas. Same pattern on all our other in-VPC Lambda roles. Cannot be narrowed to specific resources per AWS limitation.
  # checkov:skip=CKV_AWS_355:ENI permissions are an unavoidable AWS requirement for VPC Lambdas. Same pattern on all our other in-VPC Lambda roles. Cannot be narrowed to specific resources per AWS limitation.
  name = "db-migrate"
  role = aws_iam_role.db_migrate.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "ReadMasterSecret"
        Effect   = "Allow"
        Action   = ["secretsmanager:GetSecretValue"]
        Resource = [aws_db_instance.main.master_user_secret[0].secret_arn]
      },
      {
        Sid    = "ReadAndTagAppSecrets"
        Effect = "Allow"
        Action = [
          "secretsmanager:GetSecretValue",
          "secretsmanager:DescribeSecret",
          "secretsmanager:TagResource",
        ]
        Resource = [for s in data.aws_secretsmanager_secret.db_app : s.arn]
      },
      {
        Sid      = "DecryptSecrets"
        Effect   = "Allow"
        Action   = ["kms:Decrypt"]
        Resource = [data.aws_kms_alias.platform.target_key_arn]
      },
      {
        Sid    = "VpcEni"
        Effect = "Allow"
        Action = [
          "ec2:CreateNetworkInterface",
          "ec2:DescribeNetworkInterfaces",
          "ec2:DeleteNetworkInterface",
          "ec2:AssignPrivateIpAddresses",
          "ec2:UnassignPrivateIpAddresses",
        ]
        Resource = ["*"]
      },
      {
        Sid      = "OwnLogsOnly"
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = ["${aws_cloudwatch_log_group.db_migrate.arn}:*"]
      },
      {
        Sid      = "XRay"
        Effect   = "Allow"
        Action   = ["xray:PutTraceSegments", "xray:PutTelemetryRecords"]
        Resource = ["*"]
      },
    ]
  })
}

resource "aws_lambda_function" "db_migrate" {
  # checkov:skip=CKV_AWS_116:One-shot manual-invoke Lambda deployed and destroyed in a single maintenance window. Synchronous aws lambda invoke returns errors directly to caller. DLQ only catches async failures, which this Lambda never makes.
  function_name = "bis3-defense-db-migrate"
  description   = "Phase A: apply schema migrations, set app-role SCRAM passwords, tag secrets"
  role          = aws_iam_role.db_migrate.arn

  filename         = data.archive_file.db_migrate.output_path
  source_code_hash = data.archive_file.db_migrate.output_base64sha256

  runtime       = "python3.12"
  architectures = ["arm64"]
  handler       = "handler.lambda_handler"
  memory_size   = 256
  timeout       = 300

  # Never more than one run at a time (the handler also takes an advisory lock).
  reserved_concurrent_executions = 1

  vpc_config {
    subnet_ids         = aws_subnet.private[*].id
    security_group_ids = [aws_security_group.lambda.id]
  }

  environment {
    variables = {
      DB_HOST                  = aws_db_instance.main.address
      DB_PORT                  = tostring(aws_db_instance.main.port)
      DB_NAME                  = aws_db_instance.main.db_name
      MASTER_SECRET_ARN        = aws_db_instance.main.master_user_secret[0].secret_arn
      APP_SECRET_ARNS          = jsonencode({ for r, s in data.aws_secretsmanager_secret.db_app : r => s.arn })
      SECRETS_MANAGER_ENDPOINT = "https://secretsmanager-fips.${data.aws_region.current.name}.amazonaws.com"
      LOG_LEVEL                = "INFO"
    }
  }

  tracing_config {
    mode = "Active"
  }

  depends_on = [aws_cloudwatch_log_group.db_migrate, aws_iam_role_policy.db_migrate]

  tags = {
    Component  = "db-migrate"
    Compliance = "CM-3 IA-5 AC-6"
  }
}

output "db_migrate_function_name" {
  value       = aws_lambda_function.db_migrate.function_name
  description = "Invoke manually for Phase A (see backend-lambdas/db-migrate/DEPLOY.md)"
}
