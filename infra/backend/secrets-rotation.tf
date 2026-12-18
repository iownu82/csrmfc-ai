# infra/backend/secrets-rotation.tf
#
# Automatic 30-day rotation for the three per-Lambda RDS app secrets:
#   bis3-defense/<env>/rds/{audit_app,poam_app,sprs_app}
#
# - Single-user strategy (each role changes its own password). Multi-user
#   would log in as a *_clone role and fail db.py's EXPECTED_DB_ROLE check.
# - The RDS master secret (rds!db-...) is OUT OF SCOPE: it is RDS-managed and
#   already rotated by RDS every 7 days; a custom rotation Lambda cannot be
#   attached to it.
# - One rotation Lambda serves all three secrets (same DB, same strategy),
#   deployed from the AWS-published Serverless Application Repository app,
#   pinned to an exact version.
# - rotate_immediately = false: the first rotation fires on the 30-day
#   schedule, not at apply time.
#
# PREREQUISITE (Dec 20, before apply): each secret's JSON must contain
# engine/host/port/dbname in addition to username/password; the rotation
# function refuses secrets without them. See scripts/deploy/02-create-secrets.sh.
# App-side: backend-lambdas/_shared/db.py re-fetches the secret and retries
# once on a login failure (log markers DB_AUTH_RETRY*), so warm Lambdas
# survive a rotation.
#
# Federal compliance:
#   IA-5  Authenticator Management             - 30-day automatic rotation
#   SC-28 Protection of Information at Rest    - secrets + logs on platform CMK
#   AC-6  Least Privilege                      - rotation role scoped to 3 secrets
#   SC-13 Cryptographic Protection             - FIPS Secrets Manager endpoint
#   SC-7  Boundary Protection                  - Lambda in private subnets

locals {
  rotation_function_name = "bis3-defense-db-secret-rotation-${var.environment}"
  rotation_db_roles      = toset(["audit_app", "poam_app", "sprs_app"])

  # AWS-published app in GovCloud (publisher account 023102451235).
  # Pinned: bump deliberately and review the template diff (CM-3).
  rotation_sar_application_id = "arn:aws-us-gov:serverlessrepo:us-gov-west-1:023102451235:applications/SecretsManagerRDSPostgreSQLRotationSingleUser"
  rotation_sar_version        = "1.1.450"
}

data "aws_secretsmanager_secret" "db_app" {
  for_each = local.rotation_db_roles
  name     = "bis3-defense/${var.environment}/rds/${each.key}"
}

# ============================================================================
# LOG GROUP (pre-created so it is KMS-encrypted with 365-day retention)
# ============================================================================

resource "aws_cloudwatch_log_group" "db_secret_rotation" {
  name              = "/aws/lambda/${local.rotation_function_name}"
  retention_in_days = 365
  kms_key_id        = data.aws_kms_alias.platform.target_key_arn

  tags = {
    Name       = local.rotation_function_name
    Compliance = "AU-9,SC-28"
  }
}

# ============================================================================
# IAM ROLE (passed to the SAR app as roleArn, so the app's own broader
# AWSSecretsManagerRotationPolicy is NOT created)
# ============================================================================

data "aws_iam_policy_document" "db_secret_rotation_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "db_secret_rotation" {
  name               = "${local.rotation_function_name}-role"
  assume_role_policy = data.aws_iam_policy_document.db_secret_rotation_assume.json

  tags = {
    Name       = "${local.rotation_function_name}-role"
    Compliance = "IA-5,AC-6"
  }
}

data "aws_iam_policy_document" "db_secret_rotation" {
  # Rotation steps (createSecret/setSecret/testSecret/finishSecret) on the
  # three app secrets only.
  statement {
    sid = "RotateAppSecrets"
    actions = [
      "secretsmanager:DescribeSecret",
      "secretsmanager:GetSecretValue",
      "secretsmanager:PutSecretValue",
      "secretsmanager:UpdateSecretVersionStage",
    ]
    resources = [for s in data.aws_secretsmanager_secret.db_app : s.arn]
  }

  # GetRandomPassword is not a resource-scoped action (AWS supports only "*");
  # it reads no secret data, it only returns random bytes.
  statement {
    sid       = "GenerateRandomPassword"
    actions   = ["secretsmanager:GetRandomPassword"]
    resources = ["*"]
  }

  # Secrets are encrypted with the platform CMK.
  statement {
    sid       = "PlatformKey"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey"]
    resources = [data.aws_kms_alias.platform.target_key_arn]
  }

  # Required for any VPC-attached Lambda to create/clean up its ENIs
  # (these EC2 actions do not support resource-level scoping).
  statement {
    sid = "VpcEni"
    actions = [
      "ec2:CreateNetworkInterface",
      "ec2:DescribeNetworkInterfaces",
      "ec2:DeleteNetworkInterface",
      "ec2:AssignPrivateIpAddresses",
      "ec2:UnassignPrivateIpAddresses",
    ]
    resources = ["*"]
  }

  # Write only to its own pre-created log group.
  statement {
    sid       = "OwnLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.db_secret_rotation.arn}:*"]
  }
}

resource "aws_iam_role_policy" "db_secret_rotation" {
  name   = "${local.rotation_function_name}-policy"
  role   = aws_iam_role.db_secret_rotation.id
  policy = data.aws_iam_policy_document.db_secret_rotation.json
}

# ============================================================================
# ROTATION LAMBDA (from SAR, pinned)
# ============================================================================

resource "aws_serverlessapplicationrepository_cloudformation_stack" "db_secret_rotation" {
  name             = local.rotation_function_name
  application_id   = local.rotation_sar_application_id
  semantic_version = local.rotation_sar_version
  capabilities     = ["CAPABILITY_IAM", "CAPABILITY_RESOURCE_POLICY"]

  parameters = {
    functionName             = local.rotation_function_name
    endpoint                 = "https://secretsmanager-fips.${data.aws_region.current.name}.amazonaws.com"
    invokingServicePrincipal = "secretsmanager.amazonaws.com"
    roleArn                  = aws_iam_role.db_secret_rotation.arn
    kmsKeyArn                = data.aws_kms_alias.platform.target_key_arn
    vpcSubnetIds             = join(",", aws_subnet.private[*].id)
    vpcSecurityGroupIds      = aws_security_group.lambda.id
    runtime                  = "python3.12"
  }

  # Role policy and log group must exist before the function first runs.
  depends_on = [
    aws_iam_role_policy.db_secret_rotation,
    aws_cloudwatch_log_group.db_secret_rotation,
  ]

  tags = {
    Name       = local.rotation_function_name
    Compliance = "IA-5,AC-6,SC-28"
  }
}

# ============================================================================
# ROTATION SCHEDULES
# ============================================================================

resource "aws_secretsmanager_secret_rotation" "db_app" {
  for_each = local.rotation_db_roles

  secret_id           = data.aws_secretsmanager_secret.db_app[each.key].id
  rotation_lambda_arn = aws_serverlessapplicationrepository_cloudformation_stack.db_secret_rotation.outputs["RotationLambdaARN"]
  rotate_immediately  = false

  rotation_rules {
    automatically_after_days = 30
  }
}
