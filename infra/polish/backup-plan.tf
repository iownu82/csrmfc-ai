# infra/polish/backup-plan.tf
#
# AWS Backup centralized backup plan for CSRMFC AI.
#
# Compliance:
#   CP-9    System Backup
#   CP-9(1) Testing for Reliability and Integrity
#   CP-9(5) Transfer to Alternate Storage Site (via cross-region replication)
#   CP-10   System Recovery and Reconstitution
#   AU-11   Audit Record Retention (7-year monthly backups)
#   SC-28   Protection of Information at Rest (KMS encrypted vault)

provider "aws" {
  alias  = "east"
  region = "us-gov-east-1"

  default_tags {
    tags = {
      Project    = "bis3-defense"
      ManagedBy  = "terraform"
      Compliance = "CP-9+CP-10"
      Role       = "backup-secondary"
    }
  }
}

resource "aws_backup_vault" "primary" {
  name        = "bis3-defense-backup-vault-${var.environment}"
  kms_key_arn = data.aws_kms_alias.platform.target_key_arn

  tags = {
    Name       = "bis3-defense-backup-vault-${var.environment}"
    Role       = "backup-primary"
    Compliance = "CP-9+SC-28"
  }
}

# GOVERNANCE vault lock (reversible by admins with backup:UpdateBackupVaultLockConfiguration)
# To upgrade to COMPLIANCE (irreversible WORM) in a later TF change, add changeable_for_days.
resource "aws_backup_vault_lock_configuration" "primary" {
  backup_vault_name  = aws_backup_vault.primary.name
  max_retention_days = 2600
  min_retention_days = 7
}

# DR-only vault uses AWS-managed default KMS key. Rationale: SC-28 met via
# AES-256-GCM, SC-12 met via AWS key rotation, primary west vault uses
# platform CMK for source data protection, dedicated CMK in east adds
# operational burden without security benefit for a copy-only vault.
resource "aws_backup_vault" "secondary" {
  provider = aws.east
  name     = "bis3-defense-backup-vault-${var.environment}-east"

  tags = {
    Name       = "bis3-defense-backup-vault-${var.environment}-east"
    Role       = "backup-secondary"
    Compliance = "CP-9(5)"
  }
}

resource "aws_backup_vault_lock_configuration" "secondary" {
  provider           = aws.east
  backup_vault_name  = aws_backup_vault.secondary.name
  max_retention_days = 2600
  min_retention_days = 7
}

data "aws_iam_policy_document" "backup_trust" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["backup.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "backup" {
  name               = "bis3-defense-backup-service-role-${var.environment}"
  assume_role_policy = data.aws_iam_policy_document.backup_trust.json

  tags = {
    Name       = "bis3-defense-backup-service-role-${var.environment}"
    Compliance = "CP-9+AC-6"
  }
}

resource "aws_iam_role_policy_attachment" "backup_managed" {
  role       = aws_iam_role.backup.name
  policy_arn = "arn:aws-us-gov:iam::aws:policy/service-role/AWSBackupServiceRolePolicyForBackup"
}

resource "aws_iam_role_policy_attachment" "restore_managed" {
  role       = aws_iam_role.backup.name
  policy_arn = "arn:aws-us-gov:iam::aws:policy/service-role/AWSBackupServiceRolePolicyForRestores"
}

resource "aws_backup_plan" "main" {
  name = "bis3-defense-backup-plan-${var.environment}"

  rule {
    rule_name         = "daily-35day"
    target_vault_name = aws_backup_vault.primary.name
    schedule          = "cron(0 1 * * ? *)"
    start_window      = 60
    completion_window = 360

    lifecycle {
      delete_after = 35
    }

    recovery_point_tags = {
      Frequency  = "daily"
      Compliance = "CP-9"
    }

    copy_action {
      destination_vault_arn = aws_backup_vault.secondary.arn
      lifecycle {
        delete_after = 35
      }
    }
  }

  rule {
    rule_name         = "weekly-180day"
    target_vault_name = aws_backup_vault.primary.name
    schedule          = "cron(0 2 ? * SUN *)"
    start_window      = 60
    completion_window = 360

    lifecycle {
      delete_after = 180
    }

    recovery_point_tags = {
      Frequency  = "weekly"
      Compliance = "CP-9"
    }

    copy_action {
      destination_vault_arn = aws_backup_vault.secondary.arn
      lifecycle {
        delete_after = 180
      }
    }
  }

  rule {
    rule_name         = "monthly-7year"
    target_vault_name = aws_backup_vault.primary.name
    schedule          = "cron(0 3 1 * ? *)"
    start_window      = 60
    completion_window = 720

    lifecycle {
      cold_storage_after = 90
      delete_after       = 2555
    }

    recovery_point_tags = {
      Frequency  = "monthly"
      Compliance = "CP-9+AU-11"
    }

    copy_action {
      destination_vault_arn = aws_backup_vault.secondary.arn
      lifecycle {
        cold_storage_after = 90
        delete_after       = 2555
      }
    }
  }

  tags = {
    Name       = "bis3-defense-backup-plan-${var.environment}"
    Compliance = "CP-9+CP-9(5)+AU-11"
  }
}

resource "aws_backup_selection" "explicit" {
  iam_role_arn = aws_iam_role.backup.arn
  name         = "bis3-defense-backup-explicit-${var.environment}"
  plan_id      = aws_backup_plan.main.id

  resources = [
    "arn:aws-us-gov:rds:us-gov-west-1:${data.aws_caller_identity.current.account_id}:db:csrmfc-${var.environment}",
    "arn:aws-us-gov:dynamodb:us-gov-west-1:${data.aws_caller_identity.current.account_id}:table/bis3-defense-passkey-credentials",
  ]
}

resource "aws_backup_selection" "tag_based" {
  iam_role_arn = aws_iam_role.backup.arn
  name         = "bis3-defense-backup-tagged-${var.environment}"
  plan_id      = aws_backup_plan.main.id

  selection_tag {
    type  = "STRINGEQUALS"
    key   = "Backup"
    value = "true"
  }
}

output "backup_vault_primary_arn" {
  description = "Primary backup vault ARN (us-gov-west-1)"
  value       = aws_backup_vault.primary.arn
}

output "backup_vault_secondary_arn" {
  description = "Secondary backup vault ARN (us-gov-east-1, DR)"
  value       = aws_backup_vault.secondary.arn
}

output "backup_plan_arn" {
  description = "Backup plan ARN"
  value       = aws_backup_plan.main.arn
}

output "backup_service_role_arn" {
  description = "AWS Backup service role ARN"
  value       = aws_iam_role.backup.arn
}
