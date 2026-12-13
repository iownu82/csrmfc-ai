# ============================================================================
# Environment configuration - WebAuthn + FIPS + RDS sizing per environment
# ============================================================================
#
# WebAuthn:
#   - RP ID and origin must match the domain the browser is served from
#   - Changing rp_id INVALIDATES all previously registered credentials
#   - dev uses localhost so local Vite dev server (http://localhost:5173) works
#
# FIPS:
#   - AWS_USE_FIPS_ENDPOINT=true routes every boto3 client through -fips.
#     AWS service endpoints (AWS-LC FIPS Module, CMVP cert #4631)
#   - Required for FIPS 140-3 compliance after CMVP transition 2026-09-21
#   - Set to "true" in every environment - no reason to run non-FIPS anywhere
#
# RDS sizing (rds_*):
#   dev - smallest instance that still supports Multi-AZ test, backups on
#         (7 days), deletion protection off so we can tear down for cost.
#   staging - production-shaped: Multi-AZ, 14-day backups, deletion
#             protection ON. Same engine version as prod.
#   prod - Multi-AZ, 35-day backups (AWS max), deletion protection ON,
#          2-year Performance Insights retention (AU-11 + CA-7).
#   Backup retention + CloudWatch log retention + S3 archive together give
#   the full 5-year AU-11 posture: 35d RDS backups + 365d CW logs online +
#   5y S3 Glacier Deep Archive.

locals {
  env_config = {
    dev = {
      webauthn_rp_id           = "localhost"
      webauthn_rp_name         = "BIS3 Defense Dev"
      webauthn_expected_origin = "http://localhost:5173"
      aws_use_fips_endpoint    = "true"

      # --- RDS (dev) ---
      rds_engine_version        = "16.16"
      rds_instance_class        = "db.t4g.medium"
      rds_allocated_storage     = 20
      rds_max_allocated_storage = 100
      rds_iops                  = 3000
      rds_storage_throughput    = 125
      rds_multi_az              = false
      rds_backup_retention      = 35  # AWS maximum (was 7, bumped for FedRAMP+CP-9)
      rds_deletion_protection   = true
      rds_pi_retention          = 7  # Free tier
    }
    staging = {
      webauthn_rp_id           = "staging.csrmfc.com"
      webauthn_rp_name         = "BIS3 Defense Staging"
      webauthn_expected_origin = "https://staging.csrmfc.com"
      aws_use_fips_endpoint    = "true"

      # --- RDS (staging) ---
      rds_engine_version        = "16.16"
      rds_instance_class        = "db.r6g.large"
      rds_allocated_storage     = 100
      rds_max_allocated_storage = 500
      rds_iops                  = 3000
      rds_storage_throughput    = 125
      rds_multi_az              = true
      rds_backup_retention      = 35  # AWS maximum
      rds_deletion_protection   = true
      rds_pi_retention          = 93  # Long enough for monthly audit review
    }
    prod = {
      webauthn_rp_id           = "app.csrmfc.com"
      webauthn_rp_name         = "BIS3 Defense"
      webauthn_expected_origin = "https://app.csrmfc.com"
      aws_use_fips_endpoint    = "true"

      # --- RDS (prod) ---
      rds_engine_version        = "16.16"
      rds_instance_class        = "db.r6g.xlarge"
      rds_allocated_storage     = 500
      rds_max_allocated_storage = 2000
      rds_iops                  = 12000
      rds_storage_throughput    = 500
      rds_multi_az              = true
      rds_backup_retention      = 35  # AWS maximum automated backup retention
      rds_deletion_protection   = true
      rds_pi_retention          = 731 # 2 years - AU-11 + CA-7 alignment
    }
  }

  env = local.env_config[var.environment]
}
