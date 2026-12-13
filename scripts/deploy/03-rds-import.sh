#!/usr/bin/env bash
# scripts/deploy/03-rds-import.sh
#
# Phase 3 — RDS Terraform baseline import (H-4). SEMI-AUTOMATED.
#
# Takes a pre-import snapshot (automated), then prints the 10
# `terraform import` commands + the plan review gate + apply commands.
# The actual imports + apply are yours to run.
#
# Full runbook: infra/backend/RDS-IMPORT.md

set -euo pipefail
source "$(dirname "$0")/lib/common.sh"
load_config

banner "PHASE 3 — RDS TERRAFORM BASELINE IMPORT (H-4)"
verify_aws_auth

# ─────────────────────────────────────────────────────────────────────
# Step 1: pre-import snapshot (AUTOMATED — always safe)
# ─────────────────────────────────────────────────────────────────────
snapshot_id="${RDS_INSTANCE_ID}-pre-h4-$(date +%Y%m%d-%H%M%S)"
step "Creating pre-import snapshot: $snapshot_id"
confirm "Create snapshot ${snapshot_id}? (This takes ~5 min)"

aws rds create-db-snapshot \
    --db-instance-identifier "$RDS_INSTANCE_ID" \
    --db-snapshot-identifier "$snapshot_id" \
    --profile "$AWS_PROFILE" --region "$AWS_REGION" \
    --output text --query 'DBSnapshot.Status' >&2

step "Waiting for snapshot to reach available state"
aws rds wait db-snapshot-available \
    --db-snapshot-identifier "$snapshot_id" \
    --profile "$AWS_PROFILE" --region "$AWS_REGION"
ok "Snapshot available: $snapshot_id"
info "Rollback command (save this):"
info "  aws rds restore-db-instance-from-db-snapshot \\"
info "      --db-instance-identifier ${RDS_INSTANCE_ID}-restored \\"
info "      --db-snapshot-identifier ${snapshot_id} \\"
info "      --profile $AWS_PROFILE --region $AWS_REGION"

# ─────────────────────────────────────────────────────────────────────
# Step 2: capture current state for sanity checking
# ─────────────────────────────────────────────────────────────────────
step "Capturing current RDS state"
state_file="/tmp/${RDS_INSTANCE_ID}-current-state.json"
aws rds describe-db-instances \
    --db-instance-identifier "$RDS_INSTANCE_ID" \
    --profile "$AWS_PROFILE" --region "$AWS_REGION" > "$state_file"

jq '{
    engine: .DBInstances[0].Engine,
    engine_version: .DBInstances[0].EngineVersion,
    instance_class: .DBInstances[0].DBInstanceClass,
    storage_type: .DBInstances[0].StorageType,
    multi_az: .DBInstances[0].MultiAZ,
    backup_retention_period: .DBInstances[0].BackupRetentionPeriod,
    parameter_group: .DBInstances[0].DBParameterGroups[0].DBParameterGroupName,
    subnet_group: .DBInstances[0].DBSubnetGroup.DBSubnetGroupName,
    publicly_accessible: .DBInstances[0].PubliclyAccessible,
    manage_master_user_password: .DBInstances[0].MasterUserSecret != null
}' "$state_file" >&2

ok "Current state captured at $state_file"

# ─────────────────────────────────────────────────────────────────────
# Step 3: discover IDs needed for imports
# ─────────────────────────────────────────────────────────────────────
step "Discovering resource IDs needed for terraform import"

rds_sg_id=$(aws ec2 describe-security-groups \
    --filters "Name=group-name,Values=bis3-defense-rds-sg-${ENVIRONMENT}" \
    --query 'SecurityGroups[0].GroupId' --output text \
    --profile "$AWS_PROFILE" --region "$AWS_REGION" 2>/dev/null || echo "SG-NOT-FOUND")

if [[ "$rds_sg_id" == "SG-NOT-FOUND" || "$rds_sg_id" == "None" ]]; then
    warn "aws_security_group.rds not found in GovCloud. If this is a NEW"
    warn "env, the TF apply in step 5 will CREATE it instead of importing."
    rds_sg_id="<new-resource-created-by-apply>"
fi

master_secret_arn=""
if jq -e '.DBInstances[0].MasterUserSecret.SecretArn' "$state_file" >/dev/null; then
    master_secret_arn=$(jq -r '.DBInstances[0].MasterUserSecret.SecretArn' "$state_file")
fi

# ─────────────────────────────────────────────────────────────────────
# Step 4: print the import commands
# ─────────────────────────────────────────────────────────────────────
banner "IMPORT COMMANDS — run from infra/backend/"

cat <<EOF >&2
cd infra/backend
terraform workspace select $ENVIRONMENT

# Subnet group
terraform import aws_db_subnet_group.main bis3-defense-rds-${ENVIRONMENT}

# Security group
terraform import aws_security_group.rds ${rds_sg_id}

# Parameter group
terraform import aws_db_parameter_group.main bis3-defense-rds-pg16-${ENVIRONMENT}

# Enhanced monitoring role + attachment
terraform import aws_iam_role.rds_monitoring bis3-defense-rds-monitoring-${ENVIRONMENT}
terraform import aws_iam_role_policy_attachment.rds_monitoring \\
    bis3-defense-rds-monitoring-${ENVIRONMENT}/arn:aws-us-gov:iam::aws:policy/service-role/AmazonRDSEnhancedMonitoringRole

# CloudWatch log groups (may not exist yet — ok if import fails; apply creates)
terraform import aws_cloudwatch_log_group.rds_postgresql \\
    /aws/rds/instance/${RDS_INSTANCE_ID}/postgresql 2>/dev/null || true
terraform import aws_cloudwatch_log_group.rds_upgrade \\
    /aws/rds/instance/${RDS_INSTANCE_ID}/upgrade 2>/dev/null || true

# The RDS instance itself (BIG ONE — must succeed)
terraform import aws_db_instance.main ${RDS_INSTANCE_ID}

EOF

if [[ -n "$master_secret_arn" ]]; then
    echo "# Secrets Manager policy (managed master secret already exists)" >&2
    echo "terraform import aws_secretsmanager_secret_policy.rds_master \\" >&2
    echo "    ${master_secret_arn}" >&2
else
    warn "Managed master secret not detected. See RDS-IMPORT.md §2 to enable it"
    warn "BEFORE running the aws_secretsmanager_secret_policy.rds_master import."
fi

# ─────────────────────────────────────────────────────────────────────
# Step 5: plan review checklist + apply
# ─────────────────────────────────────────────────────────────────────
banner "PLAN REVIEW CHECKLIST — READ EVERY ITEM"

cat <<'CHECKLIST' >&2
After imports, run: terraform plan -out=rds-baseline.tfplan

Confirm the plan shows:

  ✗ ZERO destroys on:
      - aws_db_instance.main
      - aws_db_subnet_group.main
      - aws_db_parameter_group.main
      - aws_security_group.rds

  ✓ CREATES for NEW resources:
      - aws_s3_bucket.audit_archive (shared with VPC flow logs)
      - aws_kinesis_firehose_delivery_stream.rds_audit
      - aws_kinesis_firehose_delivery_stream.vpc_flow
      - aws_cloudwatch_log_subscription_filter.rds_postgresql_to_firehose
      - aws_flow_log.vpc (N-H-4)

  ✓ UPDATES on imported resources showing only metadata drift
      (tags, descriptions). Any STRUCTURAL change on the live DB
      means your TF doesn't match reality — STOP and investigate.

If ANY destroy of aws_db_instance.main appears, your restore
procedure is:

  aws rds restore-db-instance-from-db-snapshot \
      --db-instance-identifier ${RDS_INSTANCE_ID}-restored \
      --db-snapshot-identifier <snapshot_id above> \
      --profile <AWS_PROFILE> --region <AWS_REGION>

Then investigate the TF drift before re-attempting.
CHECKLIST

manual_step "Apply (after plan review passes):" \
    "cd infra/backend" \
    "terraform apply rds-baseline.tfplan"

banner "PHASE 3 READY TO EXECUTE"
info "Snapshot ID (your safety net): $snapshot_id"
info "Next: ./scripts/deploy/04-apply-migrations.sh"
