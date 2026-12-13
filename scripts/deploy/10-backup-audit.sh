#!/usr/bin/env bash
# scripts/deploy/10-backup-audit.sh
#
# Read-only audit of backup posture across the stack. Covers CP-9 and
# CP-10 obligations:
#   - RDS automated backups + retention + Multi-AZ
#   - DynamoDB Point-In-Time Recovery (PITR)
#   - S3 bucket versioning on data-bearing buckets
#   - Terraform state bucket versioning (reproducibility)
#   - AWS Backup plans + protected resources
#   - Secrets Manager replication
#
# Categorizes OK / WARN / RISK.

# strict modes OFF — best-effort audit
source "$(dirname "$0")/lib/common.sh"
load_config

ok_count=0
warn_count=0
risk_count=0

ck_ok()   { echo "  [OK]   $*" >&2; ok_count=$((ok_count + 1)); }
ck_warn() { echo "  [WARN] $*" >&2; warn_count=$((warn_count + 1)); }
ck_risk() { echo "  [RISK] $*" >&2; risk_count=$((risk_count + 1)); }
ck_info() { echo "  [INFO] $*" >&2; }

banner "BACKUP POSTURE AUDIT"
verify_aws_auth

# ─────────────────────────────────────────────────────────────────────
# 1. RDS — automated backups + retention + Multi-AZ
# ─────────────────────────────────────────────────────────────────────
banner "1. RDS backup configuration"

for inst in $(aws rds describe-db-instances --profile "$AWS_PROFILE" --region "$AWS_REGION" \
    --query 'DBInstances[*].DBInstanceIdentifier' --output text 2>/dev/null); do
    step "Instance: $inst"
    details=$(aws rds describe-db-instances --db-instance-identifier "$inst" \
        --profile "$AWS_PROFILE" --region "$AWS_REGION" \
        --query 'DBInstances[0].{Retention:BackupRetentionPeriod,Window:PreferredBackupWindow,MultiAZ:MultiAZ,DelProt:DeletionProtection,SnapCopy:CopyTagsToSnapshot}' \
        --output json 2>/dev/null)
    retention=$(echo "$details" | python3 -c "import sys,json; print(json.load(sys.stdin).get('Retention'))")
    maz=$(echo "$details" | python3 -c "import sys,json; print(json.load(sys.stdin).get('MultiAZ'))")
    dp=$(echo "$details" | python3 -c "import sys,json; print(json.load(sys.stdin).get('DelProt'))")

    if [[ "$retention" -ge 35 ]]; then
        ck_ok "$inst automated backup retention: ${retention}d (AWS max)"
    elif [[ "$retention" -ge 7 ]]; then
        ck_warn "$inst automated backup retention: ${retention}d (FedRAMP wants longer; max is 35)"
    else
        ck_risk "$inst automated backup retention: ${retention}d (too short)"
    fi

    [[ "$maz" == "True" ]] && ck_ok "$inst Multi-AZ failover ready" || ck_warn "$inst single-AZ (acceptable for dev)"
    [[ "$dp" == "True" ]] && ck_ok "$inst deletion protection ON" || ck_risk "$inst deletion protection OFF"
done

# Manual snapshots count — useful for pre-change rollback discipline
step "Manual snapshots count (last 90 days)"
manual_count=$(aws rds describe-db-snapshots \
    --profile "$AWS_PROFILE" --region "$AWS_REGION" \
    --snapshot-type manual \
    --query 'length(DBSnapshots[?contains(DBSnapshotIdentifier, `bis3`) || contains(DBSnapshotIdentifier, `csrmfc`)])' \
    --output text 2>/dev/null || echo 0)
ck_info "$manual_count manual RDS snapshots in the account"

# ─────────────────────────────────────────────────────────────────────
# 2. DynamoDB — Point-In-Time Recovery
# ─────────────────────────────────────────────────────────────────────
banner "2. DynamoDB PITR"

for tbl in $(aws dynamodb list-tables --profile "$AWS_PROFILE" --region "$AWS_REGION" \
    --query 'TableNames[?starts_with(@, `bis3-`)]' --output text 2>/dev/null); do
    [[ -z "$tbl" ]] && continue
    pitr=$(aws dynamodb describe-continuous-backups --table-name "$tbl" \
        --profile "$AWS_PROFILE" --region "$AWS_REGION" \
        --query 'ContinuousBackupsDescription.PointInTimeRecoveryDescription.PointInTimeRecoveryStatus' \
        --output text 2>/dev/null || echo "UNKNOWN")
    if [[ "$pitr" == "ENABLED" ]]; then
        ck_ok "$tbl PITR enabled"
    elif [[ "$pitr" == "DISABLED" ]]; then
        ck_risk "$tbl PITR DISABLED (no point-in-time recovery possible)"
    else
        ck_warn "$tbl PITR status: $pitr"
    fi
done

# ─────────────────────────────────────────────────────────────────────
# 3. S3 bucket versioning
# ─────────────────────────────────────────────────────────────────────
banner "3. S3 versioning (critical data buckets)"

for b in $(aws s3api list-buckets --profile "$AWS_PROFILE" --region "$AWS_REGION" \
    --query 'Buckets[?starts_with(Name, `bis3-`) || starts_with(Name, `csrmfc-`)].Name' --output text 2>/dev/null); do
    [[ -z "$b" ]] && continue
    ver=$(aws s3api get-bucket-versioning --bucket "$b" \
        --profile "$AWS_PROFILE" --region "$AWS_REGION" \
        --query 'Status' --output text 2>/dev/null || echo "NONE")
    # tfstate, audit archive, and config must be versioned
    case "$b" in
        *tfstate*|*audit-archive*|*aws-config*)
            [[ "$ver" == "Enabled" ]] && ck_ok "$b versioning ENABLED (critical bucket)" || ck_risk "$b versioning NOT enabled (critical bucket)"
            ;;
        *)
            [[ "$ver" == "Enabled" ]] && ck_ok "$b versioning ENABLED" || ck_warn "$b versioning not enabled"
            ;;
    esac
done

# ─────────────────────────────────────────────────────────────────────
# 4. Terraform state — backend protection
# ─────────────────────────────────────────────────────────────────────
banner "4. Terraform state"

tf_bucket="bis3-defense-tfstate"
if aws s3api head-bucket --bucket "$tf_bucket" \
    --profile "$AWS_PROFILE" --region "$AWS_REGION" >/dev/null 2>&1; then
    ck_ok "TF state bucket $tf_bucket exists"
    ver=$(aws s3api get-bucket-versioning --bucket "$tf_bucket" \
        --profile "$AWS_PROFILE" --region "$AWS_REGION" \
        --query 'Status' --output text 2>/dev/null || echo "NONE")
    [[ "$ver" == "Enabled" ]] && ck_ok "TF state bucket versioning ENABLED" || ck_risk "TF state bucket versioning NOT enabled"
    # Object Lock (prevents accidental deletion of older state versions)
    lock=$(aws s3api get-object-lock-configuration --bucket "$tf_bucket" \
        --profile "$AWS_PROFILE" --region "$AWS_REGION" \
        --query 'ObjectLockConfiguration.ObjectLockEnabled' --output text 2>/dev/null || echo "NONE")
    [[ "$lock" == "Enabled" ]] && ck_ok "TF state Object Lock ENABLED" || ck_warn "TF state Object Lock not enabled"
else
    ck_risk "TF state bucket $tf_bucket missing or unreachable"
fi

# ─────────────────────────────────────────────────────────────────────
# 5. AWS Backup service — centralized backup plans
# ─────────────────────────────────────────────────────────────────────
banner "5. AWS Backup plans"

plans=$(aws backup list-backup-plans --profile "$AWS_PROFILE" --region "$AWS_REGION" \
    --query 'length(BackupPlansList)' --output text 2>/dev/null || echo 0)
if [[ "$plans" -eq 0 || "$plans" == "None" ]]; then
    ck_warn "No AWS Backup plans configured (RDS automated backups still work; AWS Backup gives centralized multi-service coverage)"
else
    ck_ok "$plans AWS Backup plan(s) configured"
fi

# ─────────────────────────────────────────────────────────────────────
# 6. Secrets Manager replication
# ─────────────────────────────────────────────────────────────────────
banner "6. Secrets Manager cross-region replication"

replicated=0
total=0
for sec in $(aws secretsmanager list-secrets --profile "$AWS_PROFILE" --region "$AWS_REGION" \
    --query 'SecretList[?contains(Name, `bis3-defense`)].Name' --output text 2>/dev/null); do
    [[ -z "$sec" ]] && continue
    total=$((total + 1))
    reps=$(aws secretsmanager describe-secret --secret-id "$sec" \
        --profile "$AWS_PROFILE" --region "$AWS_REGION" \
        --query 'length(ReplicationStatus)' --output text 2>/dev/null || echo 0)
    [[ "$reps" -gt 0 ]] && replicated=$((replicated + 1))
done
if [[ $total -eq 0 ]]; then
    ck_info "No bis3-defense secrets found"
elif [[ $replicated -eq $total ]]; then
    ck_ok "All $total secrets cross-region replicated"
else
    ck_warn "$replicated of $total secrets have cross-region replication (acceptable for dev)"
fi

# ─────────────────────────────────────────────────────────────────────
# Summary
# ─────────────────────────────────────────────────────────────────────
banner "BACKUP AUDIT SUMMARY"
info "OK:    $ok_count"
info "WARN:  $warn_count"
info "RISK:  $risk_count"
echo >&2
if [[ $risk_count -gt 0 ]]; then
    err "Review $risk_count RISK items — backup gaps"
    exit 1
else
    ok "No backup RISK items"
fi
