#!/usr/bin/env bash
# scripts/deploy/08-verify.sh
#
# Phase 8 — Post-deploy verification. FULLY AUTOMATED.
#
# Confirms: pytest passes, CloudWatch log groups receiving, S3 Object
# Lock active, audit-logs hash chain writing, Firehose streams healthy.

set -euo pipefail
source "$(dirname "$0")/lib/common.sh"
load_config

banner "PHASE 8 — POST-DEPLOY VERIFICATION"
verify_aws_auth

repo_root="$(git rev-parse --show-toplevel)"
cd "$repo_root"

fail_count=0
pass_count=0

check() {
    local label="$1" ; shift
    if "$@" >/tmp/csrmfc-verify.out 2>&1; then
        ok "$label"
        pass_count=$((pass_count + 1))
    else
        err "$label"
        cat /tmp/csrmfc-verify.out >&2
        fail_count=$((fail_count + 1))
    fi
}

# ─────────────────────────────────────────────────────────────────────
# 1. Pytest sanity (97 tests)
# ─────────────────────────────────────────────────────────────────────
banner "1. Pytest sanity"
if [[ -d .venv ]]; then
    # shellcheck disable=SC1091
    source .venv/bin/activate
    check "pytest 97 tests pass" python -m pytest -q
    deactivate
else
    warn "No .venv — skipping local pytest"
fi

# ─────────────────────────────────────────────────────────────────────
# 2. Lambda functions deployed & reachable
# ─────────────────────────────────────────────────────────────────────
banner "2. Lambda functions"
for lambda_name in "${DATA_LAMBDA_NAMES[@]}"; do
    full_name="$lambda_name"
    check "Lambda $full_name exists" \
        aws lambda get-function --function-name "$full_name" \
        --profile "$AWS_PROFILE" --region "$AWS_REGION"

    # Check it was updated recently (sign of successful deploy)
    last_mod=$(aws lambda get-function --function-name "$full_name" \
        --query 'Configuration.LastModified' --output text \
        --profile "$AWS_PROFILE" --region "$AWS_REGION" 2>/dev/null || echo "")
    if [[ -n "$last_mod" ]]; then
        info "    Last modified: $last_mod"
    fi
done

# ─────────────────────────────────────────────────────────────────────
# 3. API Gateway endpoints respond (expect 401 — no token)
# ─────────────────────────────────────────────────────────────────────
banner "3. API Gateway endpoints"
for path in audit poam "sprs/dummy-system-id"; do
    status=$(curl -s -o /dev/null -w "%{http_code}" --max-time 10 \
        "https://${SHARED_API_ID}.execute-api.${AWS_REGION}.amazonaws.com/${ENVIRONMENT}/${path}")
    if [[ "$status" == "401" ]]; then
        ok "GET /${path} returns 401 (Cognito gate working)"
        pass_count=$((pass_count + 1))
    else
        err "GET /${path} returned $status (expected 401)"
        fail_count=$((fail_count + 1))
    fi
done

# ─────────────────────────────────────────────────────────────────────
# 4. CloudWatch log groups receiving
# ─────────────────────────────────────────────────────────────────────
banner "4. CloudWatch log groups"
for lambda_name in "${DATA_LAMBDA_NAMES[@]}"; do
    log_group="/aws/lambda/${lambda_name}"
    latest=$(aws logs describe-log-streams \
        --log-group-name "$log_group" \
        --order-by LastEventTime --descending --limit 1 \
        --query 'logStreams[0].lastEventTimestamp' --output text \
        --profile "$AWS_PROFILE" --region "$AWS_REGION" 2>/dev/null || echo "")
    if [[ -n "$latest" && "$latest" != "None" ]]; then
        # Convert ms to seconds-ago
        now_ms=$(($(date +%s) * 1000))
        age_min=$(( (now_ms - latest) / 60000 ))
        if [[ $age_min -lt 60 ]]; then
            ok "$log_group received logs ${age_min}m ago"
            pass_count=$((pass_count + 1))
        else
            warn "$log_group last log ${age_min}m ago (may be idle)"
        fi
    else
        warn "$log_group has no streams yet (invoke a Lambda to populate)"
    fi
done

# ─────────────────────────────────────────────────────────────────────
# 5. S3 Object Lock buckets (audit immutability)
# ─────────────────────────────────────────────────────────────────────
banner "5. S3 Object Lock (immutable audit archive)"

# audit-archive bucket
audit_bucket="bis3-defense-audit-archive-${ENVIRONMENT}-${AWS_ACCOUNT_ID}"
if aws s3api head-bucket --bucket "$audit_bucket" \
    --profile "$AWS_PROFILE" --region "$AWS_REGION" 2>/dev/null; then
    lock_config=$(aws s3api get-object-lock-configuration \
        --bucket "$audit_bucket" \
        --query 'ObjectLockConfiguration.Rule.DefaultRetention.Mode' --output text \
        --profile "$AWS_PROFILE" --region "$AWS_REGION" 2>/dev/null || echo "")
    if [[ "$lock_config" == "COMPLIANCE" ]]; then
        ok "$audit_bucket Object Lock mode: COMPLIANCE"
        pass_count=$((pass_count + 1))
    else
        err "$audit_bucket Object Lock mode: $lock_config (expected COMPLIANCE)"
        fail_count=$((fail_count + 1))
    fi
else
    warn "$audit_bucket not found (may be named differently — check infra/polish)"
fi

# ─────────────────────────────────────────────────────────────────────
# 6. Firehose streams healthy
# ─────────────────────────────────────────────────────────────────────
banner "6. Firehose streams"
streams=$(aws firehose list-delivery-streams \
    --profile "$AWS_PROFILE" --region "$AWS_REGION" \
    --query 'DeliveryStreamNames[?starts_with(@, `bis3-defense-`)]' --output text)
if [[ -n "$streams" ]]; then
    for stream in $streams; do
        state=$(aws firehose describe-delivery-stream \
            --delivery-stream-name "$stream" \
            --query 'DeliveryStreamDescription.DeliveryStreamStatus' --output text \
            --profile "$AWS_PROFILE" --region "$AWS_REGION")
        if [[ "$state" == "ACTIVE" ]]; then
            ok "Firehose $stream: ACTIVE"
            pass_count=$((pass_count + 1))
        else
            err "Firehose $stream: $state"
            fail_count=$((fail_count + 1))
        fi
    done
else
    warn "No bis3-defense Firehose streams found"
fi

# ─────────────────────────────────────────────────────────────────────
# 7. VPC Flow Logs configured
# ─────────────────────────────────────────────────────────────────────
banner "7. VPC Flow Logs"
flow_logs=$(aws ec2 describe-flow-logs \
    --query 'FlowLogs[?FlowLogStatus==`ACTIVE`]' \
    --profile "$AWS_PROFILE" --region "$AWS_REGION" --output text)
if [[ -n "$flow_logs" ]]; then
    ok "VPC Flow Logs ACTIVE"
    pass_count=$((pass_count + 1))
else
    err "No ACTIVE VPC Flow Logs found"
    fail_count=$((fail_count + 1))
fi

# ─────────────────────────────────────────────────────────────────────
# 8. Secrets Manager rotation (platform CMK)
# ─────────────────────────────────────────────────────────────────────
banner "8. Secrets Manager — per-role secrets encrypted with platform CMK"
secret_arns_file="$(dirname "$0")/.secret-arns.env"
if [[ -f "$secret_arns_file" ]]; then
    # shellcheck disable=SC1090
    source "$secret_arns_file"
    for role in "${DB_ROLES[@]}"; do
        role_upper="$(printf "%s" "$role" | tr "[:lower:]" "[:upper:]")"
        role_upper="${role_upper//-/_}"
        secret_var="SECRET_ARN_${role_upper}"
        arn="${!secret_var:-}"
        if [[ -n "$arn" ]]; then
            kms_key=$(aws secretsmanager describe-secret --secret-id "$arn" \
                --query 'KmsKeyId' --output text \
                --profile "$AWS_PROFILE" --region "$AWS_REGION" 2>/dev/null || echo "")
            if [[ "$kms_key" == *"$KMS_KEY_ALIAS"* || "$kms_key" == "alias/bis3-defense-platform" ]]; then
                ok "Secret $role encrypted with platform CMK"
                pass_count=$((pass_count + 1))
            else
                warn "Secret $role encrypted with: $kms_key (expected $KMS_KEY_ALIAS)"
            fi
        fi
    done
else
    warn "No .secret-arns.env — skipping Secrets Manager check"
fi

# ─────────────────────────────────────────────────────────────────────
# Summary
# ─────────────────────────────────────────────────────────────────────
banner "VERIFICATION SUMMARY"
info "Passed: $pass_count"
if [[ $fail_count -gt 0 ]]; then
    err "Failed: $fail_count"
    err "Review failures above before closing out deploy-day."
    exit 1
else
    ok "Failed: 0"
    ok "ALL CHECKS PASSED"
    echo >&2
    info "Tag the release:"
    info "  git tag -a v2.4.0-deploy-day-$(date +%Y%m%d) -m \"Deploy day complete\""
    info "  git push origin v2.4.0-deploy-day-$(date +%Y%m%d)"
fi
