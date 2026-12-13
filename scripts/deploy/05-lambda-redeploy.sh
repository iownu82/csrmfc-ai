#!/usr/bin/env bash
# scripts/deploy/05-lambda-redeploy.sh
#
# Phase 5 — Data Lambda redeploy with per-role DbSecretArn. SEMI-AUTOMATED.
#
# `sam deploy` writes to Lambda — your standing rule says that stays
# manual. This script prepares the exact `sam deploy` commands with your
# account/secret ARNs pre-filled and runs `sam build` (which is safe).

set -euo pipefail
source "$(dirname "$0")/lib/common.sh"
load_config

banner "PHASE 5 — DATA LAMBDA REDEPLOY (with per-role secrets)"
verify_aws_auth

secret_arns_file="$(dirname "$0")/.secret-arns.env"
if [[ ! -f "$secret_arns_file" ]]; then
    err "Missing $secret_arns_file — run ./scripts/deploy/02-create-secrets.sh first"
    exit 1
fi
# shellcheck disable=SC1090
source "$secret_arns_file"

# ─────────────────────────────────────────────────────────────────────
# Get RDS host for the templates' DbHost param
# ─────────────────────────────────────────────────────────────────────
step "Fetching RDS endpoint for DbHost param"
PGHOST=$(aws rds describe-db-instances \
    --db-instance-identifier "$RDS_INSTANCE_ID" \
    --query 'DBInstances[0].Endpoint.Address' --output text \
    --profile "$AWS_PROFILE" --region "$AWS_REGION")
ok "DbHost: $PGHOST"

step "Fetching shared API Gateway root resource ID"
SHARED_API_ROOT_RESOURCE_ID=$(aws apigateway get-resources \
    --rest-api-id "$SHARED_API_ID" \
    --query 'items[?path==`/`].id' --output text \
    --profile "$AWS_PROFILE" --region "$AWS_REGION")
ok "ApiRootResourceId: $SHARED_API_ROOT_RESOURCE_ID"

# ─────────────────────────────────────────────────────────────────────
# Build each Lambda (safe to do automatically — no AWS writes)
# ─────────────────────────────────────────────────────────────────────
backend_dir="$(git rev-parse --show-toplevel)/backend-lambdas"

# bash 3.2 (macOS default) doesn't support associative arrays or ^^
# case conversion. Inline the mapping with a case statement + tr.

for lambda_dir in audit-logs poam sprs; do
    case "$lambda_dir" in
        audit-logs) role="audit_app" ;;
        poam)       role="poam_app" ;;
        sprs)       role="sprs_app" ;;
    esac
    role_upper="$(printf "%s" "$role" | tr "[:lower:]" "[:upper:]")"
    role_upper="${role_upper//-/_}"
    secret_var="SECRET_ARN_${role_upper}"
    secret_arn="${!secret_var:-}"

    banner "Building $lambda_dir Lambda"
    cd "$backend_dir/$lambda_dir"
    sam build

    # ─────────────────────────────────────────────────────────────────
    # Print the sam deploy command — DO NOT RUN per standing rule
    # ─────────────────────────────────────────────────────────────────
    manual_step "Deploy $lambda_dir (review + run):" \
        "cd $backend_dir/$lambda_dir" \
        "sam deploy --stack-name csrmfc-${lambda_dir}-${ENVIRONMENT} --resolve-s3 \\" \
        "    --region $AWS_REGION --profile $AWS_PROFILE \\" \
        "    --no-fail-on-empty-changeset \\" \
        "    --capabilities CAPABILITY_IAM CAPABILITY_NAMED_IAM \\" \
        "    --parameter-overrides \\" \
        "        Environment=$ENVIRONMENT \\" \
        "        DbSecretArn=$secret_arn \\" \
        "        DbHost=$PGHOST \\" \
        "        CognitoUserPoolId=$COGNITO_POOL_ID \\" \
        "        CognitoClientId=$COGNITO_CLIENT_ID \\" \
        "        CognitoAuthorizerId=$COGNITO_AUTHORIZER_ID \\" \
        "        AllowedOrigins=\"$ALLOWED_ORIGINS\" \\" \
        "        ApiId=$SHARED_API_ID \\" \
        "        ApiRootResourceId=$SHARED_API_ROOT_RESOURCE_ID"

    echo >&2
    info "Smoke test after each deploy:"
    info "  curl -i https://${NEW_BACKEND_DOMAIN}/${lambda_dir##*-}"
    info "  Expected: 401 Unauthorized (correct — no token sent)"
    echo >&2
done

banner "PHASE 5 READY TO EXECUTE"
warn "Run the three sam deploy commands above in order."
info "Next: ./scripts/deploy/06-trigger-frontend-ci.sh"
