#!/usr/bin/env bash
# scripts/deploy/01-iam-reconcile.sh
#
# Phase 1 — CI/CD IAM reconcile. SEMI-AUTOMATED (prints commands + plan review).
#
# This phase runs `terraform plan` on infra/cicd/, shows you the diff, and
# then prints the exact commands to apply + verify + roll back. Per your
# standing instruction, the actual `terraform apply` is yours to execute.
#
# What this phase FIXES:
#   - frontend_deploy IAM role missing kms:GenerateDataKey (frontend
#     deploys 403 on every PutObject against SSE-KMS bucket)
#   - backend_deploy IAM role missing lambda:UpdateFunctionCode on live
#     (7 months of CI deploy failures)

set -euo pipefail
source "$(dirname "$0")/lib/common.sh"
load_config

banner "PHASE 1 — CI/CD IAM RECONCILE"
verify_aws_auth

# ─────────────────────────────────────────────────────────────────────
# Step 1: terraform init (if needed)
# ─────────────────────────────────────────────────────────────────────
cicd_dir="$(git rev-parse --show-toplevel)/infra/cicd"
cd "$cicd_dir"

step "Checking terraform state"
if [[ ! -d .terraform ]]; then
    warn "No .terraform directory — running init"
    terraform init
fi

# Select workspace matching ENVIRONMENT
step "Selecting workspace: $ENVIRONMENT"
terraform workspace select "$ENVIRONMENT" 2>/dev/null || terraform workspace new "$ENVIRONMENT"

# ─────────────────────────────────────────────────────────────────────
# Step 2: run terraform plan (read-only)
# ─────────────────────────────────────────────────────────────────────
step "Running terraform plan"
plan_file="/tmp/csrmfc-cicd-${ENVIRONMENT}-$(date +%s).tfplan"
terraform plan -out="$plan_file"

ok "Plan generated at $plan_file"

# ─────────────────────────────────────────────────────────────────────
# Step 3: review checklist
# ─────────────────────────────────────────────────────────────────────
banner "PLAN REVIEW CHECKLIST — READ EVERY ITEM"

cat <<'CHECKLIST' >&2
Before applying, confirm the plan output above shows:

  ✓ aws_iam_role_policy.frontend_deploy — MODIFIED (not destroyed)
      Adds statement sid "AllowKmsForFrontendBucketUploads" with:
        - kms:GenerateDataKey
        - kms:Encrypt
        - kms:Decrypt
        - kms:ReEncrypt*
        - kms:DescribeKey
      Resource = data.aws_kms_alias.platform.target_key_arn

  ✓ data.aws_kms_alias.platform — ADDED (not previously declared)

  ✓ aws_iam_role_policy.backend_deploy — MODIFIED or unchanged
      Policy must include lambda:UpdateFunctionCode

  ✗ ZERO destroys on any aws_iam_role or aws_iam_role_policy

If any of the above is missing or any destroy appears for IAM resources,
STOP. Do not apply. Run ./scripts/deploy/01-iam-reconcile.sh --inspect
to see the raw plan JSON, or abort and investigate with git diff.
CHECKLIST

# ─────────────────────────────────────────────────────────────────────
# Step 4: manual apply + verify (print commands, do NOT run)
# ─────────────────────────────────────────────────────────────────────
echo >&2

manual_step "Apply the plan (after reviewing above checklist):" \
    "cd infra/cicd" \
    "terraform apply $plan_file" \
    "" \
    "# After apply, verify the KMS statement is live:" \
    "aws iam get-role-policy \\" \
    "    --role-name github-actions-frontend-deploy \\" \
    "    --policy-name frontend-deploy-policy \\" \
    "    --profile $AWS_PROFILE --region $AWS_REGION | \\" \
    "  jq '.PolicyDocument.Statement[] | select(.Sid == \"AllowKmsForFrontendBucketUploads\")'"

echo >&2
info "GitHub Actions secrets to add after apply:"
info "  github.com/${GITHUB_OWNER}/${GITHUB_REPO}/settings/secrets/actions"
cat <<EOF >&2

  Name                     Value
  ────────────────────────────────────────────────────────────────────
  VITE_COGNITO_POOL_ID     ${COGNITO_POOL_ID}
  VITE_COGNITO_CLIENT_ID   ${COGNITO_CLIENT_ID}
  VITE_API_URL             https://${NEW_BACKEND_DOMAIN}

EOF

banner "PHASE 1 READY TO EXECUTE"
warn "Run the commands above when ready. Then ./scripts/deploy/02-create-secrets.sh"
