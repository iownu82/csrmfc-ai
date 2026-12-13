#!/usr/bin/env bash
# scripts/deploy/07-domain-migration.sh
#
# Phase 7 — Migrate from staging.app.bis3ai.com → staging.csrmfc.com.
# SEMI-AUTOMATED (ACM cert + DNS + Cloudflare steps print for review).

set -euo pipefail
source "$(dirname "$0")/lib/common.sh"
load_config

banner "PHASE 7 — DOMAIN MIGRATION ($OLD_FRONTEND_DOMAIN → $NEW_FRONTEND_DOMAIN)"
verify_aws_auth

cat >&2 <<EOF
This phase moves two domains:

  Frontend: $OLD_FRONTEND_DOMAIN → $NEW_FRONTEND_DOMAIN
  Backend:  $OLD_BACKEND_DOMAIN → $NEW_BACKEND_DOMAIN

ACM certs in us-gov-west-1 cover the new names. DNS changes are at your
registrar (likely Cloudflare for csrmfc.com). bis3ai.com entries can
stay during the cutover; this script does NOT touch them.
EOF

confirm "Ready to begin domain migration?" y

# ─────────────────────────────────────────────────────────────────────
# Step 1 — Request ACM certs (for review and apply via Terraform)
# ─────────────────────────────────────────────────────────────────────
manual_step "Step 1 — Request ACM certs for new domains:" \
    "cd infra/frontend" \
    "# Check existing certs first:" \
    "aws acm list-certificates --profile $AWS_PROFILE --region $AWS_REGION \\" \
    "    --query 'CertificateSummaryList[?contains(DomainName, \`csrmfc.com\`)]'" \
    "" \
    "# Add to infra/frontend/certs.tf:" \
    "#   resource \"aws_acm_certificate\" \"frontend_new\" {" \
    "#       domain_name       = \"$NEW_FRONTEND_DOMAIN\"" \
    "#       validation_method = \"DNS\"" \
    "#   }" \
    "#   resource \"aws_acm_certificate\" \"backend_new\" {" \
    "#       domain_name       = \"$NEW_BACKEND_DOMAIN\"" \
    "#       validation_method = \"DNS\"" \
    "#   }" \
    "" \
    "terraform plan -out=certs.plan -target=aws_acm_certificate.frontend_new -target=aws_acm_certificate.backend_new" \
    "terraform apply certs.plan"

# ─────────────────────────────────────────────────────────────────────
# Step 2 — Get DNS validation records
# ─────────────────────────────────────────────────────────────────────
manual_step "Step 2 — Get DNS validation records from ACM:" \
    "aws acm describe-certificate \\" \
    "    --certificate-arn \$(terraform -chdir=infra/frontend output -raw frontend_cert_arn) \\" \
    "    --profile $AWS_PROFILE --region $AWS_REGION \\" \
    "    --query 'Certificate.DomainValidationOptions[].ResourceRecord'" \
    "" \
    "aws acm describe-certificate \\" \
    "    --certificate-arn \$(terraform -chdir=infra/frontend output -raw backend_cert_arn) \\" \
    "    --profile $AWS_PROFILE --region $AWS_REGION \\" \
    "    --query 'Certificate.DomainValidationOptions[].ResourceRecord'"

# ─────────────────────────────────────────────────────────────────────
# Step 3 — Add CNAME validation records to Cloudflare (or DNS provider)
# ─────────────────────────────────────────────────────────────────────
manual_step "Step 3 — Add validation CNAMEs to Cloudflare for csrmfc.com:" \
    "Log into Cloudflare dashboard → csrmfc.com → DNS" \
    "Add each _acme-challenge CNAME record from Step 2" \
    "Set Proxy status: DNS only (gray cloud) for validation records" \
    "" \
    "Wait for ACM validation (usually 1-5 min, sometimes up to 30):" \
    "aws acm wait certificate-validated \\" \
    "    --certificate-arn \$(terraform -chdir=infra/frontend output -raw frontend_cert_arn) \\" \
    "    --profile $AWS_PROFILE --region $AWS_REGION"

# ─────────────────────────────────────────────────────────────────────
# Step 4 — Attach certs to ALB / API Gateway domains via Terraform
# ─────────────────────────────────────────────────────────────────────
manual_step "Step 4 — Wire new cert ARNs into ALB + API GW:" \
    "In infra/frontend/alb.tf — add https listener cert for new cert" \
    "In infra/backend/api-domain.tf — add aws_api_gateway_domain_name for $NEW_BACKEND_DOMAIN" \
    "" \
    "cd infra/frontend && terraform plan -out=frontend-domain.plan && terraform apply frontend-domain.plan" \
    "cd infra/backend && terraform plan -out=backend-domain.plan && terraform apply backend-domain.plan"

# ─────────────────────────────────────────────────────────────────────
# Step 5 — Create A/CNAME records in Cloudflare pointing at AWS
# ─────────────────────────────────────────────────────────────────────
manual_step "Step 5 — Point csrmfc.com records at AWS:" \
    "In Cloudflare DNS for csrmfc.com, add:" \
    "  $NEW_FRONTEND_DOMAIN → CNAME → (ALB DNS from terraform output)" \
    "  $NEW_BACKEND_DOMAIN → CNAME → (API GW domain name regional target from terraform output)" \
    "" \
    "Proxy status: DNS only (gray cloud) to let AWS terminate TLS" \
    "" \
    "Wait for DNS propagation:" \
    "dig +short $NEW_FRONTEND_DOMAIN" \
    "dig +short $NEW_BACKEND_DOMAIN"

# ─────────────────────────────────────────────────────────────────────
# Step 6 — Update Cognito callback URLs
# ─────────────────────────────────────────────────────────────────────
manual_step "Step 6 — Update Cognito callback URLs:" \
    "aws cognito-idp describe-user-pool-client \\" \
    "    --user-pool-id $COGNITO_POOL_ID \\" \
    "    --client-id $COGNITO_CLIENT_ID \\" \
    "    --profile $AWS_PROFILE --region $AWS_REGION \\" \
    "    --query 'UserPoolClient.CallbackURLs'" \
    "" \
    "# Add https://$NEW_FRONTEND_DOMAIN/callback — keep old for rollback" \
    "aws cognito-idp update-user-pool-client \\" \
    "    --user-pool-id $COGNITO_POOL_ID \\" \
    "    --client-id $COGNITO_CLIENT_ID \\" \
    "    --callback-urls https://$NEW_FRONTEND_DOMAIN/callback https://$OLD_FRONTEND_DOMAIN/callback \\" \
    "    --profile $AWS_PROFILE --region $AWS_REGION"

# ─────────────────────────────────────────────────────────────────────
# Step 7 — Smoke test new domain
# ─────────────────────────────────────────────────────────────────────
confirm "Smoke test $NEW_FRONTEND_DOMAIN now?" y

step "Testing TLS handshake"
echo | openssl s_client -connect "${NEW_FRONTEND_DOMAIN}:443" -servername "$NEW_FRONTEND_DOMAIN" 2>&1 \
    | grep -E "subject=|issuer=|Verify return code" | head -5

step "Testing HTTP response"
curl -I -s --max-time 10 "https://$NEW_FRONTEND_DOMAIN" | head -10
curl -I -s --max-time 10 "https://$NEW_BACKEND_DOMAIN/audit-logs" | head -5

step "Verifying CORS from new origin"
curl -I -s --max-time 10 \
    -H "Origin: https://$NEW_FRONTEND_DOMAIN" \
    -X OPTIONS "https://$NEW_BACKEND_DOMAIN/audit-logs" | grep -i "access-control"

banner "PHASE 7 COMPLETE"
warn "Old domains ($OLD_FRONTEND_DOMAIN, $OLD_BACKEND_DOMAIN) still live for rollback."
info "After validation window (recommend 7 days), decommission bis3ai.com entries separately."
info "Next: ./scripts/deploy/08-verify.sh"
