#!/usr/bin/env bash
# scripts/deploy/02-create-secrets.sh
#
# Phase 2 — Secrets Manager per-role creds (C-3). FULLY AUTOMATED.
#
# For each DB role in C-3 (audit_app, poam_app, sprs_app):
#   1. Generate 32-byte URL-safe random password
#   2. Create Secrets Manager secret encrypted with the platform CMK
#   3. Print the ARN for Phase 5's sam deploy
#
# Idempotent: if a secret with the same name already exists, we skip
# (with a warning) rather than overwriting.
#
# Secret format (IA-5 rotation): the Secrets Manager single-user rotation
# function requires engine/host/port/dbname alongside username/password:
#   {"engine":"postgres","host":"<rds endpoint>","port":5432,
#    "dbname":"<db>","username":"<role>","password":"<pw>"}
# db.py reads only username/password, so the extra keys are harmless to it.
#
# Usage:
#   ./02-create-secrets.sh                        create missing secrets (full format)
#   ./02-create-secrets.sh --add-rotation-fields  add engine/host/port/dbname to the
#                                                 EXISTING secrets; username/password
#                                                 are preserved unchanged (Dec 20 step,
#                                                 required before enabling rotation)

set -euo pipefail
source "$(dirname "$0")/lib/common.sh"
load_config

banner "PHASE 2 — SECRETS MANAGER SETUP (C-3 per-role DB creds)"
verify_aws_auth

DB_NAME="${DB_NAME:-csrmfc}"   # matches the DbName default in the SAM templates
secret_name_prefix="bis3-defense/${ENVIRONMENT}/rds"

# Resolve the RDS endpoint once; it is written into each secret for rotation.
step "Resolving RDS endpoint for ${RDS_INSTANCE_ID}"
read -r DB_HOST DB_PORT < <(aws rds describe-db-instances \
    --db-instance-identifier "$RDS_INSTANCE_ID" \
    --query 'DBInstances[0].Endpoint.[Address,Port]' --output text \
    --profile "$AWS_PROFILE" --region "$AWS_REGION")
[[ -n "$DB_HOST" && "$DB_HOST" != "None" && -n "$DB_PORT" ]] || { warn "Could not resolve RDS endpoint"; exit 1; }
ok "RDS endpoint resolved (port ${DB_PORT}, dbname ${DB_NAME})"

if [[ "${1:-}" == "--add-rotation-fields" ]]; then
    confirm "Add engine/host/port/dbname to the ${#DB_ROLES[@]} EXISTING secrets for ${ENVIRONMENT} (passwords unchanged)?"
    for role in "${DB_ROLES[@]}"; do
        secret_name="${secret_name_prefix}/${role}"
        step "Updating $secret_name"
        # Read, merge and write without ever printing the secret value.
        current=$(aws secretsmanager get-secret-value --secret-id "$secret_name" \
            --query SecretString --output text \
            --profile "$AWS_PROFILE" --region "$AWS_REGION")
        merged=$(jq -c --arg h "$DB_HOST" --argjson port "$DB_PORT" --arg db "$DB_NAME" \
            'if (.username|type)=="string" and (.password|type)=="string"
             then . + {engine:"postgres", host:$h, port:$port, dbname:$db}
             else error("secret is missing username/password") end' <<<"$current")
        aws secretsmanager put-secret-value --secret-id "$secret_name" \
            --secret-string "$merged" \
            --profile "$AWS_PROFILE" --region "$AWS_REGION" --output text --query VersionId >/dev/null
        unset current merged
        keys=$(aws secretsmanager get-secret-value --secret-id "$secret_name" \
            --query SecretString --output text \
            --profile "$AWS_PROFILE" --region "$AWS_REGION" | jq -c 'keys')
        ok "$secret_name now has keys: $keys"
    done
    banner "ROTATION FIELDS ADDED"
    info "Next: terraform apply in infra/backend (secrets-rotation.tf), then verify RotationEnabled=true"
    exit 0
fi

confirm "Create (or reuse) 3 secrets in Secrets Manager for ${ENVIRONMENT}?"

arns=()

for role in "${DB_ROLES[@]}"; do
    secret_name="${secret_name_prefix}/${role}"
    step "Checking $secret_name"

    existing_arn=$(aws secretsmanager list-secrets \
        --filters "Key=name,Values=${secret_name}" \
        --query 'SecretList[0].ARN' --output text \
        --profile "$AWS_PROFILE" --region "$AWS_REGION" 2>/dev/null || echo "")

    if [[ -n "$existing_arn" && "$existing_arn" != "None" ]]; then
        warn "Already exists: $existing_arn (skipping creation)"
        arns+=("$existing_arn")
        continue
    fi

    # Generate 32-byte CSPRNG password, URL-safe, no padding
    password=$(openssl rand -base64 48 | tr -d '/=+' | head -c 32)
    secret_json=$(jq -nc --arg u "$role" --arg p "$password" \
                     --arg h "$DB_HOST" --argjson port "$DB_PORT" --arg db "$DB_NAME" \
                     '{engine: "postgres", host: $h, port: $port, dbname: $db,
                       username: $u, password: $p}')

    step "Creating $secret_name"
    new_arn=$(aws secretsmanager create-secret \
        --name "$secret_name" \
        --description "RDS per-role creds for ${role} (C-3 split)" \
        --secret-string "$secret_json" \
        --kms-key-id "$KMS_KEY_ALIAS" \
        --tags '[{"Key":"Role","Value":"'"${role}"'"},{"Key":"Environment","Value":"'"${ENVIRONMENT}"'"},{"Key":"Compliance","Value":"C-3+IA-5+AC-6"}]' \
        --profile "$AWS_PROFILE" --region "$AWS_REGION" \
        --output text --query ARN)
    ok "Created: $new_arn"
    arns+=("$new_arn")
done

# ─────────────────────────────────────────────────────────────────────
# Also need to actually CREATE these roles in Postgres with the matching
# passwords. That happens in Phase 4 (migrations) using the connection
# info from these secrets. We can't do it here because RDS isn't under
# Terraform management yet (that's Phase 3).
# ─────────────────────────────────────────────────────────────────────

banner "PHASE 2 COMPLETE"
info "Secret ARNs (save these for Phase 5 sam deploy):"
for i in "${!DB_ROLES[@]}"; do
    printf "  ${C_CYAN}%-15s${C_RESET} %s\n" "${DB_ROLES[$i]}:" "${arns[$i]}" >&2
done

# Write ARNs to a file the other scripts can source
out_file="$(dirname "$0")/.secret-arns.env"
{
    echo "# Generated by 02-create-secrets.sh at $(date -u)"
    echo "# DO NOT COMMIT"
    for i in "${!DB_ROLES[@]}"; do
        role_upper="$(printf "%s" "${DB_ROLES[$i]}" | tr "[:lower:]" "[:upper:]")"
        role_upper="${role_upper//-/_}"
        echo "SECRET_ARN_${role_upper}=${arns[$i]}"
    done
} > "$out_file"
chmod 600 "$out_file"
ok "ARNs written to $out_file (mode 600)"

info "Next: ./scripts/deploy/03-rds-import.sh"
