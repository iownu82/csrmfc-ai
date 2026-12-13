#!/usr/bin/env bash
# scripts/deploy/04-apply-migrations.sh
#
# Phase 4 — Database migrations 001 through 005. FULLY AUTOMATED (with
# confirmation prompts between each migration).
#
# Also creates the per-role Postgres users (audit_app, poam_app, sprs_app)
# matching the passwords in the Secrets Manager secrets from Phase 2.

set -euo pipefail
source "$(dirname "$0")/lib/common.sh"
load_config

banner "PHASE 4 — DATABASE MIGRATIONS 001-005"
verify_aws_auth

secret_arns_file="$(dirname "$0")/.secret-arns.env"
if [[ ! -f "$secret_arns_file" ]]; then
    err "Missing $secret_arns_file — run ./scripts/deploy/02-create-secrets.sh first"
    exit 1
fi
# shellcheck disable=SC1090
source "$secret_arns_file"

# ─────────────────────────────────────────────────────────────────────
# Get master connection details from RDS + Secrets Manager
# ─────────────────────────────────────────────────────────────────────
step "Fetching RDS endpoint"
if [[ -n "${PGHOST_OVERRIDE:-}" ]]; then
    PGHOST="$PGHOST_OVERRIDE"
    info "Using PGHOST_OVERRIDE: $PGHOST (SSM tunnel or similar)"
else
    PGHOST=$(aws rds describe-db-instances \
        --db-instance-identifier "$RDS_INSTANCE_ID" \
        --query 'DBInstances[0].Endpoint.Address' --output text \
        --profile "$AWS_PROFILE" --region "$AWS_REGION")
fi
ok "Endpoint: $PGHOST"

step "Fetching master credentials"
master_secret_arn=$(aws rds describe-db-instances \
    --db-instance-identifier "$RDS_INSTANCE_ID" \
    --query 'DBInstances[0].MasterUserSecret.SecretArn' --output text \
    --profile "$AWS_PROFILE" --region "$AWS_REGION")

if [[ "$master_secret_arn" == "None" || -z "$master_secret_arn" ]]; then
    err "RDS does not have AWS-managed master secret. See RDS-IMPORT.md §2."
    exit 1
fi

creds_json=$(aws secretsmanager get-secret-value \
    --secret-id "$master_secret_arn" \
    --query SecretString --output text \
    --profile "$AWS_PROFILE" --region "$AWS_REGION")
export PGUSER=$(echo "$creds_json" | jq -r .username)
export PGPASSWORD=$(echo "$creds_json" | jq -r .password)
export PGDATABASE=csrmfc
export PGSSLMODE=require
ok "Master creds fetched (PGUSER=$PGUSER)"

trap 'unset PGPASSWORD' EXIT

# ─────────────────────────────────────────────────────────────────────
# Smoke test the connection
# ─────────────────────────────────────────────────────────────────────
step "Testing connection"
if ! psql "host=$PGHOST port=5432 user=$PGUSER dbname=$PGDATABASE sslmode=require" \
         -c "SELECT version();" >&2; then
    err "psql connection failed. Check security group + VPC + master creds."
    exit 1
fi
ok "Connected to $PGHOST"

# ─────────────────────────────────────────────────────────────────────
# Apply migrations in order
# ─────────────────────────────────────────────────────────────────────
mig_dir="$(git rev-parse --show-toplevel)/backend-lambdas/_shared/migrations"
migrations=(
    001_audit_logs.sql
    002_poam.sql
    003_sprs.sql
    004_audit_log_hash_chain.sql
    005_poam_sequence_defender.sql
)

for m in "${migrations[@]}"; do
    f="$mig_dir/$m"
    if [[ ! -f "$f" ]]; then
        err "Migration file missing: $f"
        exit 1
    fi
    banner "Applying $m"
    confirm "Apply $m against $PGHOST / $PGDATABASE?"
    psql "host=$PGHOST port=5432 user=$PGUSER dbname=$PGDATABASE sslmode=require" \
        -v ON_ERROR_STOP=1 \
        -f "$f"
    ok "$m applied"
done

# ─────────────────────────────────────────────────────────────────────
# Set per-role passwords (match Secrets Manager values from Phase 2)
# ─────────────────────────────────────────────────────────────────────
banner "Setting per-role passwords to match Secrets Manager"
for role in "${DB_ROLES[@]}"; do
    role_upper="$(printf "%s" "$role" | tr "[:lower:]" "[:upper:]")"
    role_upper="${role_upper//-/_}"
    secret_var="SECRET_ARN_${role_upper}"
    secret_arn="${!secret_var:-}"
    if [[ -z "$secret_arn" ]]; then
        err "Missing env var $secret_var — did Phase 2 run?"
        exit 1
    fi
    step "Setting password for role $role (from $secret_var)"
    role_pass=$(aws secretsmanager get-secret-value \
        --secret-id "$secret_arn" \
        --query SecretString --output text \
        --profile "$AWS_PROFILE" --region "$AWS_REGION" | jq -r .password)
    psql "host=$PGHOST port=5432 user=$PGUSER dbname=$PGDATABASE sslmode=require" \
        -v ON_ERROR_STOP=1 \
        -c "ALTER ROLE $role WITH LOGIN PASSWORD '$role_pass'" >/dev/null
    ok "Password set for $role"
done

# ─────────────────────────────────────────────────────────────────────
# Verification queries
# ─────────────────────────────────────────────────────────────────────
banner "POST-MIGRATION VERIFICATION"

step "C-3: three roles exist"
psql "host=$PGHOST port=5432 user=$PGUSER dbname=$PGDATABASE sslmode=require" \
    -c "SELECT rolname FROM pg_roles WHERE rolname IN ('audit_app', 'poam_app', 'sprs_app')"

step "M-2: next_poam_number is SECURITY DEFINER"
psql "host=$PGHOST port=5432 user=$PGUSER dbname=$PGDATABASE sslmode=require" \
    -c "SELECT proname, prosecdef, proconfig FROM pg_proc WHERE proname = 'next_poam_number'"

step "C-4: audit_log has hash chain columns"
psql "host=$PGHOST port=5432 user=$PGUSER dbname=$PGDATABASE sslmode=require" \
    -c "SELECT column_name FROM information_schema.columns WHERE table_name = 'audit_log' AND column_name IN ('previous_hash', 'entry_hash')"

step "M-2: poam_app lost INSERT/UPDATE on poam_sequence"
psql "host=$PGHOST port=5432 user=$PGUSER dbname=$PGDATABASE sslmode=require" \
    -c "SELECT privilege_type FROM information_schema.role_table_grants WHERE grantee = 'poam_app' AND table_name = 'poam_sequence'"

banner "PHASE 4 COMPLETE"
info "Next: ./scripts/deploy/05-lambda-redeploy.sh"
