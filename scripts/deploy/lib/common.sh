#!/usr/bin/env bash
# scripts/deploy/lib/common.sh
#
# Shared helpers for every deploy-phase script. Source this file from each
# phase script — do not run directly.
#
#   source "$(dirname "$0")/lib/common.sh"
#
# Design principles:
#   - Every write-side action requires an explicit confirmation
#   - Every AWS CLI invocation uses --profile + --region from config.env
#   - Nothing proceeds silently; every step either prints what it did or
#     prints why it refused
#   - Colored output goes to stderr so stdout stays script-pipeable

set -euo pipefail

# ─────────────────────────────────────────────────────────────────────
# Colors
# ─────────────────────────────────────────────────────────────────────
if [[ -t 2 ]]; then
    C_RED='\033[0;31m'
    C_GREEN='\033[0;32m'
    C_YELLOW='\033[0;33m'
    C_BLUE='\033[0;34m'
    C_PURPLE='\033[0;35m'
    C_CYAN='\033[0;36m'
    C_BOLD='\033[1m'
    C_RESET='\033[0m'
else
    C_RED='' C_GREEN='' C_YELLOW='' C_BLUE='' C_PURPLE='' C_CYAN='' C_BOLD='' C_RESET=''
fi

# ─────────────────────────────────────────────────────────────────────
# Output helpers (all go to stderr)
# ─────────────────────────────────────────────────────────────────────
banner() {
    local title="$1"
    echo >&2
    printf "${C_BOLD}${C_PURPLE}══════════════════════════════════════════════════════════════════${C_RESET}\n" >&2
    printf "${C_BOLD}${C_PURPLE}  ${title}${C_RESET}\n" >&2
    printf "${C_BOLD}${C_PURPLE}══════════════════════════════════════════════════════════════════${C_RESET}\n" >&2
    echo >&2
}

info()    { printf "${C_BLUE}[i]${C_RESET} %s\n" "$*" >&2; }
warn()    { printf "${C_YELLOW}[!]${C_RESET} %s\n" "$*" >&2; }
err()     { printf "${C_RED}[x]${C_RESET} %s\n" "$*" >&2; }
ok()      { printf "${C_GREEN}[✓]${C_RESET} %s\n" "$*" >&2; }
step()    { printf "${C_CYAN}[→]${C_RESET} %s\n" "$*" >&2; }

# ─────────────────────────────────────────────────────────────────────
# Config loading
# ─────────────────────────────────────────────────────────────────────
load_config() {
    local script_dir="$(cd "$(dirname "${BASH_SOURCE[1]}")" && pwd)"
    local config_file="${script_dir}/config.env"

    if [[ ! -f "$config_file" ]]; then
        err "Missing $config_file"
        warn "Copy config.env.example to config.env and fill in your account values first."
        exit 1
    fi

    # shellcheck disable=SC1090
    set -a
    source "$config_file"
    set +a

    # Required vars
    local required=(
        AWS_ACCOUNT_ID AWS_REGION AWS_PROFILE ENVIRONMENT
        RDS_INSTANCE_ID COGNITO_POOL_ID COGNITO_CLIENT_ID
        KMS_KEY_ALIAS GITHUB_OWNER GITHUB_REPO
    )
    for v in "${required[@]}"; do
        if [[ -z "${!v:-}" ]]; then
            err "Required config var not set: $v"
            exit 1
        fi
    done
}

# ─────────────────────────────────────────────────────────────────────
# Confirmation prompts
# ─────────────────────────────────────────────────────────────────────
confirm() {
    local prompt="${1:-Proceed?}"
    local default="${2:-n}"
    local answer
    while true; do
        if [[ "$default" == "y" ]]; then
            printf "${C_YELLOW}${prompt} [Y/n]:${C_RESET} " >&2
        else
            printf "${C_YELLOW}${prompt} [y/N]:${C_RESET} " >&2
        fi
        read -r answer
        answer="${answer:-$default}"
        case "$(printf "%s" "$answer" | tr "[:upper:]" "[:lower:]")" in
            y|yes) return 0 ;;
            n|no)  err "Aborted by user."; exit 1 ;;
        esac
    done
}

# ─────────────────────────────────────────────────────────────────────
# AWS auth check
# ─────────────────────────────────────────────────────────────────────
verify_aws_auth() {
    local who
    if ! who="$(aws sts get-caller-identity \
                    --profile "$AWS_PROFILE" --region "$AWS_REGION" \
                    --output text --query Arn 2>/dev/null)"; then
        err "AWS auth failed for profile=$AWS_PROFILE region=$AWS_REGION"
        warn "Run: aws configure --profile $AWS_PROFILE"
        exit 1
    fi
    ok "AWS auth OK: $who"
}

# ─────────────────────────────────────────────────────────────────────
# Command existence
# ─────────────────────────────────────────────────────────────────────
check_cmd() {
    if ! command -v "$1" >/dev/null 2>&1; then
        err "Required command missing: $1"
        exit 1
    fi
}

# ─────────────────────────────────────────────────────────────────────
# Lambda names (matches _shared/infra/data.tf backend_lambda_names)
# ─────────────────────────────────────────────────────────────────────
DATA_LAMBDA_NAMES=(
    bis3-defense-audit-logs
    bis3-defense-poam
    bis3-defense-sprs
)

# Per-role DB usernames (matches _shared/db.py EXPECTED_DB_ROLE allowlist
# and C-3 split secrets)
DB_ROLES=(
    audit_app
    poam_app
    sprs_app
)

# ─────────────────────────────────────────────────────────────────────
# "Manual-step" helper — prints commands + plan review checklist
# ─────────────────────────────────────────────────────────────────────
manual_step() {
    local title="$1"
    shift
    warn "This phase CANNOT be automated by this script per your standing"
    warn "instruction ('GovCloud writes stay manual')."
    echo >&2
    printf "${C_BOLD}%s${C_RESET}\n" "$title" >&2
    echo >&2
    printf "${C_GREEN}Commands to run (copy-paste into your shell):${C_RESET}\n" >&2
    printf "─────────────────────────────────────────────────────\n" >&2
    for line in "$@"; do
        printf "  %s\n" "$line" >&2
    done
    printf "─────────────────────────────────────────────────────\n" >&2
}
