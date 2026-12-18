#!/usr/bin/env bash
# scripts/deploy/12-dec20-maintenance.sh
#
# Dec 20 deploy-day orchestrator. Operator-run, interactive. Every write
# shows its Terraform plan / CloudFormation changeset first and requires an
# explicit confirm; nothing is auto-applied.
#
# Groups (run in order; --resume-from starts at a later group):
#   A  Pre-flight (read-only)
#   B  Secrets format update (--add-rotation-fields)
#   C  Migration Lambda cycle (build, apply, dry run, run, tag check, destroy)
#      -> then STOPS: PR #25 must be admin-merged and CI-deployed by hand
#   D  SAM redeploys: audit-logs, poam, sprs   (assumes PR #25 merged + CI deploy done)
#   E  Terraform applies: bootstrap (Object Lock), polish (backup plan),
#      backend DynamoDB VPC endpoint (skipped if not yet in code)
#   F  Rotation Lambda: SAM deploy schedules OFF -> tag gate -> schedules ON
#   G  Threat-intel bootstrap (table, stack, stage redeploy, fetch, read)
#   I  RDS parameter-group drift assertion (targeted plan must be empty)
#   J  Final verification
#   (Group H, the KMS alias rename, was dropped: the alias never existed in
#    AWS. Its code-only part ships as a separate PR.)
#
# Usage:
#   ./12-dec20-maintenance.sh [--dry-run] [--resume-from <A..J>] [--skip-rds-drift]
#   ./12-dec20-maintenance.sh --smoke-login      # only the auth-login smoke test
#
#   --dry-run         run every read-only check and every plan; print, but
#                     do not run, any write (apply / deploy / invoke / tag)
#   --resume-from G   start at group G (after a failure or the Group C stop)
#   --skip-rds-drift  skip Group I
#   --only G          run just group G (e.g. re-run a verification group)
#
# Audit log: docs/audits/deploy-day-dec20-<YYYYmmdd-HHMMSS>.log (gitignored).
# The AWS account ID and email addresses are redacted as each line is written. Secret VALUES are
# never read into the log: secret checks print key names only, and the
# smoke-test JWT / login email are prompted for, used, and never logged.
#
# All AWS calls use AWS_PROFILE / AWS_REGION from config.env (exported by
# load_config); Terraform and SAM pick up the same variables.

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"
load_config

REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
ENV="$ENVIRONMENT"

# ── Arguments ────────────────────────────────────────────────────────────
DRY_RUN=0
RESUME_FROM="A"
SKIP_RDS_DRIFT=0
SMOKE_LOGIN_ONLY=0
ONLY=""
GROUP_ORDER="A B C D E F G I J"

usage() { sed -n '2,34p' "$0" | sed 's/^# \{0,1\}//'; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dry-run)        DRY_RUN=1 ;;
        --resume-from)    RESUME_FROM="$(printf '%s' "${2:-}" | tr '[:lower:]' '[:upper:]')"; shift ;;
        --skip-rds-drift) SKIP_RDS_DRIFT=1 ;;
        --only)           ONLY="$(printf '%s' "${2:-}" | tr '[:lower:]' '[:upper:]')"; RESUME_FROM="$ONLY"; shift ;;
        --smoke-login)    SMOKE_LOGIN_ONLY=1 ;;
        -h|--help)        usage; exit 0 ;;
        *) err "Unknown argument: $1"; usage; exit 2 ;;
    esac
    shift
done

if [[ "$RESUME_FROM" == "H" ]]; then
    err "Group H was removed (the KMS alias it renamed never existed). Resume from I."
    exit 2
fi
case " $GROUP_ORDER " in
    *" $RESUME_FROM "*) ;;
    *) err "--resume-from must be one of: $GROUP_ORDER"; exit 2 ;;
esac

# ── Audit log (redacted) ─────────────────────────────────────────────────
mkdir -p "$REPO_ROOT/docs/audits"
LOG="$REPO_ROOT/docs/audits/deploy-day-dec20-$(date +%Y%m%d-%H%M%S).log"
: > "$LOG"
chmod 600 "$LOG"
PLAN_DIR="$(mktemp -d)"          # 0700; plan files can contain sensitive values
CURRENT_GROUP="(start)"
STOPPED_FOR_PR25=0
PASS=0
WARN=0
SMOKE_JWT=""
STARTED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

redact() { sed -E -e "s/${AWS_ACCOUNT_ID}/<ACCOUNT>/g" \
                  -e 's/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/<EMAIL>/g'; }
ts()     { date -u +%Y-%m-%dT%H:%M:%SZ; }
log()    { printf '%s %s\n' "$(ts)" "$*" | redact >> "$LOG"; }
note()   { info "$*"; log "INFO  $*"; }
pass()   { ok "$*";   log "PASS  $*"; PASS=$((PASS + 1)); }
warning(){ warn "$*"; log "WARN  $*"; WARN=$((WARN + 1)); }
# wpass: success of a WRITE step (or a check that depends on one). In a dry
# run nothing was executed, so say so instead of reporting a pass.
wpass()  { if [[ $DRY_RUN -eq 1 ]]; then info "(dry-run, not executed) $*"; log "DRYRUN $*"; else pass "$*"; fi; }

on_exit() {
    local rc=$?
    rm -rf "$PLAN_DIR"
    SMOKE_JWT=""
    for d in audit-logs poam sprs threat-intel-feed; do cleanup_shared_copy "$d" 2>/dev/null || true; done
    if [[ $rc -ne 0 ]]; then
        err "FAILED in group $CURRENT_GROUP"
        log "FAIL  group=$CURRENT_GROUP exit=$rc"
        printf "${C_BOLD}RESUME WITH: %s --resume-from %s${C_RESET}\n" "$0" "$CURRENT_GROUP" >&2
        log "RESUME WITH: --resume-from $CURRENT_GROUP"
    fi
    printf "${C_BOLD}Audit log: %s${C_RESET}\n" "$LOG" >&2
}
trap on_exit EXIT

# fail <msg>: stop the run (resume message comes from the EXIT trap). In a
# dry run, checks that depend on skipped writes are reported, not fatal.
fail() {
    if [[ $DRY_RUN -eq 1 ]]; then
        warning "(dry-run) would fail: $*"
        return 0
    fi
    err "$*"
    log "FAIL  $*"
    exit 1
}

# ask <prompt>: interactive confirm (common.sh confirm exits on "no").
ask() {
    log "CONFIRM? $1"
    if [[ $DRY_RUN -eq 1 ]]; then
        info "(dry-run) would ask: $1"
        return 0
    fi
    confirm "$1"
    log "CONFIRMED $1"
}

# ro <cmd...>: read-only command; always runs. Live output to the terminal,
# redacted copy to the log. Output kept in $RUN_OUT for parsing.
RUN_OUT="$PLAN_DIR/last.out"
ro() {
    log "RUN   $*"
    local had_e=0 rc
    [[ $- == *e* ]] && had_e=1
    set +e
    "$@" 2>&1 | tee "$RUN_OUT"
    rc=${PIPESTATUS[0]}
    [[ $had_e -eq 1 ]] && set -e     # restore the caller's errexit state
    redact < "$RUN_OUT" >> "$LOG"
    log "EXIT  $rc"
    return "$rc"
}

# rw <cmd...>: write command; skipped (printed) in a dry run.
rw() {
    if [[ $DRY_RUN -eq 1 ]]; then
        info "(dry-run) would run: $*"
        log "DRYRUN $*"
        : > "$RUN_OUT"
        return 0
    fi
    ro "$@"
}

group() {
    CURRENT_GROUP="$1"
    banner "GROUP $1: $2"
    log "===== GROUP $1: $2 ====="
}

# ── Helpers: Terraform ──────────────────────────────────────────────────
# tf_plan_apply <stack> <label> [targets...]: plan -out, show, confirm, apply.
tf_plan_apply() {
    local stack="$1" label="$2"; shift 2
    local dir="$REPO_ROOT/infra/$stack" plan="$PLAN_DIR/${stack}-${label}.tfplan"
    local targets=() t
    for t in "$@"; do targets+=("-target=$t"); done
    local lock=()
    [[ $DRY_RUN -eq 1 ]] && lock=(-lock=false)
    ro terraform -chdir="$dir" plan -input=false -no-color ${lock[@]+"${lock[@]}"} ${targets[@]+"${targets[@]}"} -out="$plan" \
        || { fail "terraform plan failed: $stack ($label)"; return 0; }
    if grep -q "No changes." "$RUN_OUT"; then
        pass "$stack ($label): plan has no changes; nothing to apply"
        return 0
    fi
    grep -E "will be|must be|Plan:" "$RUN_OUT" >&2 || true
    ask "Apply this plan to infra/$stack ($label)?"
    rw terraform -chdir="$dir" apply -input=false -no-color "$plan" || fail "terraform apply failed: $stack ($label)"
    wpass "$stack ($label): applied"
}

# ── Helpers: SAM / CloudFormation ───────────────────────────────────────
SHARED_COPIES="$PLAN_DIR/shared-copies"
copy_shared() {   # bundle _shared/*.py into the function dir (per DEPLOY.md; never committed)
    local d="$REPO_ROOT/backend-lambdas/$1" f
    for f in "$REPO_ROOT"/backend-lambdas/_shared/*.py; do
        if [[ ! -e "$d/$(basename "$f")" ]]; then
            cp "$f" "$d/"
            echo "$d/$(basename "$f")" >> "$SHARED_COPIES"
        fi
    done
}
cleanup_shared_copy() {
    [[ -f "$SHARED_COPIES" ]] || return 0
    local f
    while read -r f; do
        case "$f" in */backend-lambdas/"$1"/*) rm -f "$f" ;; esac
    done < "$SHARED_COPIES"
}

template_params() {   # parameter names declared by a SAM template
    sed -n '/^Parameters:/,/^[A-Z][A-Za-z]*:$/p' "$1" | grep -E '^  [A-Z][A-Za-z0-9]*:$' | tr -d ' :'
}

stack_params() {      # existing stack parameters as Key=Value lines
    aws cloudformation describe-stacks --stack-name "$1" \
        --query 'Stacks[0].Parameters[].[ParameterKey,ParameterValue]' --output text 2>/dev/null \
        | awk -F'\t' '{print $1"="$2}'
}

stack_param() {       # one parameter value from an existing stack
    stack_params "$1" | awk -F= -v k="$2" '$1==k {sub(/^[^=]*=/, ""); print; exit}'
}

# sam_deploy <dir> <stack> <Key=Value...>: build, create changeset (no
# execute), show it, confirm, execute, wait.
sam_deploy() {
    local name="$1" stack="$2"; shift 2
    local dir="$REPO_ROOT/backend-lambdas/$name"
    ro sam build --template-file "$dir/template.yaml" --build-dir "$PLAN_DIR/sam-$name" \
        || fail "sam build failed: $name"
    if [[ $DRY_RUN -eq 1 ]]; then
        info "(dry-run) would create + review + execute a changeset on $stack with: $*"
        log "DRYRUN sam deploy $stack $*"
        return 0
    fi
    ro sam deploy --template-file "$PLAN_DIR/sam-$name/template.yaml" --stack-name "$stack" \
        --region "$AWS_REGION" --resolve-s3 --capabilities CAPABILITY_IAM CAPABILITY_NAMED_IAM \
        --no-execute-changeset --no-fail-on-empty-changeset \
        --parameter-overrides "$@" \
        || fail "sam deploy (changeset) failed: $name"
    local cs
    cs="$(grep -oE 'arn:aws[a-z-]*:cloudformation:[^ ]*:changeSet/[^ ]*' "$RUN_OUT" | head -1 || true)"
    if [[ -z "$cs" ]]; then
        pass "$stack: no changes to deploy"
        return 0
    fi
    ask "Execute this CloudFormation changeset on $stack?"
    local before
    before="$(aws cloudformation describe-stacks --stack-name "$stack" --query 'Stacks[0].StackStatus' --output text 2>/dev/null || echo NEW)"
    rw aws cloudformation execute-change-set --change-set-name "$cs" || fail "execute-change-set failed: $stack"
    if [[ "$before" == "NEW" || "$before" == "REVIEW_IN_PROGRESS" ]]; then
        rw aws cloudformation wait stack-create-complete --stack-name "$stack" || fail "stack create failed: $stack"
    else
        rw aws cloudformation wait stack-update-complete --stack-name "$stack" || fail "stack update failed: $stack"
    fi
    wpass "$stack: deployed"
}

# ── Helpers: lookups ─────────────────────────────────────────────────────
APP_ROLES="audit_app poam_app sprs_app"
secret_name() { echo "bis3-defense/${ENV}/rds/$1"; }
secret_arn()  { aws secretsmanager describe-secret --secret-id "$(secret_name "$1")" --query ARN --output text; }
dlq_arn() {
    local url
    url="$(aws sqs get-queue-url --queue-name "bis3-defense-lambda-dlq-${ENV}" --query QueueUrl --output text)"
    aws sqs get-queue-attributes --queue-url "$url" --attribute-names QueueArn --query Attributes.QueueArn --output text
}
kms_arn()     { aws kms describe-key --key-id "$KMS_KEY_ALIAS" --query KeyMetadata.Arn --output text; }
data_api_url() { echo "https://${SHARED_API_ID}.execute-api.${AWS_REGION}.amazonaws.com/dev"; }

# secret_keys <role>: key NAMES of the secret JSON. The value only ever
# exists inside this pipe; it is never written to a variable, file or log.
secret_keys() {
    aws secretsmanager get-secret-value --secret-id "$(secret_name "$1")" \
        --query SecretString --output text | jq -r 'fromjson | keys | join(",")'
}

# assert_tags <role>: DbRoleProvisioned=true, DbRoleName=<role>, DbRoleProvisionedAt set.
assert_tags() {
    local role="$1" tags prov name at
    tags="$(aws secretsmanager describe-secret --secret-id "$(secret_name "$role")" --query Tags --output json)"
    prov="$(jq -r '(map(select(.Key=="DbRoleProvisioned"))[0].Value) // ""' <<<"$tags")"
    name="$(jq -r '(map(select(.Key=="DbRoleName"))[0].Value) // ""' <<<"$tags")"
    at="$(jq -r '(map(select(.Key=="DbRoleProvisionedAt"))[0].Value) // ""' <<<"$tags")"
    if [[ "$prov" == "true" && "$name" == "$role" && -n "$at" ]]; then
        pass "$(secret_name "$role"): DbRoleProvisioned=true DbRoleName=$name DbRoleProvisionedAt=$at"
        return 0
    fi
    fail "$(secret_name "$role"): tags not provisioned (DbRoleProvisioned='$prov' DbRoleName='$name' DbRoleProvisionedAt='$at')"
}

# invoke <function> <payload-json> <outfile>: assert StatusCode 200 AND no FunctionError.
invoke() {
    local fn="$1" payload="$2" out="$3" meta
    if [[ $DRY_RUN -eq 1 ]]; then
        info "(dry-run) would invoke $fn with $payload"
        log "DRYRUN invoke $fn $payload"
        echo '{}' > "$out"
        return 0
    fi
    log "RUN   aws lambda invoke $fn payload=$payload"
    meta="$(aws lambda invoke --function-name "$fn" --cli-binary-format raw-in-base64-out \
        --payload "$payload" "$out" --query '{s:StatusCode,e:FunctionError}' --output json)" \
        || fail "invoke failed: $fn"
    redact < "$out" >> "$LOG"; echo >> "$LOG"
    if [[ "$(jq -r .s <<<"$meta")" != "200" || "$(jq -r '.e // ""' <<<"$meta")" != "" ]]; then
        jq . "$out" >&2 || cat "$out" >&2
        fail "$fn: StatusCode=$(jq -r .s <<<"$meta") FunctionError=$(jq -r '.e // "none"' <<<"$meta")"
    fi
    wpass "$fn: StatusCode 200, no FunctionError"
}

# ── Helpers: smoke tests (secrets never logged) ──────────────────────────
need_jwt() {
    [[ -n "$SMOKE_JWT" ]] && return 0
    if [[ $DRY_RUN -eq 1 ]]; then return 0; fi
    warn "Paste an ID token from a fresh MFA login to the app (SMOKE_JWT)."
    warn "It is used for this run only: never logged, never written to disk."
    printf "SMOKE_JWT: " >&2
    read -rs SMOKE_JWT
    echo >&2
    [[ -n "$SMOKE_JWT" ]] || fail "no SMOKE_JWT provided"
    log "INFO  SMOKE_JWT provided by operator (value not logged)"
}

# api <METHOD> <url> [json-body]: authenticated call; prints body, sets HTTP_CODE.
HTTP_CODE=""
api() {
    local method="$1" url="$2" body="${3:-}" out="$PLAN_DIR/api.out"
    log "RUN   $method $url (Authorization: Bearer <redacted>)"
    if [[ $DRY_RUN -eq 1 ]]; then HTTP_CODE="dry-run"; echo '{}'; return 0; fi
    local args=(-s -o "$out" -w '%{http_code}' --max-time 30 -X "$method"
                -H "Authorization: Bearer $SMOKE_JWT" -H "Content-Type: application/json")
    [[ -n "$body" ]] && args+=(--data "$body")
    HTTP_CODE="$(curl "${args[@]}" "$url")"
    log "HTTP  $HTTP_CODE"
    cat "$out"
}

smoke_login() {
    # SRP step 1 only: proves API Gateway -> auth-login -> Cognito works and
    # returns the PASSWORD_VERIFIER challenge. No password is sent; srpA is a
    # random value below the SRP prime (any nonzero A mod N is accepted).
    local email srp_a code out="$PLAN_DIR/login.out"
    if [[ $DRY_RUN -eq 1 ]]; then info "(dry-run) would POST /auth/login (SRP step 1)"; log "DRYRUN POST /auth/login"; return 0; fi
    printf "Smoke-test login email (not logged): " >&2
    read -r email
    [[ -n "$email" ]] || fail "no email provided"
    srp_a="1$(openssl rand -hex 383)"
    log "RUN   POST https://${NEW_BACKEND_DOMAIN}/auth/login (email/srpA redacted)"
    code="$(curl -s -o "$out" -w '%{http_code}' --max-time 30 -X POST \
        -H "Content-Type: application/json" \
        --data "$(jq -nc --arg e "$email" --arg a "$srp_a" '{email:$e, srpA:$a}')" \
        "https://${NEW_BACKEND_DOMAIN}/auth/login")"
    email=""
    local challenge
    challenge="$(jq -r '.challenge // .ChallengeName // empty' "$out" 2>/dev/null || true)"
    rm -f "$out"
    log "HTTP  $code challenge=${challenge:-none}"
    if [[ "$code" == "200" && -n "$challenge" ]]; then
        pass "auth-login: 200 + ChallengeName=$challenge"
    else
        fail "auth-login smoke test: HTTP $code, ChallengeName='${challenge:-none}'"
    fi
}

# ── Expected state ──────────────────────────────────────────────────────
EXPECTED_LAMBDAS="bis3-defense-admin-force-password-reset bis3-defense-audit-logs
bis3-defense-auth-create-challenge bis3-defense-auth-define-challenge bis3-defense-auth-forgot-password
bis3-defense-auth-login bis3-defense-auth-logout bis3-defense-auth-me bis3-defense-auth-mfa
bis3-defense-auth-passkey-auth-options bis3-defense-auth-passkey-auth-verify
bis3-defense-auth-passkey-register-options bis3-defense-auth-passkey-register-verify
bis3-defense-auth-refresh bis3-defense-auth-reset-password bis3-defense-auth-setup-mfa
bis3-defense-auth-setup-password bis3-defense-auth-verify-challenge bis3-defense-auth-verify-srp
bis3-defense-frontend-stub bis3-defense-poam bis3-defense-sprs"
THREAT_INTEL_LAMBDAS="bis3-defense-threat-intel-fetch bis3-defense-threat-intel-api"
DDB_VPCE_IN_CODE=0
grep -q 'resource "aws_vpc_endpoint" "dynamodb"' "$REPO_ROOT"/infra/backend/*.tf && DDB_VPCE_IN_CODE=1

# ══════════════════════════════════════════════════════════════════════
# GROUP A: PRE-FLIGHT (read-only)
# ══════════════════════════════════════════════════════════════════════
group_A() {
    group A "PRE-FLIGHT (read-only)"
    for c in aws terraform sam jq curl openssl git uuidgen; do check_cmd "$c"; done
    verify_aws_auth
    log "PASS  AWS auth OK (profile=$AWS_PROFILE region=$AWS_REGION)"

    # The backend plan packages db-migrate from this build output.
    ro "$REPO_ROOT/backend-lambdas/db-migrate/build.sh" || fail "db-migrate build failed"

    local stack rc summary=""
    for stack in bootstrap backend polish frontend; do
        set +e
        ro terraform -chdir="$REPO_ROOT/infra/$stack" plan -lock=false -input=false -no-color -detailed-exitcode >/dev/null
        rc=$?
        set -e
        case $rc in
            0) pass "terraform plan infra/$stack: no changes (exit 0)" ;;
            2) note "terraform plan infra/$stack: changes pending (exit 2): $(grep -E '^Plan:' "$RUN_OUT" || true)" ;;
            *) fail "terraform plan infra/$stack: ERROR (exit $rc)" ;;
        esac
        summary="$summary $stack=$rc"
    done
    log "INFO  terraform plan exit codes:$summary"

    ro aws apigateway get-stages --rest-api-id "$SHARED_API_ID" --query 'item[].stageName' --output text \
        || fail "get-stages failed for $SHARED_API_ID"
    grep -qw dev "$RUN_OUT" || fail "stage 'dev' not found on $SHARED_API_ID"
    local code
    code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 15 "$(data_api_url)/_health")"
    # /_health sits behind the Cognito authorizer: 401 without a token means
    # the stage is serving and the authorizer is enforced.
    case "$code" in
        200|401) pass "$SHARED_API_ID /dev stage serving (GET /_health = $code)" ;;
        *)       fail "$SHARED_API_ID /dev GET /_health returned $code (expected 200 or 401)" ;;
    esac

    local present missing="" fn
    present="$(aws lambda list-functions --query 'Functions[].FunctionName' --output text | tr '\t' '\n')"
    for fn in $EXPECTED_LAMBDAS; do
        grep -qx "$fn" <<<"$present" || missing="$missing $fn"
    done
    [[ -z "$missing" ]] && pass "all $(wc -w <<<"$EXPECTED_LAMBDAS" | tr -d ' ') expected Lambdas present ($(wc -l <<<"$present" | tr -d ' ') total)" \
        || fail "missing Lambdas:$missing"

    local role
    for role in $APP_ROLES; do
        aws secretsmanager describe-secret --secret-id "$(secret_name "$role")" --query Name --output text >/dev/null \
            && pass "secret present: $(secret_name "$role")" \
            || fail "secret missing: $(secret_name "$role")"
    done
    [[ $DDB_VPCE_IN_CODE -eq 1 ]] || warning "aws_vpc_endpoint.dynamodb is not in code yet; Group E will skip it"

    ask "Pre-flight showed expected state, continue?"
}

# ══════════════════════════════════════════════════════════════════════
# GROUP B: SECRETS FORMAT UPDATE
# ══════════════════════════════════════════════════════════════════════
group_B() {
    group B "SECRETS FORMAT UPDATE"
    if [[ $DRY_RUN -eq 1 ]]; then
        info "(dry-run) would run: scripts/deploy/02-create-secrets.sh --add-rotation-fields"
        log "DRYRUN 02-create-secrets.sh --add-rotation-fields"
    else
        log "RUN   02-create-secrets.sh --add-rotation-fields (interactive; prints no values)"
        "$SCRIPT_DIR/02-create-secrets.sh" --add-rotation-fields || fail "02-create-secrets.sh --add-rotation-fields failed"
        log "EXIT  0"
    fi
    local role keys k missing
    for role in $APP_ROLES; do
        keys="$(secret_keys "$role")"            # key names only
        missing=""
        for k in engine host port dbname username password; do
            case ",$keys," in *",$k,"*) ;; *) missing="$missing $k" ;; esac
        done
        [[ -z "$missing" ]] && pass "$(secret_name "$role") keys: $keys" \
            || fail "$(secret_name "$role") missing keys:$missing (has: $keys)"
    done
    ask "Secrets have rotation fields, continue?"
}

# ══════════════════════════════════════════════════════════════════════
# GROUP C: MIGRATION LAMBDA CYCLE (critical path)
# ══════════════════════════════════════════════════════════════════════
group_C() {
    group C "MIGRATION LAMBDA CYCLE"
    local fn=bis3-defense-db-migrate role

    # 1. Package
    ro "$REPO_ROOT/backend-lambdas/db-migrate/build.sh" || fail "db-migrate build failed"
    # 2. Deploy (targeted: never touches unrelated drift)
    tf_plan_apply backend db-migrate aws_lambda_function.db_migrate aws_iam_role_policy.db_migrate
    # 3. Dry run
    invoke "$fn" '{"dry_run": true}' "$PLAN_DIR/migrate-dry.json"
    jq . "$PLAN_DIR/migrate-dry.json" >&2 || true
    ask "Dry-run report above looks right (5 pending migrations, roles/tags state)? Run migrations?"
    # 4. Real run
    invoke "$fn" '{}' "$PLAN_DIR/migrate-run.json"
    jq . "$PLAN_DIR/migrate-run.json" >&2 || true
    log "INFO  migration report saved in this log (above)"
    # 5. Tags
    local tagline=""
    for role in $APP_ROLES; do
        assert_tags "$role"
        tagline="$tagline $role:$(aws secretsmanager describe-secret --secret-id "$(secret_name "$role")" \
            --query "Tags[?Key=='DbRoleProvisionedAt'].Value | [0]" --output text 2>/dev/null || echo '?')"
    done
    # 6. Teardown (log group kept as evidence)
    note "Teardown: the migration function can read the RDS master secret"
    local plan="$PLAN_DIR/db-migrate-destroy.tfplan" lock=()
    [[ $DRY_RUN -eq 1 ]] && lock=(-lock=false)
    ro terraform -chdir="$REPO_ROOT/infra/backend" plan -destroy -input=false -no-color ${lock[@]+"${lock[@]}"} \
        -target=aws_lambda_function.db_migrate -target=aws_iam_role_policy.db_migrate \
        -target=aws_iam_role.db_migrate -out="$plan" || fail "destroy plan failed"
    grep -E "will be destroyed|Plan:" "$RUN_OUT" >&2 || true
    ask "Destroy the migration Lambda, its role and policy (log group is kept)?"
    rw terraform -chdir="$REPO_ROOT/infra/backend" apply -input=false -no-color "$plan" || fail "teardown failed"
    wpass "migration Lambda torn down"
    # 7. Record
    log "MIGRATION_COMPLETE at=$(ts) provisioned_at:$tagline"
    wpass "MIGRATION_COMPLETE"
    ask "Migrations ran, tags set, migration Lambda torn down, continue?"

    # ── HINGE: PR #25 must be merged by hand before Group D ─────────────
    STOPPED_FOR_PR25=1
    log "PAUSE PR25_MERGE_REQUIRED"
    printf "\n${C_BOLD}${C_YELLOW}MIGRATIONS COMPLETE. Before resuming:${C_RESET}\n" >&2
    cat >&2 <<EOF
  1. Verify DbRoleProvisioned=true tag set on bis3-defense/${ENV}/rds/{audit_app,poam_app,sprs_app}
     (checked above; re-check with: aws secretsmanager describe-secret --secret-id <name> --query Tags)
  2. Admin-merge PR #25 (secrets rotation Lambda) in GitHub
  3. Wait for the CI deploy of the shared layer + auth Lambdas to finish
     (Actions: "Deploy Backend" on main)
  4. Smoke-test auth-login still works (expects 200 + ChallengeName):
       $0 --smoke-login
  5. Only if the smoke test passes, pull main and resume:
       git pull --ff-only && $0 --resume-from D
EOF
    exit 0
}

# ══════════════════════════════════════════════════════════════════════
# GROUP D: SAM LAMBDA REDEPLOYS
# Assumes PR #25 is now merged and its CI deploy has completed.
# ══════════════════════════════════════════════════════════════════════
require_pr25() {
    [[ -d "$REPO_ROOT/backend-lambdas/secrets-rotation" ]] \
        || fail "PR #25 not in this checkout. Merge it, wait for CI deploy, then 'git pull --ff-only' and resume."
}

group_D() {
    group D "SAM LAMBDA REDEPLOYS (assumes PR #25 merged + CI deploy complete)"
    require_pr25
    local dlq kms name stack overrides p v
    dlq="$(dlq_arn)"; kms="$(kms_arn)"
    for name in audit-logs poam sprs; do
        stack="csrmfc-${name}-${ENV}"
        overrides=()
        # Re-use the live stack's parameters; add the DLQ/KMS parameters the
        # templates gained in the Dec 14 PR.
        for p in $(template_params "$REPO_ROOT/backend-lambdas/$name/template.yaml"); do
            case "$p" in
                LambdaDlqArn)      v="$dlq" ;;
                PlatformKmsKeyArn) v="$kms" ;;
                *)                 v="$(stack_param "$stack" "$p")" ;;
            esac
            [[ "$v" == "****" ]] && fail "$stack parameter $p is NoEcho; supply it manually"
            [[ -n "$v" ]] && overrides+=("$p=$v")
        done
        copy_shared "$name"
        sam_deploy "$name" "$stack" "${overrides[@]}"
        cleanup_shared_copy "$name"

        local out="$PLAN_DIR/invoke-$name.json" sc
        invoke "bis3-defense-$name" '{}' "$out"
        sc="$(jq -r '.statusCode // empty' "$out")"
        if [[ $DRY_RUN -eq 1 || "$sc" == "401" ]]; then
            wpass "bis3-defense-$name: unauthenticated invoke -> statusCode ${sc:-401 (dry-run)} (healthy auth)"
        else
            fail "bis3-defense-$name: expected statusCode 401 in payload, got '${sc:-none}'"
        fi
    done
    ask "3 SAM Lambdas redeployed with db.py refetch fix, continue?"
}

# ══════════════════════════════════════════════════════════════════════
# GROUP E: TERRAFORM APPLIES (independent of migrations)
# ══════════════════════════════════════════════════════════════════════
group_E() {
    group E "TERRAFORM APPLIES"
    tf_plan_apply bootstrap tfstate-object-lock
    tf_plan_apply polish backup-plan
    if [[ $DDB_VPCE_IN_CODE -eq 1 ]]; then
        tf_plan_apply backend ddb-vpce aws_vpc_endpoint.dynamodb
    else
        warning "SKIPPED: aws_vpc_endpoint.dynamodb is not defined in infra/backend yet"
    fi
    ask "Terraform stacks applied, continue?"
}

# ══════════════════════════════════════════════════════════════════════
# GROUP F: ROTATION LAMBDA (requires DbRoleProvisioned tags from Group C)
# ══════════════════════════════════════════════════════════════════════
group_F() {
    group F "ROTATION LAMBDA DEPLOY"
    require_pr25
    local stack="csrmfc-secrets-rotation-${ENV}" base role
    local subnets sgs
    subnets="$(stack_param "csrmfc-audit-logs-${ENV}" VpcSubnetIds)"
    sgs="$(stack_param "csrmfc-audit-logs-${ENV}" VpcSecurityGroupIds)"
    [[ -n "$subnets" && -n "$sgs" ]] || fail "could not read VPC parameters from csrmfc-audit-logs-${ENV}"
    base=(Environment="$ENV" VpcSubnetIds="$subnets" VpcSecurityGroupIds="$sgs"
          PlatformKmsKeyArn="$(kms_arn)"
          AuditSecretArn="$(secret_arn audit_app)" PoamSecretArn="$(secret_arn poam_app)"
          SprsSecretArn="$(secret_arn sprs_app)")

    # Stage 1: function + permission, NO schedules
    sam_deploy secrets-rotation "$stack" "${base[@]}" EnableRotationSchedules=false

    # Gate (standing rule): every secret must carry the provisioned tags
    for role in $APP_ROLES; do
        assert_tags "$role"
    done

    # Stage 2: schedules ON
    sam_deploy secrets-rotation "$stack" "${base[@]}" EnableRotationSchedules=true

    local meta
    for role in $APP_ROLES; do
        meta="$(aws secretsmanager describe-secret --secret-id "$(secret_name "$role")" \
            --query '{e:RotationEnabled,n:NextRotationDate}' --output json)"
        if [[ "$(jq -r .e <<<"$meta")" == "true" ]]; then
            pass "ROTATION_ENABLED $(secret_name "$role") next_rotation_date=$(jq -r .n <<<"$meta")"
        else
            fail "$(secret_name "$role"): RotationEnabled is not true"
        fi
    done
    ask "Rotation enabled on 3 secrets, first rotation around Jan 19, continue?"
}

# ══════════════════════════════════════════════════════════════════════
# GROUP G: THREAT-INTEL BOOTSTRAP
# ══════════════════════════════════════════════════════════════════════
group_G() {
    group G "THREAT-INTEL BOOTSTRAP"
    local table="bis3-defense-threat-intel-${ENV}" stack="csrmfc-threat-intel-${ENV}"
    tf_plan_apply backend threat-intel-table aws_dynamodb_table.threat_intel

    local root="${SHARED_API_ROOT_RESOURCE_ID:-}"
    [[ -n "$root" ]] || root="$(aws apigateway get-resources --rest-api-id "$SHARED_API_ID" \
        --query "items[?path=='/'].id | [0]" --output text)"
    local src="csrmfc-audit-logs-${ENV}"
    local params=(Environment="$ENV" AllowedOrigins="$ALLOWED_ORIGINS" ApiId="$SHARED_API_ID"
        ApiRootResourceId="$root" CognitoUserPoolId="$COGNITO_POOL_ID" CognitoClientId="$COGNITO_CLIENT_ID"
        CognitoAuthorizerId="${COGNITO_AUTHORIZER_ID:-$(stack_param "$src" CognitoAuthorizerId)}"
        ThreatIntelTableName="$table"
        VpcSubnetIds="$(stack_param "$src" VpcSubnetIds)" VpcSecurityGroupIds="$(stack_param "$src" VpcSecurityGroupIds)"
        LambdaDlqArn="$(dlq_arn)" PlatformKmsKeyArn="$(kms_arn)")
    copy_shared threat-intel-feed
    sam_deploy threat-intel-feed "$stack" "${params[@]}"
    cleanup_shared_copy threat-intel-feed

    # Cross-stack routes: the stage must be redeployed to serve them
    ask "Create a new deployment of the dev stage on $SHARED_API_ID?"
    rw aws apigateway create-deployment --rest-api-id "$SHARED_API_ID" --stage-name dev \
        --description "After threat-intel stack $(date +%Y%m%dT%H%M%S)" || fail "create-deployment failed"

    invoke bis3-defense-threat-intel-fetch '{}' "$PLAN_DIR/fetch.json"
    local n
    if [[ $DRY_RUN -eq 0 ]]; then
        n="$(aws dynamodb scan --table-name "$table" --select COUNT \
            --filter-expression 'begins_with(sk, :p)' --expression-attribute-values '{":p":{"S":"ITEM#"}}' \
            --query Count --output text)"
        [[ "$n" -ge 50 ]] && pass "$table holds $n items (>= 50)" || fail "$table holds only $n items (< 50)"
    fi

    need_jwt
    local body
    body="$(api GET "$(data_api_url)/feeds/threat-intel")"
    n="$(jq '[.feeds[]?.items[]?] | length' <<<"$body" 2>/dev/null || echo 0)"
    if [[ $DRY_RUN -eq 1 || ( "$HTTP_CODE" == "200" && "$n" -gt 0 ) ]]; then
        wpass "GET /feeds/threat-intel: HTTP ${HTTP_CODE}, $n items"
    else
        fail "GET /feeds/threat-intel: HTTP $HTTP_CODE, $n items"
    fi
    ask "Threat intel feed live, continue?"
}

# ══════════════════════════════════════════════════════════════════════
# GROUP I: RDS PARAMETER-GROUP DRIFT (assertion; skippable)
# ══════════════════════════════════════════════════════════════════════
group_I() {
    group I "RDS PARAMETER-GROUP DRIFT (assert targeted plan is empty)"
    if [[ $SKIP_RDS_DRIFT -eq 1 ]]; then
        warning "SKIPPED (--skip-rds-drift)"
        return 0
    fi
    local rc
    set +e
    ro terraform -chdir="$REPO_ROOT/infra/backend" plan -lock=false -input=false -no-color \
        -detailed-exitcode -target=aws_db_parameter_group.main
    rc=$?
    set -e
    case $rc in
        0) pass "aws_db_parameter_group.main: targeted plan is empty (apply_method pinned in rds.tf)" ;;
        2) fail "aws_db_parameter_group.main: plan is NOT empty. Do not apply; investigate (expected empty after the rds.tf apply_method fix)" ;;
        *) fail "terraform plan error (exit $rc)" ;;
    esac
    ask "RDS parameter-group drift resolved, continue?"
}

# ══════════════════════════════════════════════════════════════════════
# GROUP J: FINAL VERIFICATION
# ══════════════════════════════════════════════════════════════════════
group_J() {
    group J "FINAL VERIFICATION"
    local role meta fn dlq_name="bis3-defense-lambda-dlq-${ENV}" t bad=""

    for role in $APP_ROLES; do
        meta="$(aws secretsmanager describe-secret --secret-id "$(secret_name "$role")" \
            --query '{e:RotationEnabled,n:NextRotationDate}' --output json)"
        [[ "$(jq -r .e <<<"$meta")" == "true" ]] \
            && pass "rotation: $(secret_name "$role") enabled, next $(jq -r .n <<<"$meta")" \
            || fail "rotation: $(secret_name "$role") RotationEnabled is not true"
    done

    # DLQ wiring. Excluded: frontend-stub (documented CKV_AWS_116 skip, sync
    # only) and the rotation Lambda (invoked synchronously by Secrets Manager).
    for fn in $EXPECTED_LAMBDAS $THREAT_INTEL_LAMBDAS; do
        [[ "$fn" == "bis3-defense-frontend-stub" ]] && continue
        t="$(aws lambda get-function-configuration --function-name "$fn" \
            --query 'DeadLetterConfig.TargetArn' --output text 2>/dev/null || echo MISSING)"
        [[ "$t" == *":$dlq_name" ]] || bad="$bad $fn"
    done
    [[ -z "$bad" ]] && pass "DLQ: all checked Lambdas target $dlq_name" || fail "DLQ not wired on:$bad"

    if [[ $DDB_VPCE_IN_CODE -eq 1 ]]; then
        local n
        n="$(aws ec2 describe-vpc-endpoints --filters "Name=service-name,Values=com.amazonaws.${AWS_REGION}.dynamodb" \
            --query 'length(VpcEndpoints)' --output text)"
        [[ "$n" -ge 1 ]] && pass "DynamoDB VPC endpoint present ($n)" || fail "DynamoDB VPC endpoint not found"
    else
        warning "DynamoDB VPC endpoint check skipped (not in code yet)"
    fi

    smoke_login

    need_jwt
    local marker body
    marker="$(uuidgen | tr '[:upper:]' '[:lower:]')"
    body="$(api POST "$(data_api_url)/audit" \
        "$(jq -nc --arg id "$marker" '{action:"deploy_day.smoke", target_type:"deploy", target_id:$id}')")"
    if [[ $DRY_RUN -eq 1 || "$HTTP_CODE" == "201" ]]; then
        wpass "POST /audit: HTTP $HTTP_CODE"
    else
        fail "POST /audit: HTTP $HTTP_CODE"
    fi
    body="$(api GET "$(data_api_url)/audit?action=deploy_day.smoke")"
    if [[ $DRY_RUN -eq 1 ]] || jq -e --arg id "$marker" '.events[]? | select(.target_id==$id)' <<<"$body" >/dev/null 2>&1; then
        wpass "GET /audit: smoke row $marker read back from RDS"
    else
        fail "GET /audit: smoke row $marker not found (HTTP $HTTP_CODE)"
    fi

    body="$(api GET "$(data_api_url)/feeds/threat-intel")"
    n="$(jq '[.feeds[]?.items[]?] | length' <<<"$body" 2>/dev/null || echo 0)"
    [[ $DRY_RUN -eq 1 || ( "$HTTP_CODE" == "200" && "$n" -gt 0 ) ]] \
        && wpass "GET /feeds/threat-intel: $n items" || fail "GET /feeds/threat-intel: HTTP $HTTP_CODE, $n items"

    log "DEPLOY-DAY-DEC20 COMPLETE started=$STARTED_AT finished=$(ts) pass=$PASS warn=$WARN dry_run=$DRY_RUN"
    ok "DEPLOY-DAY-DEC20 COMPLETE (pass=$PASS warn=$WARN)"
}

# ══════════════════════════════════════════════════════════════════════
# Main
# ══════════════════════════════════════════════════════════════════════
banner "DEC 20 MAINTENANCE ($( [[ $DRY_RUN -eq 1 ]] && echo DRY RUN || echo LIVE ))"
log "START dry_run=$DRY_RUN resume_from=$RESUME_FROM skip_rds_drift=$SKIP_RDS_DRIFT env=$ENV profile=$AWS_PROFILE region=$AWS_REGION"

if [[ $SMOKE_LOGIN_ONLY -eq 1 ]]; then
    CURRENT_GROUP="smoke-login"
    verify_aws_auth
    smoke_login
    exit 0
fi

started=0
for g in $GROUP_ORDER; do
    [[ "$g" == "$RESUME_FROM" ]] && started=1
    [[ $started -eq 1 ]] || continue
    "group_$g"
    [[ -n "$ONLY" ]] && break
done
