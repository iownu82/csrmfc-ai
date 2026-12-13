#!/usr/bin/env bash
# scripts/deploy/00-preflight.sh
#
# Phase 0 — Preconditions. Fully automated.
#
# Verifies:
#   - git state is clean and at (or past) the v2.3.x tag line
#   - All required CLIs present (aws, terraform, sam, psql, jq)
#   - AWS auth works against the configured profile
#   - Lambda shared layer has been rebuilt (N-M-1) — no stale jose/
#
# Zero AWS writes. Safe to run as many times as you want.

set -euo pipefail
source "$(dirname "$0")/lib/common.sh"
load_config

banner "PHASE 0 — PRECONDITIONS"

# ─────────────────────────────────────────────────────────────────────
# Step 1: command availability
# ─────────────────────────────────────────────────────────────────────
step "Checking required commands"
check_cmd aws
check_cmd terraform
check_cmd sam
check_cmd psql
check_cmd jq
check_cmd git
ok "All required commands present"

# ─────────────────────────────────────────────────────────────────────
# Step 2: git state
# ─────────────────────────────────────────────────────────────────────
step "Checking git working tree"
if ! git -C "$(git rev-parse --show-toplevel)" diff --quiet HEAD -- 2>/dev/null; then
    err "Working tree has uncommitted changes."
    warn "Commit or stash before running deploy phases."
    exit 1
fi
ok "Working tree clean"

step "Checking HEAD against v2.3.x tag line"
head_sha=$(git -C "$(git rev-parse --show-toplevel)" rev-parse HEAD)
if ! git -C "$(git rev-parse --show-toplevel)" merge-base --is-ancestor v2.3.0-audit-remediation-complete HEAD 2>/dev/null; then
    err "HEAD is BEHIND v2.3.0-audit-remediation-complete."
    warn "Run: git fetch --all --tags && git checkout fix/nessus-importer-compliance && git pull"
    exit 1
fi
ok "HEAD at or past v2.3.0-audit-remediation-complete ($head_sha)"

# ─────────────────────────────────────────────────────────────────────
# Step 3: AWS auth
# ─────────────────────────────────────────────────────────────────────
step "Verifying AWS auth"
verify_aws_auth

# ─────────────────────────────────────────────────────────────────────
# Step 4: rebuild the Lambda shared layer (N-M-1)
# ─────────────────────────────────────────────────────────────────────
step "Rebuilding shared Lambda layer (N-M-1)"
layer_dir="$(git rev-parse --show-toplevel)/lambda-layers/shared"
if [[ ! -x "$layer_dir/build.sh" ]]; then
    err "lambda-layers/shared/build.sh missing or not executable"
    exit 1
fi
(cd "$layer_dir" && ./build.sh)

# Verify no stale jose/ residue
if [[ -d "$layer_dir/python/jose" ]]; then
    err "N-M-1 REGRESSION — stale jose/ still in layer after rebuild"
    err "Delete $layer_dir/python/ and re-run build.sh manually"
    exit 1
fi
if ! [[ -d "$layer_dir/python/authlib" ]]; then
    err "authlib missing from rebuilt layer — H-2 at risk"
    exit 1
fi
ok "Layer rebuilt clean (authlib present, no jose residue)"

# ─────────────────────────────────────────────────────────────────────
# Step 5: pytest sanity run
# ─────────────────────────────────────────────────────────────────────
step "Running pytest sanity check"
backend_dir="$(git rev-parse --show-toplevel)/backend-lambdas"
if [[ -f "$backend_dir/pytest.ini" ]]; then
    if [[ ! -d "$backend_dir/.venv" ]]; then
        warn "No .venv yet at $backend_dir/.venv — creating + installing"
        (cd "$backend_dir" && python3 -m venv .venv && \
         .venv/bin/pip install -q -r requirements-test.txt)
    fi
    (cd "$backend_dir" && .venv/bin/pytest -q 2>&1 | tail -3)
    ok "pytest passed"
else
    warn "No pytest.ini at $backend_dir — skipping"
fi

# ─────────────────────────────────────────────────────────────────────
# Summary
# ─────────────────────────────────────────────────────────────────────
banner "PHASE 0 COMPLETE"
ok "Preconditions satisfied. Safe to proceed to Phase 1."
info "Next: ./scripts/deploy/01-iam-reconcile.sh"
