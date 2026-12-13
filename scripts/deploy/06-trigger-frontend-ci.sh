#!/usr/bin/env bash
# scripts/deploy/06-trigger-frontend-ci.sh
#
# Phase 6 — Trigger frontend CI deploy via GitHub Actions. FULLY AUTOMATED.
#
# Pushes an empty commit (or you can tag) to trigger .github/workflows/
# deploy-frontend.yml, then watches the run with `gh`.

set -euo pipefail
source "$(dirname "$0")/lib/common.sh"
load_config

banner "PHASE 6 — TRIGGER FRONTEND CI DEPLOY"
check_cmd gh
check_cmd git

repo_root="$(git rev-parse --show-toplevel)"
cd "$repo_root"

# ─────────────────────────────────────────────────────────────────────
# Confirm we're on main at a clean tree
# ─────────────────────────────────────────────────────────────────────
current_branch=$(git rev-parse --abbrev-ref HEAD)
if [[ "$current_branch" != "main" ]]; then
    err "Not on main (on $current_branch) — the frontend workflow triggers on main"
    exit 1
fi

if ! git diff --quiet || ! git diff --cached --quiet; then
    err "Working tree not clean — commit or stash first"
    exit 1
fi

step "Pulling latest main"
git pull --ff-only origin main

# ─────────────────────────────────────────────────────────────────────
# Trigger via empty commit
# ─────────────────────────────────────────────────────────────────────
timestamp=$(date -u +%Y-%m-%dT%H:%M:%SZ)
confirm "Push empty commit 'ci(frontend): trigger deploy $timestamp'?" y
git commit --allow-empty -m "ci(frontend): trigger deploy $timestamp"
git push origin main

# ─────────────────────────────────────────────────────────────────────
# Watch the run
# ─────────────────────────────────────────────────────────────────────
step "Waiting for GitHub Actions run to start"
sleep 5

run_id=$(gh run list \
    --repo "${GITHUB_OWNER}/${GITHUB_REPO}" \
    --workflow=deploy-frontend.yml \
    --limit 1 --json databaseId --jq '.[0].databaseId')

if [[ -z "$run_id" ]]; then
    err "No workflow run found — check manually: gh run list --repo ${GITHUB_OWNER}/${GITHUB_REPO}"
    exit 1
fi

ok "Watching run $run_id"
info "URL: https://github.com/${GITHUB_OWNER}/${GITHUB_REPO}/actions/runs/${run_id}"

gh run watch "$run_id" \
    --repo "${GITHUB_OWNER}/${GITHUB_REPO}" \
    --exit-status

if [[ $? -eq 0 ]]; then
    ok "Frontend deploy succeeded"
else
    err "Frontend deploy FAILED — check logs:"
    err "  gh run view $run_id --repo ${GITHUB_OWNER}/${GITHUB_REPO} --log-failed"
    exit 1
fi

banner "PHASE 6 COMPLETE"
info "Next: ./scripts/deploy/07-domain-migration.sh"
