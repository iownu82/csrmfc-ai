# Vercel Repo-File Check: Validation Evidence (2026-12-17)

**Purpose:** CM-3 validation evidence for the `hosting config (no vercel)`
check that PR #19 added (merge `7cb851c`) to `.github/workflows/security.yml`.
The check fails a PR if `vercel.json` or `.vercel/` exists in the tree. It
gates `security gate (required check)` and is a required status check in the
`main-protection` ruleset. Policy basis: `docs/hosting-policy.md` (GovCloud
only; 2026-12-12 Vercel incident).

## Negative tests (throwaway PRs, closed unmerged, branches deleted)

| PR | Injected change (head) | Expected | Actual |
|---|---|---|---|
| #20 | `vercel.json` at repo root (`c2a7a24`) | check FAIL, gate FAIL | check **FAIL** (`./vercel.json`), gate **FAIL** (`hosting: failure`) |
| #21 | `.vercel/project.json` (`0a8b80b`) | check FAIL, gate FAIL | check **FAIL** (`./.vercel`, `.vercel/project.json`), gate **FAIL** (`hosting: failure`) |

Both PRs were closed 2026-12-18T00:14Z UTC (2026-12-17 local).

Check output, recorded here because Actions logs expire:

```
#20  ##[error]Commercial hosting config present (GovCloud only, see docs/hosting-policy.md):
     ./vercel.json
#21  ##[error]Commercial hosting config present (GovCloud only, see docs/hosting-policy.md):
     ./.vercel
     .vercel/project.json
```

Workflow runs:
- PR #20, run 50190208014
  - hosting config (no vercel): https://github.com/iownu82/csrmfc-ai/actions/runs/50190208014/job/154785298549
  - security gate (required check): https://github.com/iownu82/csrmfc-ai/actions/runs/50190208014/job/154785561842
- PR #21, run 50190218724
  - hosting config (no vercel): https://github.com/iownu82/csrmfc-ai/actions/runs/50190218724/job/154785336746
  - security gate (required check): https://github.com/iownu82/csrmfc-ai/actions/runs/50190218724/job/154785731390

## Positive test

PR #19 itself (clean tree): check PASS, gate PASS. The `security` workflow
also passed on `main` after the merge (`7cb851c`).

Additional local cases on a scratch clone, all as expected:
- clean: pass
- root `vercel.json`: fail
- nested `sub/vercel.json`: fail
- untracked `.vercel/`: fail
- committed `.vercel/`: fail

## Result

The control behaves as designed. Rollback state for the ruleset (the
required-checks list before the change) is recorded in the PR #19 merge
review comment.

Signed-off-by: Fred Ballard, CyberSME, BIS3 CTO (solo-developer self-review, standing rule)
