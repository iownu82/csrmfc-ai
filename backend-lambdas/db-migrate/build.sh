#!/usr/bin/env bash
# Build the db-migrate Lambda package for Terraform (infra/backend/migration-lambda.tf).
# Output: infra/backend/.terraform-build/db-migrate-pkg/
#   handler.py, migrations/*.sql (copied from _shared/migrations), psycopg (arm64 wheel)
# The psycopg-binary arm64 wheel is manylinux_2_28 (glibc 2.28); the python3.12
# Lambda runtime is AL2023 (glibc 2.34), so it is compatible.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
out="$repo/infra/backend/.terraform-build/db-migrate-pkg"

rm -rf "$out"
mkdir -p "$out/migrations"
cp "$here/handler.py" "$out/"
cp "$repo/backend-lambdas/_shared/migrations/"[0-9][0-9][0-9]_*.sql "$out/migrations/"
python3 -m pip install --quiet -r "$here/requirements.txt" -t "$out" \
  --platform manylinux_2_28_aarch64 --implementation cp --python-version 3.12 \
  --only-binary=:all:
find "$out" -name '__pycache__' -prune -exec rm -rf {} +
echo "built $out ($(find "$out/migrations" -name '*.sql' | wc -l | tr -d ' ') migrations)"
