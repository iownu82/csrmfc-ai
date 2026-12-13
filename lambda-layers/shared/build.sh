#!/bin/bash
# Rebuild the bis3-defense-shared Lambda layer.
#
# This layer provides:
#   1. Shared helper modules from backend-lambdas/_shared/ (cookies, responses,
#      jwt_verifier, cognito_client)
#   2. PyPI dependencies used by auth Lambdas (authlib for JWT verification)
#
# PINNED TO PYTHON 3.12 to match Lambda runtime. A layer built with 3.13+
# wheels (e.g. _cffi_backend.cpython-313-*.so) will fail to import at
# Lambda cold start.
#
# Run this script after editing _shared/*.py or requirements.txt, then run
# `terraform apply` to publish a new layer version.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
SHARED_SRC="${REPO_ROOT}/backend-lambdas/_shared"
LAYER_DST="${SCRIPT_DIR}/python"
REQS="${SCRIPT_DIR}/requirements.txt"

# Lambda runtime pin — override only if you've upgraded the Lambda runtime
# AND the functions' runtime: aws_lambda_function.runtime.
PYTHON_BIN="${PYTHON_BIN:-python3.12}"
PYTHON_VERSION_TAG="${PYTHON_VERSION_TAG:-3.12}"

if ! command -v "${PYTHON_BIN}" >/dev/null; then
  echo "ERROR: ${PYTHON_BIN} not found on PATH." >&2
  echo "       Install with: brew install python@${PYTHON_VERSION_TAG}" >&2
  exit 1
fi

echo "Rebuilding shared layer..."
echo "  Python:        ${PYTHON_BIN} ($(${PYTHON_BIN} --version))"
echo "  Helper source: ${SHARED_SRC}"
echo "  Target:        ${LAYER_DST}"
echo "  Requirements:  ${REQS}"

rm -rf "${LAYER_DST}"
mkdir -p "${LAYER_DST}"

# Install PyPI deps as Linux x86_64 cpython 3.12 wheels (Lambda runtime).
# --python-version + --implementation forces pip to resolve for the target
# Python even when the pip itself is running under a different interpreter.
"${PYTHON_BIN}" -m pip install \
  -r "${REQS}" \
  -t "${LAYER_DST}" \
  --platform manylinux2014_x86_64 \
  --python-version "${PYTHON_VERSION_TAG}" \
  --implementation cp \
  --only-binary=:all: \
  --upgrade \
  --quiet

# Copy local helpers on top
cp "${SHARED_SRC}"/*.py "${LAYER_DST}/"

echo "Done. Top-level files in layer:"
ls -1 "${LAYER_DST}" | head -20
echo "..."
echo "Total entries: $(find "${LAYER_DST}" | wc -l)"

# Sanity: fail loudly if a .so slipped in that isn't either cp312-specific
# or stable-ABI (abi3). cryptography ships _rust.abi3.so legitimately.
bad_so=$(find "${LAYER_DST}" -name "*.so" ! -name "*cpython-312*" ! -name "*abi3*" 2>/dev/null | head -5 || true)
if [[ -n "${bad_so}" ]]; then
  echo "ERROR: layer contains .so files not cp312 and not abi3:" >&2
  echo "${bad_so}" >&2
  exit 1
fi
echo "Layer wheels confirmed cp312 or abi3 (Lambda-compatible)."
