"""
backend-lambdas/tests/conftest.py

Shared fixtures for the pytest suite. pytest auto-discovers this file
before collecting any test modules.
"""
import os
import sys
from pathlib import Path

# Make _shared/ importable from every test. Lambda packaging copies
# _shared/*.py into each function's deployment zip, so from the running
# Lambda's perspective these are top-level modules — tests mirror that.
_SHARED = Path(__file__).resolve().parent.parent / "_shared"
sys.path.insert(0, str(_SHARED))

# Also make each function's package importable, for handler-level tests
# we'll add later (audit-logs, poam, sprs).
_BACKEND_LAMBDAS = Path(__file__).resolve().parent.parent
for pkg in ("audit-logs", "poam", "sprs", "threat-intel-feed"):
    sys.path.insert(0, str(_BACKEND_LAMBDAS / pkg))
