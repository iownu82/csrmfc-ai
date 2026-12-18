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
for pkg in ("audit-logs", "poam", "sprs", "threat-intel-feed"):  # secrets-rotation loads by path (module name clash)
    sys.path.insert(0, str(_BACKEND_LAMBDAS / pkg))


# ── Throwaway PostgreSQL server for `integration` tests ───────────────────
# Used by the integration tests (test_db_migrate.py). Starts a private
# cluster (initdb + pg_ctl, scram-sha-256 auth, log_statement=all) so tests
# can assert on the server log. Binaries: PG_BIN, /usr/lib/postgresql/*/bin
# (GitHub ubuntu runners), or `postgres` on PATH. REQUIRE_PG_INTEGRATION=1
# (CI) turns "not found" into a failure instead of a skip.
import glob
import shutil
import socket
import subprocess
import tempfile

import pytest


def _pg_bin():
    cand = [os.environ.get("PG_BIN")] + sorted(glob.glob("/usr/lib/postgresql/*/bin"), reverse=True)
    for d in cand:
        if d and os.path.exists(os.path.join(d, "postgres")):
            return d
    p = shutil.which("postgres")
    return os.path.dirname(p) if p else None


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="session")
def pg_server():
    bindir = _pg_bin()
    if not bindir:
        if os.environ.get("REQUIRE_PG_INTEGRATION") == "1":
            pytest.fail("PostgreSQL server binaries not found but REQUIRE_PG_INTEGRATION=1")
        pytest.skip("PostgreSQL server binaries not available")
    tmp = tempfile.mkdtemp(prefix="rotpg-")
    data, sock, log = os.path.join(tmp, "data"), os.path.join(tmp, "sock"), os.path.join(tmp, "pg.log")
    os.mkdir(sock)
    pwfile = os.path.join(tmp, "pw")
    Path(pwfile).write_text("superpw\n")
    subprocess.run([os.path.join(bindir, "initdb"), "-D", data, "-U", "postgres", "-A", "scram-sha-256",
                    "--pwfile", pwfile, "-E", "UTF8"], check=True, capture_output=True)
    port = _free_port()
    opts = (f"-p {port} -k {sock} -c listen_addresses=127.0.0.1 -c log_statement=all "
            f"-c password_encryption=scram-sha-256")
    subprocess.run([os.path.join(bindir, "pg_ctl"), "-D", data, "-l", log, "-o", opts, "-w", "start"],
                   check=True, capture_output=True)
    info = {"port": port, "log": log, "bindir": bindir, "data": data}
    try:
        yield info
    finally:
        subprocess.run([os.path.join(bindir, "pg_ctl"), "-D", data, "-m", "immediate", "stop"],
                       capture_output=True)
        shutil.rmtree(tmp, ignore_errors=True)


