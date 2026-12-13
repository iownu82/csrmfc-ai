-- backend-lambdas/_shared/migrations/005_poam_sequence_defender.sql
--
-- M-2: Convert next_poam_number() to SECURITY DEFINER with pinned
--      search_path and per-org advisory lock.
--
-- ============================================================================
-- WHY
-- ============================================================================
--
-- The existing definition (migration 002_poam.sql) runs as SECURITY INVOKER,
-- meaning it executes with the privileges of the Postgres role that invoked
-- it (poam_app). That's harmless today because poam_app has been granted
-- EXECUTE on the function AND direct INSERT/UPDATE on poam_sequence to make
-- the INSERT ... ON CONFLICT ... DO UPDATE work.
--
-- But the current design gives poam_app two ways to touch poam_sequence:
--   1. via next_poam_number()     (the intended path)
--   2. via direct SQL              (shouldn't exist)
--
-- SECURITY DEFINER with a pinned search_path closes door #2:
--   - The function runs with the FUNCTION OWNER's privileges (migrations user)
--   - poam_app no longer needs INSERT/UPDATE on poam_sequence
--   - A rogue Lambda that crafts raw SQL can no longer rewrite the sequence
--   - search_path pinned to 'public, pg_temp' prevents search-path injection
--     attacks (an attacker creating a shadow poam_sequence in a tenant schema
--     and tricking the function into using it)
--
-- The per-org advisory lock is belt-and-suspenders atomicity. The ON CONFLICT
-- clause already provides row-level atomicity via Postgres internal locking,
-- but under heavy concurrent POST /poam load it can produce retry serialization
-- failures that surface to the client as 500s. pg_advisory_xact_lock serializes
-- allocations per-org inside the transaction, trading micro-latency for
-- predictable behavior.
--
-- ============================================================================
-- FEDERAL COMPLIANCE
-- ============================================================================
--   AC-3    Access Enforcement — poam_app loses direct sequence table access
--   AC-6    Least Privilege     — minimal grants on poam_sequence
--   AU-9    Protection of Audit Information — sequence rewriting blocked
--   SI-10   Input Validation    — search_path pinned prevents injection
--   SC-3    Security Function Isolation — DEFINER separates privilege domains
--
-- ============================================================================
-- APPLICATION ORDER
-- ============================================================================
-- Prerequisites: migrations 001 through 004 must already be applied.
-- This migration is additive (CREATE OR REPLACE + REVOKE) and safe to re-run.

BEGIN;

-- ============================================================================
-- Redefine next_poam_number with SECURITY DEFINER + pinned search_path
-- ============================================================================

CREATE OR REPLACE FUNCTION next_poam_number(p_org_id UUID)
RETURNS TEXT
LANGUAGE plpgsql
-- M-2: SECURITY DEFINER — function runs with owner privileges, not caller.
-- Combined with REVOKE below, this means poam_app can ONLY touch poam_sequence
-- through this function, never via direct SQL.
SECURITY DEFINER
-- M-2: pinned search_path. Required for SECURITY DEFINER functions per
-- Postgres best practices. Without this, an attacker with CREATE schema
-- privileges could install a shadow poam_sequence in a schema earlier in
-- search_path and hijack sequence allocation.
SET search_path = public, pg_temp
AS $$
DECLARE
    v_year INT := EXTRACT(year FROM now())::INT;
    v_next BIGINT;
BEGIN
    -- M-2: per-org advisory lock. Serializes concurrent allocations within
    -- the SAME org inside this transaction; releases on COMMIT/ROLLBACK.
    -- Different orgs allocate in parallel (pg_advisory_xact_lock takes a
    -- 32-bit int derived from the org UUID via hashtext).
    PERFORM pg_advisory_xact_lock(hashtext(p_org_id::TEXT));

    INSERT INTO poam_sequence (org_id, year, last_value)
    VALUES (p_org_id, v_year, 1)
    ON CONFLICT (org_id) DO UPDATE SET
        year       = CASE WHEN poam_sequence.year <> v_year THEN v_year ELSE poam_sequence.year END,
        last_value = CASE WHEN poam_sequence.year <> v_year THEN 1 ELSE poam_sequence.last_value + 1 END
    RETURNING last_value INTO v_next;

    -- Output format: "POAM-YYYY-NNNNN" (zero-padded 5 digits).
    -- Enough room for 99,999 POAMs/org/year — well above any realistic
    -- use case.
    RETURN 'POAM-' || v_year::TEXT || '-' || LPAD(v_next::TEXT, 5, '0');
END
$$;

-- ============================================================================
-- Scope poam_app's access to the sequence table via the function only
-- ============================================================================
-- M-2 defense-in-depth: revoke any direct access to poam_sequence from
-- poam_app. The function (running as DEFINER) has the privileges it needs;
-- the role doesn't need them directly.
--
-- If a prior migration granted poam_app INSERT/UPDATE on poam_sequence,
-- these REVOKEs withdraw it. Safe to run even if those grants never existed.

REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON poam_sequence FROM poam_app;

-- SELECT is still allowed — the function returns the sequence value but
-- an operator may need to query for reporting.
-- (No GRANT needed; a prior migration already covered it.)

-- ============================================================================
-- Function ownership + grant
-- ============================================================================
-- EXECUTE on the function is granted to poam_app so it can still call it.
-- Function owner stays as whatever applied this migration (typically the
-- migrations role, which has INSERT/UPDATE on poam_sequence).

GRANT EXECUTE ON FUNCTION next_poam_number(UUID) TO poam_app;

-- Explicitly revoke from PUBLIC to prevent unintended-grant creep.
REVOKE EXECUTE ON FUNCTION next_poam_number(UUID) FROM PUBLIC;

COMMIT;

-- ============================================================================
-- VERIFICATION QUERIES (manual run after apply)
-- ============================================================================
-- 1. Confirm SECURITY DEFINER is set:
--    SELECT prosecdef FROM pg_proc WHERE proname = 'next_poam_number';
--    -- expect: t
--
-- 2. Confirm search_path is pinned:
--    SELECT proconfig FROM pg_proc WHERE proname = 'next_poam_number';
--    -- expect: {search_path=public, pg_temp}
--
-- 3. Confirm poam_app lost direct sequence access:
--    SELECT privilege_type FROM information_schema.role_table_grants
--    WHERE grantee = 'poam_app' AND table_name = 'poam_sequence';
--    -- expect: SELECT only
--
-- 4. Concurrency smoke test (under psql connected as poam_app):
--    SELECT next_poam_number('11111111-1111-1111-1111-111111111111');
--    -- expect: POAM-2026-00001 (then 00002, 00003 on repeat)
