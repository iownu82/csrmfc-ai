-- =============================================================================
-- Migration 001: audit_log table
-- =============================================================================
-- Ported from supabase/schema.sql (audit_log section) and adapted for
-- native Postgres on RDS (no Supabase auth.uid() RLS — tenant isolation
-- happens at the Lambda layer via JWT custom:tenant_id).
--
-- Federal compliance:
--   AU-2    Audit Events - this table is THE audit event store
--   AU-3    Content of Audit Records - timestamp, actor, action, target, details, IP, UA
--   AU-4    Audit Log Storage Capacity - BIGSERIAL id; partitioning deferred
--   AU-9    Protection of Audit Information - no UPDATE/DELETE grants to app role
--   AU-10   Non-repudiation - actor_id bound to Cognito sub in Lambda
--   AU-11   Audit Record Retention - archive to S3 Glacier via scheduled job (TODO)
-- =============================================================================

BEGIN;

CREATE TABLE IF NOT EXISTS audit_log (
    id            BIGSERIAL PRIMARY KEY,
    org_id        UUID,
    actor_id      UUID,
    actor_role    TEXT,
    action        TEXT NOT NULL,
    target_id     UUID,
    target_type   TEXT,
    ip_address    TEXT,
    user_agent    TEXT,
    session_id    TEXT,
    nonce         TEXT,
    request_ts    TIMESTAMPTZ,
    details       JSONB DEFAULT '{}'::jsonb,
    previous_hash TEXT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Query indexes — tuned for the three most common query shapes:
--   1. "show me recent events for my org"              → (org_id, created_at DESC)
--   2. "show me recent events for user X in my org"    → (org_id, actor_id, created_at DESC)
--   3. "find all events of type Y for my org"          → (org_id, action)
CREATE INDEX IF NOT EXISTS idx_audit_log_org_created
    ON audit_log (org_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_log_org_actor_created
    ON audit_log (org_id, actor_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_log_org_action
    ON audit_log (org_id, action);

-- GIN index on details so we can later query by JSONB path
-- (e.g. details->>'poam_id' = '...'). Small table cost, big query flex.
CREATE INDEX IF NOT EXISTS idx_audit_log_details_gin
    ON audit_log USING gin (details);

-- =============================================================================
-- Application role: audit_app
-- Grants: INSERT and SELECT only. NO UPDATE / NO DELETE — enforced at the
-- Postgres permission layer, not just at the Lambda. This is the AU-9
-- "Protection of Audit Information" control: even a compromised Lambda
-- with the audit_app credentials cannot tamper with or erase records.
-- =============================================================================

-- Create role IF NOT EXISTS pattern (Postgres < 16 compatibility)
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'audit_app') THEN
        CREATE ROLE audit_app LOGIN;
    END IF;
END
$$;

GRANT USAGE ON SCHEMA public TO audit_app;
GRANT INSERT, SELECT ON audit_log TO audit_app;
GRANT USAGE, SELECT ON SEQUENCE audit_log_id_seq TO audit_app;

-- Explicitly REVOKE UPDATE/DELETE — makes the intent auditable and
-- defends against a future accidental GRANT ALL.
REVOKE UPDATE, DELETE, TRUNCATE ON audit_log FROM audit_app;
REVOKE UPDATE, DELETE, TRUNCATE ON audit_log FROM PUBLIC;

COMMIT;
