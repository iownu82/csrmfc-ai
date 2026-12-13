-- =============================================================================
-- Migration 003: sprs_assessment table
-- =============================================================================
-- Stores SPRS (Supplier Performance Risk System) assessments against
-- NIST SP 800-171 controls. One row per (org, system_id). PUT upserts.
--
-- Backing SPRSCalculator.jsx and services/sprsService.js.
--
-- Federal compliance:
--   CA-2    Security Assessments - this IS the self-assessment store
--   CA-8    Penetration Testing - results can be recorded in metadata
--   PM-11   Mission/Business Process Definition - system_id maps to SSP system
--   AU-2    Audit Events - every save logged via audit_log (not here)
--   AU-10   Non-repudiation - updated_by bound to Cognito sub in Lambda
--   RA-5    Vulnerability Monitoring - periodic reassessments tracked via updated_at
-- =============================================================================

BEGIN;

CREATE TABLE IF NOT EXISTS sprs_assessment (
    org_id       UUID NOT NULL,                       -- Tenant isolation
    system_id    TEXT NOT NULL,                       -- Free-form key from frontend ("default", "ftn", custom slugs)
    statuses     JSONB NOT NULL DEFAULT '{}'::jsonb,  -- { "3.1.1": "met", "3.1.2": "partial", ... }
    metadata     JSONB NOT NULL DEFAULT '{}'::jsonb,  -- { orgName, systemName, assessDate }
    created_by   UUID,                                -- Cognito sub of first author
    updated_by   UUID,                                -- Cognito sub of last editor
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, system_id)
);

-- Query index: "list all systems for my org, newest first"
CREATE INDEX IF NOT EXISTS idx_sprs_org_updated
    ON sprs_assessment (org_id, updated_at DESC);

-- JSONB GIN so we can later query by practice id (e.g. "find systems
-- where 3.1.1 is not_met across my org")
CREATE INDEX IF NOT EXISTS idx_sprs_statuses_gin
    ON sprs_assessment USING gin (statuses);

CREATE OR REPLACE FUNCTION sprs_touch_updated_at()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    NEW.updated_at = now();
    RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS trg_sprs_updated_at ON sprs_assessment;
CREATE TRIGGER trg_sprs_updated_at
    BEFORE UPDATE ON sprs_assessment
    FOR EACH ROW EXECUTE FUNCTION sprs_touch_updated_at();

-- =============================================================================
-- Application role: sprs_app
-- SPRS assessments ARE editable (practitioners update as they assess), so
-- INSERT / SELECT / UPDATE but NOT DELETE. An assessment is a record of
-- work done; deletion would be an audit gap. Replace by updating in place.
-- =============================================================================

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sprs_app') THEN
        CREATE ROLE sprs_app LOGIN;
    END IF;
END
$$;

GRANT USAGE ON SCHEMA public TO sprs_app;
GRANT INSERT, SELECT, UPDATE ON sprs_assessment TO sprs_app;
GRANT EXECUTE ON FUNCTION sprs_touch_updated_at() TO sprs_app;

REVOKE DELETE, TRUNCATE ON sprs_assessment FROM sprs_app;
REVOKE DELETE, TRUNCATE ON sprs_assessment FROM PUBLIC;

COMMIT;
