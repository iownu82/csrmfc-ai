-- =============================================================================
-- Migration 002: poam table
-- =============================================================================
-- POA&M (Plan of Action & Milestones) tracker. Backs the frontend
-- POAMTracker component and the Nessus importer. Shape matches the
-- createPOAM() payload in src/services/poamService.js.
--
-- Federal compliance:
--   CA-5    Plan of Action and Milestones - this table IS the POA&M
--   AU-2    Audit Events - every write logged via audit_log (not in-table)
--   AU-10   Non-repudiation - created_by/updated_by bound to Cognito sub in Lambda
--   RA-3    Risk Assessment - cat / cvss / residual_risk fields
--   SI-2    Flaw Remediation - scheduled_date, status lifecycle
--   CM-6    Configuration Settings - stig_id links POAMs to STIG findings
-- =============================================================================

BEGIN;

CREATE TABLE IF NOT EXISTS poam (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    poam_number     TEXT NOT NULL,                        -- Human-readable, "POAM-2026-0001" per org
    org_id          UUID NOT NULL,                        -- Tenant isolation
    created_by      UUID,                                 -- Cognito sub
    updated_by      UUID,                                 -- Cognito sub of last editor

    -- Required finding fields
    weakness        TEXT NOT NULL,                        -- Short finding name (Nessus pluginName, STIG title)
    source          TEXT NOT NULL,                        -- "ACAS/Nessus", "Manual", "SCAP", etc.
    cat             TEXT NOT NULL                         -- DISA severity
                    CHECK (cat IN ('CAT I', 'CAT II', 'CAT III')),

    -- Severity details
    raw_severity    TEXT,                                 -- "Critical" / "High" / "Medium" / "Low"
    cvss            NUMERIC(3,1) CHECK (cvss IS NULL OR (cvss >= 0 AND cvss <= 10)),
    cve             TEXT,
    stig_id         TEXT,

    -- NIST 800-53 control mapping (comma-separated for now; separate table in v2)
    control         TEXT,

    -- Remediation plan
    poc             TEXT NOT NULL,                        -- Point of contact
    resources       TEXT,                                 -- Resources required
    scheduled_date  DATE NOT NULL,                        -- Remediation target (CAT-clamped by frontend)
    description     TEXT,                                 -- Full finding description
    comments        TEXT,                                 -- Fix recommendation / POA&M notes
    milestones      JSONB DEFAULT '[]'::jsonb,            -- [{date, description, status}, ...]

    -- Lifecycle
    status          TEXT NOT NULL DEFAULT 'ongoing'
                    CHECK (status IN ('ongoing', 'completed', 'risk-accepted', 'deferred')),
    residual_risk   TEXT CHECK (residual_risk IS NULL OR residual_risk IN ('low', 'moderate', 'high', 'very-high')),
    completed_at    TIMESTAMPTZ,

    -- Audit timestamps
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),

    -- Enforce (org_id, poam_number) uniqueness — each org has its own sequence
    UNIQUE (org_id, poam_number)
);

-- Query indexes — tuned for the three most common query shapes:
--   1. "list open POAMs for my org by date"             → (org_id, status, scheduled_date)
--   2. "find a POAM by its human ID"                    → (org_id, poam_number) [covered by UNIQUE]
--   3. "find all POAMs for a CVE across my org"         → (org_id, cve) partial where cve is not null
CREATE INDEX IF NOT EXISTS idx_poam_org_status_due
    ON poam (org_id, status, scheduled_date);

CREATE INDEX IF NOT EXISTS idx_poam_org_cve
    ON poam (org_id, cve) WHERE cve IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_poam_org_stig
    ON poam (org_id, stig_id) WHERE stig_id IS NOT NULL;

-- Per-org poam_number sequence helper: one BIGSERIAL per org via a lookup table.
-- Cheaper than scanning MAX(poam_number) on every insert and race-safe.
CREATE TABLE IF NOT EXISTS poam_sequence (
    org_id        UUID PRIMARY KEY,
    year          INT  NOT NULL DEFAULT EXTRACT(year FROM now())::INT,
    last_value    BIGINT NOT NULL DEFAULT 0
);

-- Atomic next-number helper. Caller: SELECT next_poam_number('<org uuid>');
CREATE OR REPLACE FUNCTION next_poam_number(p_org_id UUID)
RETURNS TEXT
LANGUAGE plpgsql
AS $$
DECLARE
    v_year INT := EXTRACT(year FROM now())::INT;
    v_next BIGINT;
BEGIN
    INSERT INTO poam_sequence (org_id, year, last_value)
    VALUES (p_org_id, v_year, 1)
    ON CONFLICT (org_id) DO UPDATE SET
        -- Reset counter on year rollover
        year       = CASE WHEN poam_sequence.year <> v_year THEN v_year ELSE poam_sequence.year END,
        last_value = CASE WHEN poam_sequence.year <> v_year THEN 1 ELSE poam_sequence.last_value + 1 END
    RETURNING last_value INTO v_next;

    RETURN 'POAM-' || v_year::TEXT || '-' || LPAD(v_next::TEXT, 4, '0');
END
$$;

-- Keep updated_at honest without relying on the app
CREATE OR REPLACE FUNCTION poam_touch_updated_at()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    NEW.updated_at = now();
    RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS trg_poam_updated_at ON poam;
CREATE TRIGGER trg_poam_updated_at
    BEFORE UPDATE ON poam
    FOR EACH ROW EXECUTE FUNCTION poam_touch_updated_at();

-- =============================================================================
-- Application role: poam_app
-- POAMs ARE editable (unlike audit_log which is append-only), so this role
-- gets INSERT / SELECT / UPDATE. DELETE is withheld — accidental deletion of
-- a POAM would be an audit failure; use status='deferred' or 'completed'
-- instead. If a POAM was created in error, mark it deferred and leave the
-- row in place so the audit trail stays complete.
-- =============================================================================

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'poam_app') THEN
        CREATE ROLE poam_app LOGIN;
    END IF;
END
$$;

GRANT USAGE ON SCHEMA public TO poam_app;
GRANT INSERT, SELECT, UPDATE ON poam TO poam_app;
GRANT INSERT, SELECT, UPDATE ON poam_sequence TO poam_app;
GRANT EXECUTE ON FUNCTION next_poam_number(UUID) TO poam_app;
GRANT EXECUTE ON FUNCTION poam_touch_updated_at() TO poam_app;

REVOKE DELETE, TRUNCATE ON poam FROM poam_app;
REVOKE DELETE, TRUNCATE ON poam FROM PUBLIC;

COMMIT;
