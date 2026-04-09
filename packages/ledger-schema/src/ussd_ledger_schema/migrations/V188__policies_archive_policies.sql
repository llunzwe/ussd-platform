-- =============================================================================
-- Migration: V189__policies_archive_policies
-- Description: policies: archive_policies
-- Dependencies: V188
-- Generated: 2026-04-02 16:56:48 UTC
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- ============================================================================
-- Archive Policies
-- ============================================================================

-- Enable RLS on archive tables
ALTER TABLE core.archive_manifest ENABLE ROW LEVEL SECURITY;

-- Policy: Archive manifest access (disabled - no application_id column)
-- CREATE POLICY archive_isolation ON core.archive_manifest
--     FOR ALL
--     USING (application_id = current_setting('app.current_account_id', true)::UUID);

-- Policy: Admin full access
CREATE POLICY archive_admin ON core.archive_manifest
    FOR ALL
    TO admin
    USING (true);

DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'auditor') THEN CREATE ROLE auditor WITH NOLOGIN; END IF; END $$;

-- Policy: Auditor read-only
CREATE POLICY archive_auditor ON core.archive_manifest
    FOR SELECT
    TO auditor
    USING (true);

COMMIT;
