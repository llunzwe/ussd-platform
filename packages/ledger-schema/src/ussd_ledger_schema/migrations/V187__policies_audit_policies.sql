-- =============================================================================
-- Migration: V188__policies_audit_policies
-- Description: policies: audit_policies
-- Dependencies: V187
-- Generated: 2026-04-02 16:56:48 UTC
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- ============================================================================
-- Audit Policies
-- ============================================================================

-- Enable RLS on audit tables
ALTER TABLE core.audit_trail ENABLE ROW LEVEL SECURITY;
ALTER TABLE core.idempotency_keys ENABLE ROW LEVEL SECURITY;

-- Policy: Audit trail read-only
DROP POLICY IF EXISTS audit_read_only ON core.audit_trail;
CREATE POLICY audit_read_only ON core.audit_trail
    FOR SELECT
    USING (true);

-- Policy: No modification of audit trail
DROP POLICY IF EXISTS audit_no_insert ON core.audit_trail;
CREATE POLICY audit_no_insert ON core.audit_trail
    FOR INSERT
    TO admin
    WITH CHECK (true);

DROP POLICY IF EXISTS audit_no_update ON core.audit_trail;
CREATE POLICY audit_no_update ON core.audit_trail
    FOR UPDATE
    USING (false);

DROP POLICY IF EXISTS audit_no_delete ON core.audit_trail;
CREATE POLICY audit_no_delete ON core.audit_trail
    FOR DELETE
    USING (false);

-- Policy: Idempotency key access
DROP POLICY IF EXISTS idempotency_isolation ON core.idempotency_keys;
CREATE POLICY idempotency_isolation ON core.idempotency_keys
    FOR ALL
    USING (application_id = current_setting('app.current_account_id', true)::UUID);

COMMIT;
