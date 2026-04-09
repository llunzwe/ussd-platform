-- =============================================================================
-- Migration: V190__policies_security_policies
-- Description: policies: security_policies
-- Dependencies: V189
-- Generated: 2026-04-02 16:56:48 UTC
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- ============================================================================
-- Security Policies
-- ============================================================================

-- Enable RLS on security-related tables
ALTER TABLE core.suspense_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE core.reconciliation_runs ENABLE ROW LEVEL SECURITY;

-- Policy: Suspense item access (disabled - no application_id column)
-- CREATE POLICY suspense_isolation ON core.suspense_items
--     FOR ALL
--     USING (application_id = current_setting('app.current_account_id', true)::UUID);

-- Policy: Reconciliation access (disabled - no application_id column)
-- CREATE POLICY reconciliation_isolation ON core.reconciliation_runs
--     FOR ALL
--     USING (application_id = current_setting('app.current_account_id', true)::UUID);

-- Policy: Force RLS for all users
ALTER TABLE core.account_registry FORCE ROW LEVEL SECURITY;
ALTER TABLE core.transaction_log FORCE ROW LEVEL SECURITY;
ALTER TABLE core.movement_postings FORCE ROW LEVEL SECURITY;

COMMIT;
