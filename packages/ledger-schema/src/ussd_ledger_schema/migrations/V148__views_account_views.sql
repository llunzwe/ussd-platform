-- =============================================================================
-- Migration: V149__views_account_views
-- Description: views: account_views
-- Dependencies: V148
-- Generated: 2026-04-02 16:56:47 UTC
-- FIXED: Updated to use actual application_registry columns
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- ============================================================================
-- App Schema - Account Views
-- ============================================================================

-- View: Active applications
-- FIXED: Using actual column names from application_registry
CREATE OR REPLACE VIEW app.v_active_applications AS
SELECT 
    application_id AS application_id,
    app_name AS application_name,
    app_description AS description,
    status,
    app_tier AS tier,
    NULL::INTEGER AS max_users,
    NULL::INTEGER AS max_transactions_monthly,
    NULL::INTEGER AS data_retention_days,
    (encryption_key_id IS NOT NULL) AS encryption_required,
    FALSE AS mfa_required,
    activated_at,
    created_at AS valid_from,
    deprecated_at AS valid_to,
    (archived_at IS NULL AND deprecated_at IS NULL) AS is_current
FROM app.application_registry
WHERE archived_at IS NULL AND deprecated_at IS NULL
AND status IN ('ACTIVE', 'PENDING');

COMMENT ON VIEW app.v_active_applications IS 'Currently active applications';

-- View: Application enrollment summary
-- FIXED: Using status instead of deleted_at for soft delete check
CREATE OR REPLACE VIEW app.v_enrollment_summary AS
SELECT 
    am.membership_id,
    ar.app_name AS application_name,
    am.user_identity_id AS account_id,
    am.status,
    am.created_at AS enrolled_at,
    am.created_by AS enrolled_by,
    NULL::VARCHAR AS role_name,
    NULL::TIMESTAMPTZ AS role_assigned_at
FROM app.account_membership am
JOIN app.application_registry ar ON am.application_id = ar.application_id
WHERE am.status = 'active'
AND ar.status = 'active';

COMMENT ON VIEW app.v_enrollment_summary IS 'Summary of account enrollments with roles';

COMMIT;
