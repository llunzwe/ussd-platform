-- =============================================================================
-- Migration: V154__views_user_views
-- Description: views: user_views
-- Dependencies: V153
-- Generated: 2026-04-02 16:56:47 UTC
-- FIXED: Removed references to non-existent t_user_identity table
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- ============================================================================
-- VIEW: User Membership Details
-- ISO 27001: User access overview
-- ============================================================================

CREATE OR REPLACE VIEW app.v_user_memberships AS
SELECT 
    am.membership_id,
    am.user_identity_id,
    am.application_id,
    ar.app_name AS application_name,
    ar.app_code AS application_code,
    am.membership_type,
    am.status AS membership_status,
    am.created_at AS enrolled_at,
    am.created_by AS enrolled_by
FROM app.account_membership am
JOIN app.application_registry ar ON am.application_id = ar.application_id
WHERE am.status IN ('active', 'pending', 'suspended');

COMMENT ON VIEW app.v_user_memberships IS 'User membership details across applications';

-- ============================================================================
-- VIEW: User Role Assignments
-- ============================================================================

CREATE OR REPLACE VIEW app.v_user_roles AS
SELECT 
    ura.assignment_id,
    am.user_identity_id,
    am.application_id,
    ar.app_name AS application_name,
    rp.role_name,
    rp.role_code,
    'active'::VARCHAR AS assignment_status,
    ura.created_at AS assigned_at
FROM app.user_role_assignments ura
JOIN app.account_membership am ON ura.membership_id = am.membership_id
JOIN app.application_registry ar ON am.application_id = ar.application_id
JOIN app.roles_permissions rp ON ura.role_id = rp.role_id
WHERE ura.valid_from <= NOW() AND (ura.valid_until IS NULL OR ura.valid_until > NOW());

COMMENT ON VIEW app.v_user_roles IS 'User role assignments across applications';

COMMIT;
