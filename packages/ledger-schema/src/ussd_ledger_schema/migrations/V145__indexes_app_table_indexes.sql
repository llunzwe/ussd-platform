-- =============================================================================
-- Migration: V146__indexes_app_table_indexes
-- Description: indexes: app_table_indexes
-- Dependencies: V145
-- Generated: 2026-04-02 16:56:47 UTC
-- FIXED: Simplified to remove indexes on non-existent columns
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- ============================================================================
-- App Schema - Application Registry Indexes
-- ============================================================================

-- Primary lookups by status (active app listings)
CREATE INDEX IF NOT EXISTS idx_app_registry_status 
    ON app.application_registry(status)
    WHERE archived_at IS NULL AND deprecated_at IS NULL;

-- Code-based lookups (API authentication)
CREATE INDEX IF NOT EXISTS idx_app_registry_code 
    ON app.application_registry(app_code)
    WHERE archived_at IS NULL AND deprecated_at IS NULL;

-- Owner-based lookups
CREATE INDEX IF NOT EXISTS idx_app_registry_owner 
    ON app.application_registry(default_owner_account_id)
    WHERE archived_at IS NULL AND deprecated_at IS NULL;

-- ============================================================================
-- App Schema - Account Membership Indexes
-- ============================================================================

-- App-based membership lookups
CREATE INDEX IF NOT EXISTS idx_membership_app 
    ON app.account_membership(application_id);

-- User identity lookups
CREATE INDEX IF NOT EXISTS idx_membership_user 
    ON app.account_membership(user_identity_id);

-- Status-based filtering
CREATE INDEX IF NOT EXISTS idx_membership_status 
    ON app.account_membership(status);

-- Composite: App + Status
CREATE INDEX IF NOT EXISTS idx_membership_app_status 
    ON app.account_membership(application_id, status);

-- ============================================================================
-- App Schema - Roles and Permissions Indexes
-- ============================================================================

-- Role lookups by app
CREATE INDEX IF NOT EXISTS idx_roles_app 
    ON app.roles_permissions(application_id);

-- Role code lookups
CREATE INDEX IF NOT EXISTS idx_roles_code 
    ON app.roles_permissions(role_code);

-- ============================================================================
-- App Schema - User Role Assignment Indexes
-- ============================================================================

-- Membership-based lookups
CREATE INDEX IF NOT EXISTS idx_user_roles_membership 
    ON app.user_role_assignments(membership_id);

-- Role-based lookups
CREATE INDEX IF NOT EXISTS idx_user_roles_role 
    ON app.user_role_assignments(role_id);

COMMIT;
