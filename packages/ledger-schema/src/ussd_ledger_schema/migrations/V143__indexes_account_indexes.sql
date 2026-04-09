-- =============================================================================
-- Migration: V144__indexes_account_indexes
-- Description: indexes: account_indexes
-- Dependencies: V143
-- Generated: 2026-04-02 16:56:47 UTC
-- FIXED: Removed indexes referencing non-existent columns
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- ============================================================================
-- App Schema - Account Indexes
-- ============================================================================

-- Application registry
-- FIXED: Using archived_at instead of is_current
CREATE INDEX IF NOT EXISTS idx_app_registry_status ON app.application_registry(status, archived_at);
CREATE INDEX IF NOT EXISTS idx_app_registry_tier ON app.application_registry(app_tier, archived_at);

-- Account membership
-- FIXED: Using user_identity_id instead of account_id
CREATE INDEX IF NOT EXISTS idx_account_membership_account ON app.account_membership(user_identity_id);
CREATE INDEX IF NOT EXISTS idx_account_membership_app ON app.account_membership(application_id);
CREATE INDEX IF NOT EXISTS idx_account_membership_status ON app.account_membership(status, created_at);

-- Roles and permissions
-- FIXED: Removed is_current reference
CREATE INDEX IF NOT EXISTS idx_roles_app ON app.roles_permissions(application_id);
-- FIXED: parent_role_ids is an array, not a single column
CREATE INDEX IF NOT EXISTS idx_roles_parent ON app.roles_permissions USING GIN (parent_role_ids);

-- User role assignments
-- FIXED: Removed is_current reference
CREATE INDEX IF NOT EXISTS idx_user_roles_membership ON app.user_role_assignments(membership_id);
CREATE INDEX IF NOT EXISTS idx_user_roles_role ON app.user_role_assignments(role_id);

COMMIT;
