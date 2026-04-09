-- =============================================================================
-- Migration: V151__views_current_active_roles
-- Description: views: current_active_roles
-- Dependencies: V150
-- Generated: 2026-04-02 16:56:47 UTC
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

/**
 * =============================================================================
 * USSD IMMUTABLE LEDGER KERNEL - VIEW: CURRENT ACTIVE ROLES
 * =============================================================================
 * 
 * Feature:      CORE-APP-VIEW-001
 * Description:  Denormalized view of currently active role assignments
 *               for each membership. Filters by temporal validity,
 *               approval status, and revocation state.
 * 
 * Version:      1.0.0
 * Author:       Eng. llunzwe
 * Created:      2026-03-30
 * 
 * DEPENDENCIES:
 *   - app.account_membership
 *   - app.roles_permissions
 *   - app.user_role_assignments
 * 
 * CHANGE LOG:
 *   1.0.0 - Initial view creation
 * =============================================================================
 */



-- ============================================================================
-- COMPLIANCE STANDARDS
-- ============================================================================
-- ISO/IEC 27001:2022 - ISMS Framework (Controls A.5.x - A.9.x)
-- ISO/IEC 27017:2015 - Cloud Security Controls (Multi-tenancy)
-- ISO/IEC 27018:2019 - PII Protection in Public Clouds
-- ISO 9001:2015 - Quality Management Systems
-- ISO 31000:2018 - Risk Management Guidelines
-- ============================================================================
-- CODING PRACTICES:
-- - Use parameterized queries to prevent SQL injection
-- - Implement proper error handling with transaction rollback
-- - Use SECURITY DEFINER
-- - Enforce RLS policies for multi-tenant data isolation
-- - Use explicit column lists (avoid SELECT *)
-- - Add audit logging for all security-relevant operations
-- - Use UUIDs for primary identifiers to prevent enumeration
-- - Implement optimistic locking with version columns
-- - Use TIMESTAMPTZ for all timestamp columns
-- - Validate all inputs with CHECK constraints
-- ============================================================================

-- =============================================================================
-- VIEW: app.v_current_active_roles
-- =============================================================================

DROP VIEW IF EXISTS app.v_current_active_roles CASCADE;

CREATE OR REPLACE VIEW app.v_current_active_roles AS

WITH RECURSIVE role_hierarchy AS (
    -- Base: Direct role assignments
    SELECT 
        ra.assignment_id,
        ra.membership_id,
        ra.role_id,  -- [RBAC] ISO 27001 A.9.2.2: Role assignment reference
        rp.role_code,
        rp.role_name,
        rp.role_type,
        rp.role_category,
        rp.permissions as direct_permissions,
        rp.entitlement_limits,
        ra.assignment_type,  -- [RBAC] ISO 27001: Assignment classification (direct/inherited/delegated)
        ra.valid_from,  -- [RBAC] ISO 27001: Temporal access control boundaries
        ra.valid_until,  -- [RBAC] ISO 27001: Temporal access control boundaries
        ra.condition_expression,
        ra.resource_scope,
        ra.is_break_glass,  -- [RBAC] ISO 27001: Emergency access indicator
        ra.break_glass_expires_at,
        0 as inheritance_level,
        ARRAY[ra.role_id] as role_path  -- [RBAC] ISO 27001 A.9.2.2: Role assignment reference
    FROM app.user_role_assignments ra
    INNER JOIN app.roles_permissions rp ON ra.role_id = rp.role_id  -- [RBAC] ISO 27001 A.9.2.2: Role assignment reference
    WHERE ra.is_revoked = FALSE
      AND ra.approval_status = 'approved'
      AND ra.valid_from <= NOW()  -- [RBAC] ISO 27001: Temporal access control boundaries
      AND (ra.valid_until IS NULL OR ra.valid_until > NOW())  -- [RBAC] ISO 27001: Temporal access control boundaries
      AND (ra.is_break_glass = FALSE OR ra.break_glass_expires_at > NOW())  -- [RBAC] ISO 27001: Emergency access indicator
    
    UNION ALL
    
    -- Recursive: Inherited roles
    SELECT 
        rh.assignment_id,
        rh.membership_id,
        rp.role_id,  -- [RBAC] ISO 27001 A.9.2.2: Role assignment reference
        rp.role_code,
        rp.role_name,
        rp.role_type,
        rp.role_category,
        rp.permissions as direct_permissions,
        rp.entitlement_limits,
        'inherited'::VARCHAR(20) as assignment_type,
        rh.valid_from,  -- [RBAC] ISO 27001: Temporal access control boundaries
        rh.valid_until,  -- [RBAC] ISO 27001: Temporal access control boundaries
        rh.condition_expression,
        rh.resource_scope,
        rh.is_break_glass,  -- [RBAC] ISO 27001: Emergency access indicator
        rh.break_glass_expires_at,
        rh.inheritance_level + 1,
        rh.role_path || rp.role_id  -- [RBAC] ISO 27001 A.9.2.2: Role assignment reference
    FROM role_hierarchy rh
    INNER JOIN app.roles_permissions rp ON rp.parent_role_ids @> ARRAY[rh.role_id]  -- [RBAC] ISO 27001 A.9.2.2: Role assignment reference
    WHERE rh.inheritance_level < 5  -- Prevent infinite recursion
      AND NOT rp.role_id = ANY(rh.role_path)  -- Prevent cycles
)

SELECT 
    -- Membership identification
    rh.assignment_id,
    rh.membership_id,
    am.user_identity_id,
    am.application_id,
    ar.app_code,
    
    -- Role information
    rh.role_id,  -- [RBAC] ISO 27001 A.9.2.2: Role assignment reference
    rh.role_code,
    rh.role_name,
    rh.role_type,
    rh.role_category,
    rh.inheritance_level,
    
    -- Assignment details
    rh.assignment_type,  -- [RBAC] ISO 27001: Assignment classification (direct/inherited/delegated)
    rh.valid_from,  -- [RBAC] ISO 27001: Temporal access control boundaries
    rh.valid_until,  -- [RBAC] ISO 27001: Temporal access control boundaries
    
    -- Permissions (direct + inherited aggregation)
    rh.direct_permissions,
    
    -- Entitlements
    rh.entitlement_limits,
    
    -- Resource scoping
    rh.resource_scope,
    
    -- Special access
    rh.is_break_glass,  -- [RBAC] ISO 27001: Emergency access indicator
    rh.break_glass_expires_at,
    
    -- Temporal validity check
    CASE 
        WHEN rh.valid_from <= NOW() AND (rh.valid_until IS NULL OR rh.valid_until > NOW())  -- [RBAC] ISO 27001: Temporal access control boundaries
        THEN TRUE 
        ELSE FALSE 
    END as is_temporally_valid,
    
    -- Metadata
    NOW() as calculated_at

FROM role_hierarchy rh
INNER JOIN app.account_membership am ON rh.membership_id = am.membership_id
INNER JOIN app.application_registry ar ON am.application_id = ar.application_id
WHERE am.status = 'active';

-- =============================================================================
-- COMMENTS
-- =============================================================================
COMMENT ON VIEW app.v_current_active_roles IS 
    'Currently active role assignments with temporal validity. Feature: CORE-APP-VIEW-001';

-- =============================================================================
-- INDEXES (for materialized view)
-- =============================================================================

-- Create materialized view for performance
CREATE MATERIALIZED VIEW IF NOT EXISTS app.mv_current_active_roles AS
SELECT * FROM app.v_current_active_roles;

-- Create indexes on materialized view
CREATE UNIQUE INDEX IF NOT EXISTS idx_mv_active_roles_assignment 
    ON app.mv_current_active_roles(assignment_id);

CREATE INDEX IF NOT EXISTS idx_mv_active_roles_membership 
    ON app.mv_current_active_roles(membership_id);

CREATE INDEX IF NOT EXISTS idx_mv_active_roles_app 
    ON app.mv_current_active_roles(application_id);

CREATE INDEX IF NOT EXISTS idx_mv_active_roles_role 
    ON app.mv_current_active_roles(role_id);  -- [RBAC] ISO 27001 A.9.2.2: Role assignment reference

-- =============================================================================
-- REFRESH FUNCTION
-- =============================================================================

CREATE OR REPLACE FUNCTION app.refresh_active_roles()
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER  -- [RBAC] ISO 27001: Privileged function execution context
AS $$
BEGIN  -- [TXN] ISO 27001: ACID transaction boundary
    -- Refresh the materialized view
    REFRESH MATERIALIZED VIEW CONCURRENTLY app.mv_current_active_roles;  -- [TXN] ISO 9001: Non-blocking index creation
    
    -- Log refresh
    INSERT INTO core.t_audit_log (action, entity_type, entity_id, details, created_at)  -- [AUDIT] ISO 27001 A.8.15: Security event logging
    VALUES ('mv_refresh', 'materialized_view', NULL, 
        jsonb_build_object('view_name', 'app.mv_current_active_roles', 'refreshed_at', NOW()),
        NOW());
END;
$$;

-- =============================================================================
-- IMPLEMENTATION NOTES
-- =============================================================================
-- 1. Recursive CTE handles role inheritance up to 5 levels
-- 2. Cycle detection prevents infinite recursion
-- 3. Temporal validity checked at query time
-- 4. Break-glass assignments included only if not expired
-- 5. Consider materializing for performance on large datasets
-- 6. Refresh materialized view when role assignments change
-- =============================================================================

COMMIT;
