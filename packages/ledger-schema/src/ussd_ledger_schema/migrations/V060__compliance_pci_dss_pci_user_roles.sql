-- =============================================================================
-- Migration: V064__compliance_pci_dss_pci_user_roles
-- Description: Compliance pci_dss: pci_user_roles
-- Dependencies: V063
-- Generated: 2026-04-02 16:56:46 UTC
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- =============================================================================
-- USSD KERNEL COMPLIANCE SCHEMA - PCI DSS User Role Management
-- Enterprise-Grade Immutable Ledger System
-- =============================================================================
-- FILENAME:    003_pci_user_roles.sql
-- SCHEMA:      core
-- TABLE:       pci_user_roles
-- DESCRIPTION: PCI DSS Requirement 7 & 8 - Role-based access control
-- 
-- COMPLIANCE:  PCI DSS v4.0 Requirements 7, 8
--              ISO/IEC 27001:2022 A.5.18 (Access Rights)
--              SOX Section 404 (Internal Controls)
-- =============================================================================

/*
================================================================================
PCI DSS REQUIREMENT MAPPING
================================================================================

Requirement 7: Restrict Access to System Components
├── 7.1: Access limited to required personnel
├── 7.2: Access based on job classification
├── 7.3: Least privilege principle
└── 7.4: Default deny-all setting

Requirement 8: Identify Users and Authenticate Access
├── 8.1: User identification management
├── 8.3: Unique authentication credentials
└── 8.5: Third-party user management

================================================================================
*/

-- =============================================================================
-- CREATE TABLE: pci_user_roles
-- =============================================================================

CREATE TABLE IF NOT EXISTS core.pci_user_roles (
    role_assignment_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    -- User identification
    user_id UUID NOT NULL REFERENCES core.account_registry(account_id),
    user_name VARCHAR(255),
    
    -- Role identification
    role_code VARCHAR(50) NOT NULL,
    role_name VARCHAR(100) NOT NULL,
    role_description TEXT,
    
    -- PCI-specific role classification
    role_classification VARCHAR(50) NOT NULL 
        CHECK (role_classification IN (
            'ADMIN',                    -- System administrators
            'SECURITY_ADMIN',           -- Security officers
            'AUDITOR',                  -- Internal/external auditors
            'OPERATOR',                 -- System operators
            'READ_ONLY',                -- Read-only access
            'VENDOR',                   -- Third-party vendors
            'CUSTOMER_SERVICE',         -- Customer support
            'DBA',                      -- Database administrators
            'NETWORK_ADMIN',            -- Network administrators
            'APPLICATION_ADMIN',        -- Application administrators
            'BACKUP_OPERATOR',          -- Backup operators
            'EMERGENCY_ACCESS'          -- Break-glass accounts
        )),
    
    -- CDE access level (Cardholder Data Environment)
    cde_access_level VARCHAR(20) NOT NULL DEFAULT 'NONE'
        CHECK (cde_access_level IN ('NONE', 'READ_ONLY', 'WRITE', 'FULL')),
    
    -- PAN access permissions
    pan_access_allowed BOOLEAN DEFAULT FALSE,
    pan_access_scope VARCHAR(50), -- FULL, MASKED, LAST4_ONLY
    
    -- Permissions
    permissions JSONB NOT NULL DEFAULT '[]', -- Array of permission strings
    /* Example: [
        "transaction:read",
        "account:read",
        "report:generate"
    ] */
    
    -- Scope limitations
    scope_type VARCHAR(50) DEFAULT 'SYSTEM', -- SYSTEM, APPLICATION, MERCHANT, ORGANIZATION, BRANCH
    scope_id UUID, -- Specific scope identifier
    scope_restrictions JSONB, -- {merchants: [id1, id2], applications: [id1]}
    
    -- Time-based restrictions
    time_restrictions JSONB, -- {allowed_hours: "08:00-18:00", timezone: "UTC"}
    location_restrictions JSONB, -- {allowed_countries: ["US", "CA"], blocked_ips: []}
    
    -- Approval workflow (PCI DSS requires documented approval)
    approval_status VARCHAR(20) NOT NULL DEFAULT 'PENDING'
        CHECK (approval_status IN ('PENDING', 'APPROVED', 'REJECTED', 'REVOKED')),
    approved_by UUID REFERENCES core.account_registry(account_id),
    approved_at TIMESTAMPTZ,
    approval_reference VARCHAR(100), -- Ticket/change request reference
    approval_notes TEXT,
    
    -- Temporal validity
    valid_from TIMESTAMPTZ NOT NULL DEFAULT core.precise_now(),
    valid_until TIMESTAMPTZ,
    
    -- Status
    status VARCHAR(20) NOT NULL DEFAULT 'ACTIVE'
        CHECK (status IN ('ACTIVE', 'SUSPENDED', 'REVOKED', 'EXPIRED')),
    
    -- Suspension/Revocation
    suspended_at TIMESTAMPTZ,
    suspended_by UUID REFERENCES core.account_registry(account_id),
    suspension_reason TEXT,
    revoked_at TIMESTAMPTZ,
    revoked_by UUID REFERENCES core.account_registry(account_id),
    revocation_reason TEXT,
    
    -- Compliance review
    last_reviewed_at TIMESTAMPTZ,
    last_reviewed_by UUID REFERENCES core.account_registry(account_id),
    next_review_due DATE,
    review_notes TEXT,
    
    -- Privileged access management (PAM)
    is_privileged BOOLEAN DEFAULT FALSE,
    pam_managed BOOLEAN DEFAULT FALSE, -- Managed by PAM system
    checkout_required BOOLEAN DEFAULT FALSE, -- Require privileged access checkout
    max_checkout_duration_minutes INTEGER DEFAULT 240,
    
    -- Third-party/vendor specific
    is_third_party BOOLEAN DEFAULT FALSE,
    vendor_name VARCHAR(100),
    vendor_contact_email VARCHAR(255),
    contract_reference VARCHAR(100),
    background_check_verified BOOLEAN DEFAULT FALSE,
    background_check_date DATE,
    
    -- Emergency/Break-glass
    is_emergency_access BOOLEAN DEFAULT FALSE,
    emergency_approval_required UUID[], -- Users who must approve emergency access
    emergency_use_justification TEXT,
    
    -- Audit
    created_at TIMESTAMPTZ NOT NULL DEFAULT core.precise_now(),
    created_by UUID REFERENCES core.account_registry(account_id),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT core.precise_now(),
    updated_by UUID REFERENCES core.account_registry(account_id),
    
    -- Immutable record hash
    record_hash VARCHAR(64) NOT NULL DEFAULT 'PENDING',
    
    -- Constraints
    CONSTRAINT chk_pci_role_approval CHECK (
        (approval_status NOT IN ('APPROVED', 'ACTIVE')) OR 
        (approved_by IS NOT NULL AND approved_at IS NOT NULL)
    ),
    CONSTRAINT chk_pci_role_validity CHECK (
        (status != 'ACTIVE') OR (valid_until IS NULL OR valid_until > core.precise_now())
    ),
    CONSTRAINT chk_pci_role_pam CHECK (
        (is_privileged = FALSE) OR (checkout_required IS NOT NULL)
    ),
    CONSTRAINT chk_pci_role_emergency CHECK (
        (is_emergency_access = FALSE) OR (emergency_approval_required IS NOT NULL)
    )
);

-- =============================================================================
-- INDEXES
-- =============================================================================

-- Primary lookups
CREATE INDEX IF NOT EXISTS idx_pci_roles_user 
    ON core.pci_user_roles(user_id, status, valid_from DESC);

-- Role classification
CREATE INDEX IF NOT EXISTS idx_pci_roles_classification 
    ON core.pci_user_roles(role_classification, cde_access_level, status);

-- CDE access tracking
CREATE INDEX IF NOT EXISTS idx_pci_roles_cde 
    ON core.pci_user_roles(cde_access_level, status) 
    WHERE cde_access_level IN ('READ_ONLY', 'WRITE', 'FULL');

-- PAN access tracking
CREATE INDEX IF NOT EXISTS idx_pci_roles_pan 
    ON core.pci_user_roles(pan_access_allowed, status) 
    WHERE pan_access_allowed = TRUE;

-- Privileged access
CREATE INDEX IF NOT EXISTS idx_pci_roles_privileged 
    ON core.pci_user_roles(is_privileged, status) 
    WHERE is_privileged = TRUE;

-- Third-party access
CREATE INDEX IF NOT EXISTS idx_pci_roles_vendor 
    ON core.pci_user_roles(is_third_party, status) 
    WHERE is_third_party = TRUE;

-- Approval tracking
CREATE INDEX IF NOT EXISTS idx_pci_roles_approval 
    ON core.pci_user_roles(approval_status, approved_at);

-- Review tracking
CREATE INDEX IF NOT EXISTS idx_pci_roles_review 
    ON core.pci_user_roles(next_review_due, status) 
    WHERE status = 'ACTIVE';

-- Active roles by scope
CREATE INDEX IF NOT EXISTS idx_pci_roles_scope 
    ON core.pci_user_roles(scope_type, scope_id, status) 
    WHERE status = 'ACTIVE';

-- Emergency access
CREATE INDEX IF NOT EXISTS idx_pci_roles_emergency 
    ON core.pci_user_roles(is_emergency_access, status) 
    WHERE is_emergency_access = TRUE;

-- =============================================================================
-- TRIGGERS
-- =============================================================================

-- Update timestamp and hash
CREATE OR REPLACE FUNCTION core.update_pci_role()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    NEW.updated_at := core.precise_now();
    
    -- Compute hash
    NEW.record_hash := core.generate_hash(
        NEW.role_assignment_id::TEXT || 
        NEW.user_id::TEXT || 
        NEW.role_classification ||
        NEW.cde_access_level ||
        NEW.status ||
        NEW.valid_from::TEXT ||
        COALESCE(NEW.valid_until::TEXT, '')
    );
    
    -- Auto-update status based on validity
    IF NEW.valid_until IS NOT NULL AND NEW.valid_until < core.precise_now() THEN
        NEW.status := 'EXPIRED';
    END IF;
    
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_pci_role_update ON core.pci_user_roles;
CREATE TRIGGER trg_pci_role_update
    BEFORE UPDATE ON core.pci_user_roles
    FOR EACH ROW
    EXECUTE FUNCTION core.update_pci_role();

-- Insert trigger
CREATE OR REPLACE FUNCTION core.insert_pci_role()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    -- Compute initial hash
    NEW.record_hash := core.generate_hash(
        NEW.role_assignment_id::TEXT || 
        NEW.user_id::TEXT || 
        NEW.role_classification ||
        NEW.cde_access_level ||
        NEW.status ||
        NEW.valid_from::TEXT
    );
    
    -- Set next review date if not set
    IF NEW.next_review_due IS NULL AND NEW.status = 'ACTIVE' THEN
        NEW.next_review_due := CURRENT_DATE + INTERVAL '1 year';
    END IF;
    
    -- Log to PCI audit
    INSERT INTO core.pci_audit_events (
        event_type,
        action,
        action_status,
        user_id,
        action_result,
        event_severity
    ) VALUES (
        'ADMIN_ACCESS',
        'ROLE_ASSIGNED',
        'SUCCESS',
        NEW.user_id,
        jsonb_build_object(
            'role_classification', NEW.role_classification,
            'cde_access_level', NEW.cde_access_level,
            'pan_access_allowed', NEW.pan_access_allowed
        )::TEXT,
        CASE 
            WHEN NEW.cde_access_level IN ('WRITE', 'FULL') THEN 'WARNING'
            ELSE 'INFO'
        END
    );
    
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_pci_role_insert ON core.pci_user_roles;
CREATE TRIGGER trg_pci_role_insert
    BEFORE INSERT ON core.pci_user_roles
    FOR EACH ROW
    EXECUTE FUNCTION core.insert_pci_role();

-- Audit status changes
CREATE OR REPLACE FUNCTION core.audit_pci_role_change()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF OLD.status != NEW.status THEN
        INSERT INTO core.pci_audit_events (
            event_type,
            action,
            action_status,
            user_id,
            action_result,
            event_severity
        ) VALUES (
            'ADMIN_ACCESS',
            'ROLE_STATUS_CHANGED',
            'SUCCESS',
            NEW.user_id,
            jsonb_build_object(
                'old_status', OLD.status,
                'new_status', NEW.status,
                'role', NEW.role_classification
            )::TEXT,
            CASE 
                WHEN NEW.status IN ('REVOKED', 'SUSPENDED') THEN 'WARNING'
                WHEN OLD.status IN ('SUSPENDED', 'REVOKED') AND NEW.status = 'ACTIVE' THEN 'CRITICAL'
                ELSE 'INFO'
            END
        );
    END IF;
    
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_pci_role_status_change ON core.pci_user_roles;
CREATE TRIGGER trg_pci_role_status_change
    AFTER UPDATE ON core.pci_user_roles
    FOR EACH ROW
    EXECUTE FUNCTION core.audit_pci_role_change();

-- =============================================================================
-- RLS POLICIES
-- =============================================================================

-- Enable RLS
ALTER TABLE core.pci_user_roles ENABLE ROW LEVEL SECURITY;

-- Policy: Users can view their own roles
CREATE POLICY pci_role_self_access ON core.pci_user_roles
    FOR SELECT
    TO ussd_app_user
    USING (
        user_id = current_setting('app.current_account_id', true)::UUID
    );

-- Policy: Security admins can view all roles
CREATE POLICY pci_role_admin_access ON core.pci_user_roles
    FOR ALL
    TO ussd_app_user
    USING (
        EXISTS (
            SELECT 1 FROM core.pci_user_roles pur
            WHERE pur.user_id = current_setting('app.current_account_id', true)::UUID
            AND pur.role_classification IN ('SECURITY_ADMIN', 'AUDITOR')
            AND pur.status = 'ACTIVE'
        )
    );

-- Policy: Kernel role has full access
CREATE POLICY pci_role_kernel_access ON core.pci_user_roles
    FOR ALL
    TO ussd_kernel_role
    USING (true);

-- =============================================================================
-- HELPER FUNCTIONS
-- =============================================================================

-- Function: Assign role to user
CREATE OR REPLACE FUNCTION core.assign_pci_role(
    p_user_id UUID,
    p_role_classification VARCHAR,
    p_cde_access_level VARCHAR,
    p_pan_access_allowed BOOLEAN,
    p_permissions JSONB,
    p_assigned_by UUID,
    p_approval_reference VARCHAR DEFAULT NULL,
    p_valid_until TIMESTAMPTZ DEFAULT NULL
)
RETURNS UUID
LANGUAGE plpgsql
AS $$
DECLARE
    v_role_id UUID;
BEGIN
    INSERT INTO core.pci_user_roles (
        user_id,
        role_code,
        role_name,
        role_classification,
        cde_access_level,
        pan_access_allowed,
        permissions,
        approved_by,
        approved_at,
        approval_reference,
        approval_status,
        valid_until,
        created_by,
        status
    ) VALUES (
        p_user_id,
        p_role_classification,
        p_role_classification || '_' || p_user_id::TEXT,
        p_role_classification,
        p_cde_access_level,
        p_pan_access_allowed,
        p_permissions,
        p_assigned_by,
        core.precise_now(),
        p_approval_reference,
        'APPROVED',
        p_valid_until,
        p_assigned_by,
        'ACTIVE'
    )
    RETURNING role_assignment_id INTO v_role_id;
    
    RETURN v_role_id;
END;
$$;

-- Function: Check user has permission
CREATE OR REPLACE FUNCTION core.check_pci_permission(
    p_user_id UUID,
    p_permission VARCHAR
)
RETURNS BOOLEAN
LANGUAGE plpgsql
STABLE
AS $$
BEGIN
    RETURN EXISTS (
        SELECT 1 
        FROM core.pci_user_roles pur
        WHERE pur.user_id = p_user_id
          AND pur.status = 'ACTIVE'
          AND pur.approval_status = 'APPROVED'
          AND (pur.valid_until IS NULL OR pur.valid_until > core.precise_now())
          AND pur.permissions @> to_jsonb(p_permission)
    );
END;
$$;

-- Function: Get user's effective roles
CREATE OR REPLACE FUNCTION core.get_user_pci_roles(
    p_user_id UUID
)
RETURNS TABLE (
    role_assignment_id UUID,
    role_classification VARCHAR,
    cde_access_level VARCHAR,
    pan_access_allowed BOOLEAN,
    permissions JSONB,
    status VARCHAR,
    valid_until TIMESTAMPTZ
)
LANGUAGE plpgsql
STABLE
AS $$
BEGIN
    RETURN QUERY
    SELECT 
        pur.role_assignment_id,
        pur.role_classification,
        pur.cde_access_level,
        pur.pan_access_allowed,
        pur.permissions,
        pur.status,
        pur.valid_until
    FROM core.pci_user_roles pur
    WHERE pur.user_id = p_user_id
      AND pur.status = 'ACTIVE'
      AND pur.approval_status = 'APPROVED'
      AND (pur.valid_until IS NULL OR pur.valid_until > core.precise_now())
    ORDER BY pur.valid_from DESC;
END;
$$;

-- Function: Revoke role
CREATE OR REPLACE FUNCTION core.revoke_pci_role(
    p_role_assignment_id UUID,
    p_reason TEXT,
    p_revoked_by UUID
)
RETURNS BOOLEAN
LANGUAGE plpgsql
AS $$
BEGIN
    UPDATE core.pci_user_roles
    SET status = 'REVOKED',
        revoked_at = core.precise_now(),
        revoked_by = p_revoked_by,
        revocation_reason = p_reason,
        updated_by = p_revoked_by
    WHERE role_assignment_id = p_role_assignment_id
      AND status = 'ACTIVE';
    
    RETURN FOUND;
END;
$$;

-- Function: Get roles needing review
CREATE OR REPLACE FUNCTION core.get_pci_roles_needing_review(
    p_days_ahead INTEGER DEFAULT 30
)
RETURNS TABLE (
    role_assignment_id UUID,
    user_id UUID,
    role_classification VARCHAR,
    cde_access_level VARCHAR,
    next_review_due DATE,
    days_until_review INTEGER
)
LANGUAGE plpgsql
STABLE
AS $$
BEGIN
    RETURN QUERY
    SELECT 
        pur.role_assignment_id,
        pur.user_id,
        pur.role_classification,
        pur.cde_access_level,
        pur.next_review_due,
        (pur.next_review_due - CURRENT_DATE)::INTEGER as days_until_review
    FROM core.pci_user_roles pur
    WHERE pur.status = 'ACTIVE'
      AND pur.next_review_due <= CURRENT_DATE + p_days_ahead
    ORDER BY pur.next_review_due;
END;
$$;

-- Function: Get privileged users report
CREATE OR REPLACE FUNCTION core.get_privileged_users_report()
RETURNS TABLE (
    user_id UUID,
    user_name VARCHAR,
    role_classification VARCHAR,
    cde_access_level VARCHAR,
    pan_access_allowed BOOLEAN,
    is_third_party BOOLEAN,
    vendor_name VARCHAR,
    last_reviewed_at TIMESTAMPTZ,
    next_review_due DATE
)
LANGUAGE plpgsql
STABLE
AS $$
BEGIN
    RETURN QUERY
    SELECT 
        pur.user_id,
        ar.display_name as user_name,
        pur.role_classification,
        pur.cde_access_level,
        pur.pan_access_allowed,
        pur.is_third_party,
        pur.vendor_name,
        pur.last_reviewed_at,
        pur.next_review_due
    FROM core.pci_user_roles pur
    JOIN core.account_registry ar ON ar.account_id = pur.user_id
    WHERE pur.status = 'ACTIVE'
      AND (
          pur.is_privileged = TRUE
          OR pur.cde_access_level IN ('WRITE', 'FULL')
          OR pur.pan_access_allowed = TRUE
      )
    ORDER BY pur.cde_access_level DESC, pur.role_classification;
END;
$$;

-- =============================================================================
-- TABLE COMMENTS
-- =============================================================================

COMMENT ON TABLE core.pci_user_roles IS 
    'PCI DSS Requirements 7 & 8 - Role-based access control with approval workflow';

COMMENT ON COLUMN core.pci_user_roles.role_classification IS 
    'PCI-specific role type: ADMIN, SECURITY_ADMIN, AUDITOR, OPERATOR, etc.';

COMMENT ON COLUMN core.pci_user_roles.cde_access_level IS 
    'Cardholder Data Environment access: NONE, READ_ONLY, WRITE, FULL';

COMMENT ON COLUMN core.pci_user_roles.pan_access_allowed IS 
    'TRUE if user can access Primary Account Numbers';

COMMENT ON COLUMN core.pci_user_roles.is_privileged IS 
    'TRUE for privileged accounts requiring PAM management';

COMMENT ON COLUMN core.pci_user_roles.approval_status IS 
    'PCI DSS requires documented approval for access grants';

COMMENT ON COLUMN core.pci_user_roles.next_review_due IS 
    'Date when access rights must be re-certified';

-- =============================================================================
-- END OF FILE
-- =============================================================================

COMMIT;
