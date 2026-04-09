-- =============================================================================
-- Migration: V063__compliance_pci_dss_pci_user_sessions
-- Description: Compliance pci_dss: pci_user_sessions
-- Dependencies: V062
-- Generated: 2026-04-02 16:56:46 UTC
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- =============================================================================
-- USSD KERNEL COMPLIANCE SCHEMA - PCI DSS User Session Management
-- Enterprise-Grade Immutable Ledger System
-- =============================================================================
-- FILENAME:    002_pci_user_sessions.sql
-- SCHEMA:      core
-- TABLE:       pci_user_sessions
-- DESCRIPTION: PCI DSS Requirement 8.2.3 - MFA and session management
-- 
-- COMPLIANCE:  PCI DSS v4.0 Requirement 8
--              ISO/IEC 27001:2022 A.9.2 (Access Management)
--              NIST SP 800-63B (Digital Identity Guidelines)
-- =============================================================================

/*
================================================================================
PCI DSS REQUIREMENT 8 MAPPING
================================================================================

Requirement 8.2: Multi-factor authentication (MFA) required for access
├── 8.2.3: MFA implemented for all remote access
├── 8.2.4: MFA implemented for all local access (admin)
├── 8.2.5: MFA mechanisms independent
└── 8.2.6: MFA bypass mechanisms prohibited

Requirement 8.3: Authentication mechanisms secured
├── 8.3.1: Passwords/phrases meet complexity
├── 8.3.2: Strong cryptography for transmission
├── 8.3.3: Unique authentication credentials
└── 8.3.4: Account lockout after failed attempts

Requirement 8.4: Authentication policies/procedures
================================================================================
*/

-- =============================================================================
-- CREATE TABLE: pci_user_sessions
-- =============================================================================

CREATE TABLE IF NOT EXISTS core.pci_user_sessions (
    session_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    -- Session identification
    session_token_hash VARCHAR(64) NOT NULL, -- Hash of session token
    session_type VARCHAR(20) NOT NULL 
        CHECK (session_type IN ('INTERACTIVE', 'API', 'BATCH', 'SERVICE_ACCOUNT', 'EMERGENCY')),
    
    -- User reference
    user_id UUID NOT NULL REFERENCES core.account_registry(account_id),
    user_name VARCHAR(255),
    application_id UUID,
    
    -- Role context
    role_id UUID REFERENCES core.pci_user_roles(role_assignment_id),
    role_classification VARCHAR(50), -- Cached from role
    cde_access_level VARCHAR(20), -- NONE, READ_ONLY, WRITE, FULL
    
    -- Session lifecycle
    session_status VARCHAR(20) NOT NULL DEFAULT 'ACTIVE' 
        CHECK (session_status IN ('ACTIVE', 'EXPIRED', 'TERMINATED', 'SUSPICIOUS', 'COMPROMISED')),
    
    -- Authentication timestamps
    authenticated_at TIMESTAMPTZ NOT NULL DEFAULT core.precise_now(),
    expires_at TIMESTAMPTZ NOT NULL,
    absolute_timeout_at TIMESTAMPTZ NOT NULL, -- Max session length
    last_activity_at TIMESTAMPTZ NOT NULL DEFAULT core.precise_now(),
    terminated_at TIMESTAMPTZ,
    termination_reason VARCHAR(100),
    terminated_by UUID REFERENCES core.account_registry(account_id),
    
    -- MFA tracking (PCI DSS Req 8.2.3)
    mfa_required BOOLEAN NOT NULL DEFAULT FALSE,
    mfa_verified BOOLEAN NOT NULL DEFAULT FALSE,
    mfa_verified_at TIMESTAMPTZ,
    mfa_method VARCHAR(50) CHECK (mfa_method IN ('TOTP', 'SMS', 'EMAIL', 'HARDWARE_TOKEN', 'BIOMETRIC', 'PUSH', 'FIDO2')),
    mfa_challenge_id UUID,
    step_up_auth_triggered BOOLEAN DEFAULT FALSE,
    step_up_verified BOOLEAN DEFAULT FALSE,
    step_up_verified_at TIMESTAMPTZ,
    
    -- Privilege elevation
    elevated_privilege BOOLEAN DEFAULT FALSE,
    elevated_at TIMESTAMPTZ,
    elevated_until TIMESTAMPTZ,
    elevation_reason TEXT,
    elevation_approved_by UUID REFERENCES core.account_registry(account_id),
    
    -- Device context
    ip_address INET NOT NULL,
    ip_address_previous INET, -- For anomaly detection
    user_agent TEXT,
    device_fingerprint VARCHAR(64),
    device_trust_level VARCHAR(20) CHECK (device_trust_level IN ('HIGH', 'MEDIUM', 'LOW', 'UNTRUSTED')),
    device_verified BOOLEAN DEFAULT FALSE,
    
    -- Geolocation
    geolocation JSONB, -- {country, city, lat, lon, accuracy}
    geo_anomaly_detected BOOLEAN DEFAULT FALSE,
    geo_previous_country VARCHAR(2),
    
    -- Activity tracking
    activity_count INTEGER DEFAULT 0,
    cde_access_count INTEGER DEFAULT 0, -- Cardholder Data Environment access count
    failed_action_count INTEGER DEFAULT 0,
    
    -- PAN access tracking
    pan_access_count INTEGER DEFAULT 0,
    last_pan_access_at TIMESTAMPTZ,
    
    -- Security monitoring
    concurrent_sessions INTEGER, -- At time of creation
    session_anomaly_score INTEGER DEFAULT 0, -- 0-100
    risk_flags JSONB DEFAULT '{}', -- {new_device, suspicious_location, velocity_exceeded, ...}
    
    -- Session binding (prevents session hijacking)
    tls_fingerprint VARCHAR(64),
    binding_token_hash VARCHAR(64),
    
    -- Audit
    created_at TIMESTAMPTZ NOT NULL DEFAULT core.precise_now(),
    record_hash VARCHAR(64) NOT NULL DEFAULT 'PENDING',
    
    -- Constraints
    CONSTRAINT chk_pci_session_mfa CHECK (
        (mfa_required = FALSE) OR (mfa_verified = TRUE)
    ),
    CONSTRAINT chk_pci_session_elevation CHECK (
        (elevated_privilege = FALSE) OR (elevation_approved_by IS NOT NULL)
    ),
    CONSTRAINT chk_pci_session_timeout CHECK (
        expires_at > authenticated_at
    )
);

-- =============================================================================
-- INDEXES
-- =============================================================================

-- Primary lookups
CREATE INDEX IF NOT EXISTS idx_pci_sessions_user 
    ON core.pci_user_sessions(user_id, session_status, authenticated_at DESC);

-- Active sessions monitoring
CREATE INDEX IF NOT EXISTS idx_pci_sessions_active 
    ON core.pci_user_sessions(session_id) 
    WHERE session_status = 'ACTIVE';

-- Expiry monitoring
CREATE INDEX IF NOT EXISTS idx_pci_sessions_expiry 
    ON core.pci_user_sessions(expires_at) 
    WHERE session_status = 'ACTIVE';

-- MFA status (for compliance reporting)
CREATE INDEX IF NOT EXISTS idx_pci_sessions_mfa 
    ON core.pci_user_sessions(mfa_verified, mfa_required) 
    WHERE mfa_required = TRUE;

-- CDE access tracking
CREATE INDEX IF NOT EXISTS idx_pci_sessions_cde 
    ON core.pci_user_sessions(cde_access_level, session_status) 
    WHERE cde_access_level IN ('READ_ONLY', 'WRITE', 'FULL');

-- Device tracking
CREATE INDEX IF NOT EXISTS idx_pci_sessions_device 
    ON core.pci_user_sessions(device_fingerprint, last_activity_at DESC);

-- IP tracking
CREATE INDEX IF NOT EXISTS idx_pci_sessions_ip 
    ON core.pci_user_sessions(ip_address, authenticated_at DESC);

-- Privilege elevation monitoring
CREATE INDEX IF NOT EXISTS idx_pci_sessions_elevated 
    ON core.pci_user_sessions(elevated_privilege, elevated_until) 
    WHERE elevated_privilege = TRUE AND session_status = 'ACTIVE';

-- Anomaly detection
CREATE INDEX IF NOT EXISTS idx_pci_sessions_anomaly 
    ON core.pci_user_sessions(session_anomaly_score DESC) 
    WHERE session_anomaly_score > 50 AND session_status = 'ACTIVE';

-- Suspicious sessions
CREATE INDEX IF NOT EXISTS idx_pci_sessions_suspicious 
    ON core.pci_user_sessions(session_status) 
    WHERE session_status IN ('SUSPICIOUS', 'COMPROMISED');

-- =============================================================================
-- TRIGGERS
-- =============================================================================

-- Update record hash and timestamps
CREATE OR REPLACE FUNCTION core.update_pci_session()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    -- Update last activity
    NEW.last_activity_at := core.precise_now();
    
    -- Update CDE access timestamp if applicable
    IF NEW.cde_access_count > OLD.cde_access_count THEN
        NEW.last_cde_access_at := core.precise_now();
    END IF;
    
    -- Compute hash
    NEW.record_hash := core.generate_hash(
        NEW.session_id::TEXT || 
        NEW.user_id::TEXT || 
        NEW.session_status ||
        NEW.ip_address::TEXT ||
        NEW.authenticated_at::TEXT ||
        NEW.mfa_verified::TEXT ||
        NEW.cde_access_count::TEXT
    );
    
    -- Auto-terminate expired sessions
    IF NEW.expires_at < core.precise_now() AND NEW.session_status = 'ACTIVE' THEN
        NEW.session_status := 'EXPIRED';
        NEW.termination_reason := 'SESSION_TIMEOUT';
        NEW.terminated_at := core.precise_now();
    END IF;
    
    -- Check absolute timeout
    IF NEW.absolute_timeout_at < core.precise_now() AND NEW.session_status = 'ACTIVE' THEN
        NEW.session_status := 'EXPIRED';
        NEW.termination_reason := 'ABSOLUTE_TIMEOUT';
        NEW.terminated_at := core.precise_now();
    END IF;
    
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_pci_session_update ON regardless;
CREATE TRIGGER trg_pci_session_update
    BEFORE UPDATE ON core.pci_user_sessions
    FOR EACH ROW
    EXECUTE FUNCTION core.update_pci_session();

-- Insert trigger for hash and validation
CREATE OR REPLACE FUNCTION core.insert_pci_session()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    v_concurrent_count INTEGER;
BEGIN
    -- Count concurrent sessions for this user
    SELECT COUNT(*) INTO v_concurrent_count
    FROM core.pci_user_sessions
    WHERE user_id = NEW.user_id
      AND session_status = 'ACTIVE';
    
    NEW.concurrent_sessions := v_concurrent_count + 1;
    
    -- Compute initial hash
    NEW.record_hash := core.generate_hash(
        NEW.session_id::TEXT || 
        NEW.user_id::TEXT || 
        NEW.session_status ||
        NEW.ip_address::TEXT ||
        NEW.authenticated_at::TEXT ||
        NEW.mfa_verified::TEXT
    );
    
    -- Log session creation to PCI audit
    INSERT INTO core.pci_audit_events (
        event_type,
        action,
        action_status,
        user_id,
        session_id,
        ip_address,
        mfa_required,
        mfa_verified,
        cde_scope,
        event_severity
    ) VALUES (
        'SESSION_EVENT',
        'SESSION_CREATED',
        'SUCCESS',
        NEW.user_id,
        NEW.session_id::TEXT,
        NEW.ip_address,
        NEW.mfa_required,
        NEW.mfa_verified,
        NEW.cde_access_level IN ('READ_ONLY', 'WRITE', 'FULL'),
        'INFO'
    );
    
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_pci_session_insert ON core.pci_user_sessions;
CREATE TRIGGER trg_pci_session_insert
    BEFORE INSERT ON core.pci_user_sessions
    FOR EACH ROW
    EXECUTE FUNCTION core.insert_pci_session();

-- Audit session termination
CREATE OR REPLACE FUNCTION core.audit_pci_session_termination()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF OLD.session_status = 'ACTIVE' AND NEW.session_status != 'ACTIVE' THEN
        INSERT INTO core.pci_audit_events (
            event_type,
            action,
            action_status,
            user_id,
            session_id,
            action_result,
            event_severity
        ) VALUES (
            'SESSION_EVENT',
            'SESSION_TERMINATED',
            'SUCCESS',
            NEW.user_id,
            NEW.session_id::TEXT,
            NEW.termination_reason,
            CASE 
                WHEN NEW.session_status IN ('SUSPICIOUS', 'COMPROMISED') THEN 'CRITICAL'
                ELSE 'INFO'
            END
        );
    END IF;
    
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_pci_session_termination ON core.pci_user_sessions;
CREATE TRIGGER trg_pci_session_termination
    AFTER UPDATE ON core.pci_user_sessions
    FOR EACH ROW
    EXECUTE FUNCTION core.audit_pci_session_termination();

-- =============================================================================
-- RLS POLICIES
-- =============================================================================

-- Enable RLS
ALTER TABLE core.pci_user_sessions ENABLE ROW LEVEL SECURITY;

-- Policy: Users can view their own sessions
CREATE POLICY pci_session_self_access ON core.pci_user_sessions
    FOR SELECT
    TO ussd_app_user
    USING (
        user_id = current_setting('app.current_account_id', true)::UUID
    );

-- Policy: Security admins can view all sessions
CREATE POLICY pci_session_admin_access ON core.pci_user_sessions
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

-- Policy: No direct modifications except kernel
CREATE POLICY pci_session_no_user_update ON core.pci_user_sessions
    FOR UPDATE
    TO ussd_app_user
    USING (
        user_id = current_setting('app.current_account_id', true)::UUID
        AND session_status = 'ACTIVE'
    );

-- Policy: Kernel role has full access
CREATE POLICY pci_session_kernel_access ON core.pci_user_sessions
    FOR ALL
    TO ussd_kernel_role
    USING (true);

-- =============================================================================
-- HELPER FUNCTIONS
-- =============================================================================

-- Function: Create new session
CREATE OR REPLACE FUNCTION core.create_pci_session(
    p_user_id UUID,
    p_session_type VARCHAR,
    p_ip_address INET,
    p_user_agent TEXT,
    p_device_fingerprint VARCHAR(64),
    p_mfa_required BOOLEAN,
    p_mfa_verified BOOLEAN,
    p_mfa_method VARCHAR,
    p_cde_access_level VARCHAR DEFAULT 'NONE',
    p_session_duration_minutes INTEGER DEFAULT 30,
    p_absolute_timeout_hours INTEGER DEFAULT 8
)
RETURNS UUID
LANGUAGE plpgsql
AS $$
DECLARE
    v_session_id UUID;
    v_token_hash VARCHAR(64);
BEGIN
    -- Generate session token hash (actual token should be generated by application)
    v_token_hash := encode(digest(gen_random_uuid()::TEXT || p_user_id::TEXT || NOW()::TEXT, 'sha256'), 'hex');
    
    INSERT INTO core.pci_user_sessions (
        session_token_hash,
        session_type,
        user_id,
        ip_address,
        user_agent,
        device_fingerprint,
        mfa_required,
        mfa_verified,
        mfa_method,
        mfa_verified_at,
        cde_access_level,
        expires_at,
        absolute_timeout_at,
        device_trust_level
    ) VALUES (
        v_token_hash,
        p_session_type,
        p_user_id,
        p_ip_address,
        p_user_agent,
        p_device_fingerprint,
        p_mfa_required,
        p_mfa_verified,
        p_mfa_method,
        CASE WHEN p_mfa_verified THEN core.precise_now() ELSE NULL END,
        p_cde_access_level,
        core.precise_now() + (p_session_duration_minutes || ' minutes')::INTERVAL,
        core.precise_now() + (p_absolute_timeout_hours || ' hours')::INTERVAL,
        'MEDIUM'
    )
    RETURNING session_id INTO v_session_id;
    
    RETURN v_session_id;
END;
$$;

-- Function: Validate and update session activity
CREATE OR REPLACE FUNCTION core.validate_pci_session(
    p_session_id UUID,
    p_activity_type VARCHAR DEFAULT 'GENERAL'
)
RETURNS TABLE (
    is_valid BOOLEAN,
    session_status VARCHAR,
    mfa_required BOOLEAN,
    mfa_verified BOOLEAN,
    cde_access_level VARCHAR,
    error_message TEXT
)
LANGUAGE plpgsql
AS $$
DECLARE
    v_session RECORD;
BEGIN
    SELECT * INTO v_session
    FROM core.pci_user_sessions
    WHERE session_id = p_session_id;
    
    IF v_session IS NULL THEN
        is_valid := FALSE;
        session_status := 'NOT_FOUND';
        mfa_required := NULL;
        mfa_verified := NULL;
        cde_access_level := NULL;
        error_message := 'Session not found';
        RETURN NEXT;
        RETURN;
    END IF;
    
    IF v_session.session_status != 'ACTIVE' THEN
        is_valid := FALSE;
        session_status := v_session.session_status;
        mfa_required := v_session.mfa_required;
        mfa_verified := v_session.mfa_verified;
        cde_access_level := v_session.cde_access_level;
        error_message := 'Session is ' || v_session.session_status;
        RETURN NEXT;
        RETURN;
    END IF;
    
    IF v_session.expires_at < core.precise_now() THEN
        -- Auto-expire
        UPDATE core.pci_user_sessions
        SET session_status = 'EXPIRED',
            termination_reason = 'INACTIVITY_TIMEOUT'
        WHERE session_id = p_session_id;
        
        is_valid := FALSE;
        session_status := 'EXPIRED';
        mfa_required := v_session.mfa_required;
        mfa_verified := v_session.mfa_verified;
        cde_access_level := v_session.cde_access_level;
        error_message := 'Session expired due to inactivity';
        RETURN NEXT;
        RETURN;
    END IF;
    
    -- Update activity
    UPDATE core.pci_user_sessions
    SET activity_count = activity_count + 1,
        last_activity_at = core.precise_now()
    WHERE session_id = p_session_id;
    
    is_valid := TRUE;
    session_status := v_session.session_status;
    mfa_required := v_session.mfa_required;
    mfa_verified := v_session.mfa_verified;
    cde_access_level := v_session.cde_access_level;
    error_message := NULL;
    
    RETURN NEXT;
END;
$$;

-- Function: Terminate session
CREATE OR REPLACE FUNCTION core.terminate_pci_session(
    p_session_id UUID,
    p_reason VARCHAR,
    p_terminated_by UUID DEFAULT NULL
)
RETURNS BOOLEAN
LANGUAGE plpgsql
AS $$
BEGIN
    UPDATE core.pci_user_sessions
    SET session_status = 'TERMINATED',
        termination_reason = p_reason,
        terminated_by = p_terminated_by,
        terminated_at = core.precise_now()
    WHERE session_id = p_session_id
      AND session_status = 'ACTIVE';
    
    RETURN FOUND;
END;
$$;

-- Function: Get active sessions for user
CREATE OR REPLACE FUNCTION core.get_user_active_sessions(
    p_user_id UUID
)
RETURNS TABLE (
    session_id UUID,
    session_type VARCHAR,
    ip_address INET,
    authenticated_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ,
    mfa_verified BOOLEAN,
    cde_access_level VARCHAR,
    activity_count INTEGER
)
LANGUAGE plpgsql
STABLE
AS $$
BEGIN
    RETURN QUERY
    SELECT 
        ps.session_id,
        ps.session_type,
        ps.ip_address,
        ps.authenticated_at,
        ps.expires_at,
        ps.mfa_verified,
        ps.cde_access_level,
        ps.activity_count
    FROM core.pci_user_sessions ps
    WHERE ps.user_id = p_user_id
      AND ps.session_status = 'ACTIVE'
    ORDER BY ps.authenticated_at DESC;
END;
$$;

-- Function: Cleanup expired sessions
CREATE OR REPLACE FUNCTION core.cleanup_expired_pci_sessions(
    p_batch_size INTEGER DEFAULT 1000
)
RETURNS INTEGER
LANGUAGE plpgsql
AS $$
DECLARE
    v_count INTEGER;
BEGIN
    WITH expired AS (
        UPDATE core.pci_user_sessions
        SET session_status = 'EXPIRED',
            termination_reason = 'AUTOMATIC_CLEANUP',
            terminated_at = core.precise_now()
        WHERE session_status = 'ACTIVE'
          AND (expires_at < core.precise_now() OR absolute_timeout_at < core.precise_now())
        LIMIT p_batch_size
        RETURNING session_id
    )
    SELECT COUNT(*) INTO v_count FROM expired;
    
    RETURN v_count;
END;
$$;

-- =============================================================================
-- TABLE COMMENTS
-- =============================================================================

COMMENT ON TABLE core.pci_user_sessions IS 
    'PCI DSS Requirement 8.2.3 - Session management with MFA tracking and CDE access control';

COMMENT ON COLUMN core.pci_user_sessions.mfa_required IS 
    'TRUE if MFA is required for this session (PCI DSS Req 8.2.3)';

COMMENT ON COLUMN core.pci_user_sessions.mfa_verified IS 
    'TRUE if MFA has been successfully verified';

COMMENT ON COLUMN core.pci_user_sessions.cde_access_level IS 
    'Cardholder Data Environment access level: NONE, READ_ONLY, WRITE, FULL';

COMMENT ON COLUMN core.pci_user_sessions.cde_access_count IS 
    'Number of times CDE was accessed in this session';

COMMENT ON COLUMN core.pci_user_sessions.absolute_timeout_at IS 
    'Maximum session duration regardless of activity (PCI DSS best practice)';

-- =============================================================================
-- END OF FILE
-- =============================================================================

COMMIT;
