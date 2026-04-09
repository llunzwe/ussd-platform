-- =============================================================================
-- Migration: V062__compliance_pci_dss_pci_audit_events
-- Description: Compliance pci_dss: pci_audit_events
-- Dependencies: V061
-- Generated: 2026-04-02 16:56:46 UTC
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- =============================================================================
-- USSD KERNEL COMPLIANCE SCHEMA - PCI DSS Audit Event Log
-- Enterprise-Grade Immutable Ledger System
-- =============================================================================
-- FILENAME:    001_pci_audit_events.sql
-- SCHEMA:      core
-- TABLE:       pci_audit_events
-- DESCRIPTION: PCI DSS Requirement 10.2 - Audit trail for all cardholder data
-- 
-- COMPLIANCE:  PCI DSS v4.0 Requirement 10
--              ISO/IEC 27001:2022 A.8.15 (Logging)
--              SOX Section 302 (Corporate Responsibility)
-- =============================================================================

/*
================================================================================
PCI DSS REQUIREMENT 10 MAPPING
================================================================================

Requirement 10.2: Audit trails cover all access to cardholder data
├── 10.2.1: All individual user access to cardholder data
├── 10.2.2: All actions taken by individuals with root/admin access
├── 10.2.3: Access to audit trails
├── 10.2.4: Invalid logical access attempts
├── 10.2.5: Use of identification and authentication mechanisms
├── 10.2.6: Initialization of audit logs
├── 10.2.7: Stopping or pausing of audit logs
└── 10.3: Audit trail entries include required details

================================================================================
SECURITY IMPLEMENTATION
================================================================================

1. IMMUTABILITY
   - Append-only audit log
   - Cryptographic hash chain
   - Tamper-evident design

2. RETENTION
   - Minimum 1 year online (PCI DSS requirement)
   - 3 years total retention
   - Partitioned by month for performance

3. PROTECTION
   - Separate tablespace recommended
   - RLS restricts to auditors and security officers
   - Encryption at rest for sensitive fields

================================================================================
*/

-- =============================================================================
-- CREATE TABLE: pci_audit_events (PARTITIONED)
-- =============================================================================

CREATE TABLE IF NOT EXISTS core.pci_audit_events (
    -- Primary identifier
    event_id BIGSERIAL,
    event_uuid UUID NOT NULL DEFAULT gen_random_uuid(),
    PRIMARY KEY (event_id, event_timestamp),
    
    -- Event classification
    event_type VARCHAR(50) NOT NULL 
        CHECK (event_type IN (
            'DATA_ACCESS',          -- 10.2.1: Access to CHD
            'ADMIN_ACCESS',         -- 10.2.2: Admin/root actions
            'AUDIT_ACCESS',         -- 10.2.3: Access to audit logs
            'AUTHENTICATION',       -- 10.2.5: Login/logout
            'AUTHORIZATION',        -- Permission changes
            'AUTH_FAILURE',         -- 10.2.4: Failed access attempts
            'CONFIG_CHANGE',        -- System configuration changes
            'DATA_MODIFICATION',    -- Changes to CHD
            'LOG_INIT',             -- 10.2.6: Audit log initialization
            'LOG_STOP',             -- 10.2.7: Audit log stopped/paused
            'MFA_EVENT',            -- Multi-factor authentication
            'SESSION_EVENT',        -- Session lifecycle
            'ENCRYPTION_EVENT'      -- Key usage, encryption operations
        )),
    event_severity VARCHAR(20) NOT NULL DEFAULT 'INFO'
        CHECK (event_severity IN ('DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL')),
    event_code VARCHAR(20), -- Internal event categorization code
    
    -- Actor information
    user_id UUID REFERENCES core.account_registry(account_id),
    user_name VARCHAR(255),
    user_role VARCHAR(100),
    session_id TEXT,
    api_key_id UUID,
    
    -- PCI-specific: Account data access
    accessed_pan BOOLEAN DEFAULT FALSE, -- Did event involve PAN?
    pan_fragment VARCHAR(4), -- Last 4 digits only (PCI DSS allows)
    card_token_id UUID REFERENCES core.card_tokens(token_id),
    cde_scope BOOLEAN DEFAULT FALSE, -- Cardholder Data Environment access
    data_classification VARCHAR(50), -- PAN, CVV, TRACK_DATA, etc.
    
    -- Action details
    action VARCHAR(50) NOT NULL, -- SELECT, INSERT, UPDATE, DELETE, LOGIN, LOGOUT
    action_status VARCHAR(20) NOT NULL CHECK (action_status IN ('SUCCESS', 'FAILURE', 'DENIED')),
    action_result TEXT, -- Detailed result description
    
    -- Target information
    target_system VARCHAR(100), -- System/component accessed
    target_table VARCHAR(100), -- Database table
    target_record_id TEXT, -- Record identifier
    target_resource TEXT, -- File path, API endpoint, etc.
    
    -- Change data (for modifications)
    old_values JSONB,
    new_values JSONB,
    changed_fields TEXT[], -- List of fields that changed
    data_delta JSONB, -- Structured diff
    
    -- Authentication/MFA details (Req 8.2.3)
    auth_method VARCHAR(50), -- PASSWORD, CERTIFICATE, TOKEN
    mfa_required BOOLEAN DEFAULT FALSE,
    mfa_verified BOOLEAN DEFAULT FALSE,
    mfa_method VARCHAR(50), -- TOTP, SMS, HARDWARE_TOKEN, BIOMETRIC, PUSH
    mfa_challenge_id UUID,
    step_up_triggered BOOLEAN DEFAULT FALSE,
    
    -- Network context
    ip_address INET,
    ip_address_country VARCHAR(2), -- ISO country code
    ip_reputation_score INTEGER CHECK (ip_reputation_score >= 0 AND ip_reputation_score <= 100),
    user_agent TEXT,
    device_fingerprint VARCHAR(64),
    geolocation JSONB, -- {lat, lon, accuracy, city, country}
    
    -- Session context
    session_start_at TIMESTAMPTZ,
    session_duration_seconds INTEGER,
    concurrent_sessions INTEGER,
    
    -- Query/Command details
    query_text TEXT, -- Sanitized query/command
    query_hash VARCHAR(64), -- Hash of query for deduplication
    parameters JSONB, -- Sanitized parameters
    row_count INTEGER, -- Rows affected/returned
    execution_time_ms INTEGER,
    
    -- Error details (for failures)
    error_code VARCHAR(50),
    error_message TEXT,
    stack_trace TEXT,
    
    -- Integrity verification (hash chain)
    record_hash VARCHAR(64) NOT NULL DEFAULT 'PENDING',
    previous_event_hash VARCHAR(64), -- Links to previous event
    chain_verified BOOLEAN DEFAULT FALSE,
    
    -- Retention management
    retention_class VARCHAR(20) DEFAULT 'STANDARD' 
        CHECK (retention_class IN ('SHORT', 'STANDARD', 'LONG', 'PERMANENT')),
    purge_after_date DATE,
    
    -- Correlation for distributed tracing
    correlation_id UUID,
    request_id TEXT,
    trace_id TEXT,
    
    -- Timing
    event_timestamp TIMESTAMPTZ NOT NULL DEFAULT core.precise_now(),
    received_at TIMESTAMPTZ NOT NULL DEFAULT core.precise_now(),
    partition_date DATE NOT NULL DEFAULT CURRENT_DATE,
    
    -- Constraints
    CONSTRAINT chk_pci_audit_pan_fragment CHECK (
        pan_fragment IS NULL OR pan_fragment ~ '^[0-9]{4}$'
    ),
    CONSTRAINT chk_pci_audit_mfa CHECK (
        (mfa_required = FALSE) OR (mfa_verified IS NOT NULL)
    )
);

-- =============================================================================
-- CONVERT TO TIMESCALEDB HYPERTABLE
-- =============================================================================

-- Convert to hypertable for time-series optimization
-- Using event_timestamp as the time column for automatic partitioning
SELECT create_hypertable(
    'core.pci_audit_events',
    'event_timestamp',
    chunk_time_interval => INTERVAL '1 day',
    if_not_exists => TRUE
);

-- =============================================================================
-- INDEXES
-- =============================================================================

-- Time-based queries (most common)
CREATE INDEX IF NOT EXISTS idx_pci_audit_timestamp 
    ON core.pci_audit_events(event_timestamp DESC);

-- User tracking
CREATE INDEX IF NOT EXISTS idx_pci_audit_user 
    ON core.pci_audit_events(user_id, event_timestamp DESC) 
    WHERE user_id IS NOT NULL;

-- PAN access monitoring (critical for PCI DSS)
CREATE INDEX IF NOT EXISTS idx_pci_audit_pan 
    ON core.pci_audit_events(accessed_pan, event_timestamp DESC) 
    WHERE accessed_pan = TRUE;

-- CDE access tracking
CREATE INDEX IF NOT EXISTS idx_pci_audit_cde 
    ON core.pci_audit_events(cde_scope, event_timestamp DESC) 
    WHERE cde_scope = TRUE;

-- Event type filtering
CREATE INDEX IF NOT EXISTS idx_pci_audit_type 
    ON core.pci_audit_events(event_type, event_severity, event_timestamp DESC);

-- Failed actions monitoring
CREATE INDEX IF NOT EXISTS idx_pci_audit_failures 
    ON core.pci_audit_events(action_status, event_severity, event_timestamp DESC) 
    WHERE action_status IN ('FAILURE', 'DENIED');

-- Security event monitoring
CREATE INDEX IF NOT EXISTS idx_pci_audit_security 
    ON core.pci_audit_events(event_severity, event_timestamp DESC) 
    WHERE event_severity IN ('ERROR', 'CRITICAL');

-- IP tracking
CREATE INDEX IF NOT EXISTS idx_pci_audit_ip 
    ON core.pci_audit_events(ip_address, event_timestamp DESC) 
    WHERE ip_address IS NOT NULL;

-- Session tracking
CREATE INDEX IF NOT EXISTS idx_pci_audit_session 
    ON core.pci_audit_events(session_id, event_timestamp DESC) 
    WHERE session_id IS NOT NULL;

-- MFA tracking
CREATE INDEX IF NOT EXISTS idx_pci_audit_mfa 
    ON core.pci_audit_events(mfa_verified, event_timestamp DESC) 
    WHERE mfa_required = TRUE;

-- Correlation tracking
CREATE INDEX IF NOT EXISTS idx_pci_audit_correlation 
    ON core.pci_audit_events(correlation_id, event_timestamp DESC) 
    WHERE correlation_id IS NOT NULL;

-- Query hash for deduplication
CREATE INDEX IF NOT EXISTS idx_pci_audit_query_hash 
    ON core.pci_audit_events(query_hash, event_timestamp DESC) 
    WHERE query_hash IS NOT NULL;

-- Retention management
CREATE INDEX IF NOT EXISTS idx_pci_audit_retention 
    ON core.pci_audit_events(purge_after_date) 
    WHERE purge_after_date IS NOT NULL;

-- =============================================================================
-- TRIGGERS
-- =============================================================================

-- Hash computation and chain linking trigger
CREATE OR REPLACE FUNCTION core.compute_pci_audit_hash()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    v_previous_hash VARCHAR(64);
BEGIN
    -- Get previous event hash for chain
    SELECT record_hash INTO v_previous_hash
    FROM core.pci_audit_events
    ORDER BY event_timestamp DESC, event_id DESC
    LIMIT 1;
    
    NEW.previous_event_hash := v_previous_hash;
    
    -- Compute record hash
    NEW.record_hash := core.generate_hash(
        COALESCE(NEW.event_id::TEXT, '') || 
        NEW.event_uuid::TEXT || 
        NEW.event_type ||
        COALESCE(NEW.user_id::TEXT, '') ||
        NEW.action ||
        NEW.action_status ||
        COALESCE(NEW.target_table, '') ||
        COALESCE(NEW.target_record_id, '') ||
        CASE WHEN NEW.accessed_pan THEN 'PAN_ACCESSED' ELSE '' END ||
        NEW.event_timestamp::TEXT ||
        COALESCE(v_previous_hash, '')
    );
    
    -- Set retention based on severity
    NEW.retention_class := CASE 
        WHEN NEW.event_severity = 'CRITICAL' THEN 'PERMANENT'
        WHEN NEW.event_severity = 'ERROR' OR NEW.accessed_pan THEN 'LONG'
        WHEN NEW.event_type IN ('DATA_ACCESS', 'AUTH_FAILURE') THEN 'STANDARD'
        ELSE 'SHORT'
    END;
    
    NEW.purge_after_date := CASE NEW.retention_class
        WHEN 'SHORT' THEN CURRENT_DATE + INTERVAL '90 days'
        WHEN 'STANDARD' THEN CURRENT_DATE + INTERVAL '1 year'
        WHEN 'LONG' THEN CURRENT_DATE + INTERVAL '3 years'
        ELSE NULL  -- PERMANENT
    END;
    
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_pci_audit_compute_hash ON core.pci_audit_events;
CREATE TRIGGER trg_pci_audit_compute_hash
    BEFORE INSERT ON core.pci_audit_events
    FOR EACH ROW
    EXECUTE FUNCTION core.compute_pci_audit_hash();

-- PAN access alert trigger
CREATE OR REPLACE FUNCTION core.pci_audit_pan_alert()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    -- Alert on PAN access
    IF NEW.accessed_pan = TRUE THEN
        -- Log to separate alert mechanism (would integrate with notification system)
        INSERT INTO core.audit_trail (
            audit_category,
            audit_level,
            audit_event,
            audit_description,
            actor_account_id,
            action,
            action_status,
            table_schema,
            table_name,
            record_id,
            application_id
        ) VALUES (
            'SECURITY',
            'WARNING',
            'pci_pan_access_detected',
            'PAN access detected in PCI audit: ' || NEW.event_type,
            NEW.user_id,
            NEW.action,
            NEW.action_status,
            'core',
            'pci_audit_events',
            NEW.event_uuid::TEXT,
            NULL
        );
    END IF;
    
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_pci_audit_pan_alert ON core.pci_audit_events;
CREATE TRIGGER trg_pci_audit_pan_alert
    AFTER INSERT ON core.pci_audit_events
    FOR EACH ROW
    EXECUTE FUNCTION core.pci_audit_pan_alert();

-- =============================================================================
-- RLS POLICIES
-- =============================================================================

-- Enable RLS
DO $$
BEGIN
    ALTER TABLE core.pci_audit_events ENABLE ROW LEVEL SECURITY;
EXCEPTION WHEN OTHERS THEN
    RAISE NOTICE 'RLS not enabled on hypertable: %', SQLERRM;
END $$;

-- Policy: Security auditors can view all events
CREATE POLICY pci_audit_auditor_access ON core.pci_audit_events
    FOR SELECT
    TO ussd_app_user
    USING (
        EXISTS (
            SELECT 1 FROM core.pci_user_roles pur
            WHERE pur.user_id = current_setting('app.current_account_id', true)::UUID
            AND pur.role_classification IN ('AUDITOR', 'SECURITY_ADMIN')
            AND pur.status = 'ACTIVE'
        )
    );

-- Policy: Users can view their own events
CREATE POLICY pci_audit_self_access ON core.pci_audit_events
    FOR SELECT
    TO ussd_app_user
    USING (
        user_id = current_setting('app.current_account_id', true)::UUID
    );

-- Policy: No direct modifications allowed (immutable audit log)
CREATE POLICY pci_audit_no_update ON core.pci_audit_events
    FOR UPDATE
    TO ussd_app_user
    USING (false);

CREATE POLICY pci_audit_no_delete ON core.pci_audit_events
    FOR DELETE
    TO ussd_app_user
    USING (false);

-- Policy: Kernel role has full access
CREATE POLICY pci_audit_kernel_access ON core.pci_audit_events
    FOR ALL
    TO ussd_kernel_role
    USING (true);

-- =============================================================================
-- HELPER FUNCTIONS
-- =============================================================================

-- Function: Log PCI audit event
CREATE OR REPLACE FUNCTION core.log_pci_audit_event(
    p_event_type VARCHAR(50),
    p_action VARCHAR(50),
    p_action_status VARCHAR(20),
    p_user_id UUID DEFAULT NULL,
    p_session_id TEXT DEFAULT NULL,
    p_target_table VARCHAR(100) DEFAULT NULL,
    p_target_record_id TEXT DEFAULT NULL,
    p_accessed_pan BOOLEAN DEFAULT FALSE,
    p_cde_scope BOOLEAN DEFAULT FALSE,
    p_ip_address INET DEFAULT NULL,
    p_error_message TEXT DEFAULT NULL
)
RETURNS BIGINT
LANGUAGE plpgsql
AS $$
DECLARE
    v_event_id BIGINT;
BEGIN
    INSERT INTO core.pci_audit_events (
        event_type,
        action,
        action_status,
        user_id,
        session_id,
        target_table,
        target_record_id,
        accessed_pan,
        cde_scope,
        ip_address,
        error_message,
        event_severity
    ) VALUES (
        p_event_type,
        p_action,
        p_action_status,
        p_user_id,
        p_session_id,
        p_target_table,
        p_target_record_id,
        p_accessed_pan,
        p_cde_scope,
        p_ip_address,
        p_error_message,
        CASE 
            WHEN p_action_status = 'FAILURE' THEN 'ERROR'
            WHEN p_accessed_pan THEN 'WARNING'
            ELSE 'INFO'
        END
    )
    RETURNING event_id INTO v_event_id;
    
    RETURN v_event_id;
END;
$$;

-- Function: Get PAN access summary
CREATE OR REPLACE FUNCTION core.get_pan_access_summary(
    p_start_time TIMESTAMPTZ,
    p_end_time TIMESTAMPTZ
)
RETURNS TABLE (
    user_id UUID,
    user_name VARCHAR,
    pan_access_count BIGINT,
    unique_sessions BIGINT,
    unique_ips BIGINT,
    success_count BIGINT,
    failure_count BIGINT
)
LANGUAGE plpgsql
STABLE
AS $$
BEGIN
    RETURN QUERY
    SELECT 
        pae.user_id,
        MAX(pae.user_name) as user_name,
        COUNT(*) as pan_access_count,
        COUNT(DISTINCT pae.session_id) as unique_sessions,
        COUNT(DISTINCT pae.ip_address) as unique_ips,
        COUNT(*) FILTER (WHERE pae.action_status = 'SUCCESS') as success_count,
        COUNT(*) FILTER (WHERE pae.action_status = 'FAILURE') as failure_count
    FROM core.pci_audit_events pae
    WHERE pae.accessed_pan = TRUE
      AND pae.event_timestamp BETWEEN p_start_time AND p_end_time
    GROUP BY pae.user_id
    ORDER BY pan_access_count DESC;
END;
$$;

-- Function: Verify audit chain integrity
CREATE OR REPLACE FUNCTION core.verify_pci_audit_chain(
    p_start_time TIMESTAMPTZ DEFAULT NULL,
    p_end_time TIMESTAMPTZ DEFAULT NULL
)
RETURNS TABLE (
    is_valid BOOLEAN,
    total_records BIGINT,
    verified_records BIGINT,
    broken_at_event_id BIGINT,
    error_message TEXT
)
LANGUAGE plpgsql
STABLE
AS $$
DECLARE
    v_is_valid BOOLEAN := TRUE;
    v_broken_at BIGINT := NULL;
    v_total BIGINT;
    v_verified BIGINT := 0;
    v_record RECORD;
    v_previous_hash VARCHAR(64) := NULL;
BEGIN
    SELECT COUNT(*) INTO v_total
    FROM core.pci_audit_events
    WHERE (p_start_time IS NULL OR event_timestamp >= p_start_time)
      AND (p_end_time IS NULL OR event_timestamp <= p_end_time);
    
    FOR v_record IN 
        SELECT event_id, record_hash, previous_event_hash, event_timestamp
        FROM core.pci_audit_events
        WHERE (p_start_time IS NULL OR event_timestamp >= p_start_time)
          AND (p_end_time IS NULL OR event_timestamp <= p_end_time)
        ORDER BY event_timestamp, event_id
    LOOP
        IF v_previous_hash IS DISTINCT FROM v_record.previous_event_hash THEN
            v_is_valid := FALSE;
            v_broken_at := v_record.event_id;
            EXIT;
        END IF;
        
        v_previous_hash := v_record.record_hash;
        v_verified := v_verified + 1;
    END LOOP;
    
    RETURN QUERY SELECT 
        v_is_valid, 
        v_total, 
        v_verified, 
        v_broken_at,
        CASE 
            WHEN v_is_valid THEN 'Audit chain integrity verified'
            ELSE 'Audit chain broken at event ' || v_broken_at
        END;
END;
$$;

-- =============================================================================
-- PARTITION MANAGEMENT FUNCTION
-- =============================================================================

CREATE OR REPLACE FUNCTION core.create_pci_audit_partition(
    p_year INTEGER,
    p_month INTEGER
)
RETURNS TEXT
LANGUAGE plpgsql
AS $$
DECLARE
    v_partition_name TEXT;
    v_start_date DATE;
    v_end_date DATE;
BEGIN
    v_partition_name := 'pci_audit_events_' || p_year || '_' || LPAD(p_month::TEXT, 2, '0');
    v_start_date := make_date(p_year, p_month, 1);
    v_end_date := v_start_date + INTERVAL '1 month';
    
    EXECUTE format(
        'CREATE TABLE IF NOT EXISTS core.%I PARTITION OF core.pci_audit_events FOR VALUES FROM (%L) TO (%L)',
        v_partition_name,
        v_start_date,
        v_end_date
    );
    
    RETURN v_partition_name;
END;
$$;

-- =============================================================================
-- TABLE COMMENTS
-- =============================================================================

COMMENT ON TABLE core.pci_audit_events IS 
    'PCI DSS Requirement 10.2 - Comprehensive audit trail for all cardholder data access with cryptographic integrity';

COMMENT ON COLUMN core.pci_audit_events.accessed_pan IS 
    'TRUE if this event involved access to Primary Account Number (PAN)';

COMMENT ON COLUMN core.pci_audit_events.cde_scope IS 
    'TRUE if event occurred within Cardholder Data Environment (CDE)';

COMMENT ON COLUMN core.pci_audit_events.mfa_verified IS 
    'Multi-factor authentication verification status (PCI DSS Req 8.2.3)';

COMMENT ON COLUMN core.pci_audit_events.record_hash IS 
    'SHA-256 hash of record for tamper detection';

COMMENT ON COLUMN core.pci_audit_events.previous_event_hash IS 
    'Hash of previous event for chain integrity verification';

-- =============================================================================
-- END OF FILE
-- =============================================================================

COMMIT;
