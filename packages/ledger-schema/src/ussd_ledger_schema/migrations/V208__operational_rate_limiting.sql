-- =============================================================================
-- Migration: V209__operational_rate_limiting
-- Description: operational: rate_limiting
-- Dependencies: V208
-- Generated: 2026-04-02 16:56:48 UTC
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- =============================================================================
-- USSD KERNEL OPERATIONAL SCHEMA - API Rate Limiting
-- Enterprise-Grade Immutable Ledger System
-- =============================================================================
-- FILENAME:    002_rate_limiting.sql
-- SCHEMA:      app
-- TABLES:      rate_limit_policies, api_quota_tracking, rate_limit_violations
-- DESCRIPTION: Rate limiting and quota enforcement for API protection
-- 
-- COMPLIANCE:  API security, DDoS protection, Fair usage
-- =============================================================================

-- =============================================================================
-- TABLE: rate_limit_policies - Rate Limit Configuration
-- =============================================================================

CREATE TABLE IF NOT EXISTS app.rate_limit_policies (
    policy_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    policy_name VARCHAR(100) NOT NULL,
    policy_code VARCHAR(50) UNIQUE NOT NULL,
    
    -- Scope
    scope_type VARCHAR(30) NOT NULL CHECK (scope_type IN (
        'GLOBAL', 'APPLICATION', 'USER', 'ACCOUNT', 'IP_ADDRESS', 'ENDPOINT', 'METHOD'
    )),
    scope_id UUID,                            -- Optional: specific app/user/account
    
    -- Endpoint matching
    endpoint_pattern VARCHAR(200),            -- Regex or path pattern
    http_method VARCHAR(10),                  -- GET, POST, etc. (NULL = all)
    
    -- Rate limit configuration
    limit_type VARCHAR(20) NOT NULL CHECK (limit_type IN ('REQUEST_COUNT', 'BANDWIDTH', 'CONCURRENT', 'COST')),
    
    -- Window-based limits
    window_size INTEGER NOT NULL,             -- Duration
    window_unit VARCHAR(10) NOT NULL CHECK (window_unit IN ('SECOND', 'MINUTE', 'HOUR', 'DAY')),
    window_seconds INTEGER GENERATED ALWAYS AS (
        CASE window_unit
            WHEN 'SECOND' THEN window_size
            WHEN 'MINUTE' THEN window_size * 60
            WHEN 'HOUR' THEN window_size * 3600
            WHEN 'DAY' THEN window_size * 86400
        END
    ) STORED,
    
    max_requests INTEGER,                     -- For REQUEST_COUNT
    max_bandwidth_bytes BIGINT,               -- For BANDWIDTH
    max_concurrent INTEGER,                   -- For CONCURRENT
    max_cost INTEGER,                         -- For COST-based limiting
    
    -- Burst allowance
    burst_size INTEGER DEFAULT 0,             -- Token bucket burst
    
    -- Response when limit exceeded
    action_when_exceeded VARCHAR(20) DEFAULT 'REJECT' CHECK (action_when_exceeded IN ('REJECT', 'DELAY', 'THROTTLE', 'LOG_ONLY')),
    retry_after_seconds INTEGER DEFAULT 60,
    custom_error_code VARCHAR(20),
    
    -- Exemptions
    exempt_roles VARCHAR[] DEFAULT '{}',
    exempt_api_keys UUID[] DEFAULT '{}',
    
    -- Metadata
    description TEXT,
    is_active BOOLEAN DEFAULT TRUE,
    priority INTEGER DEFAULT 100,
    
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW(),
    created_by UUID,
    
    CONSTRAINT chk_limit_config CHECK (
        (limit_type = 'REQUEST_COUNT' AND max_requests IS NOT NULL) OR
        (limit_type = 'BANDWIDTH' AND max_bandwidth_bytes IS NOT NULL) OR
        (limit_type = 'CONCURRENT' AND max_concurrent IS NOT NULL) OR
        (limit_type = 'COST' AND max_cost IS NOT NULL)
    )
);

COMMENT ON TABLE app.rate_limit_policies IS 'Rate limiting policies for API protection';

CREATE INDEX IF NOT EXISTS idx_rate_limit_policies_lookup ON app.rate_limit_policies(scope_type, is_active, priority);

-- =============================================================================
-- TABLE: api_quota_tracking - Real-time Quota Usage
-- =============================================================================

CREATE TABLE IF NOT EXISTS app.api_quota_tracking (
    tracking_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    -- Identity
    quota_key TEXT NOT NULL,                  -- Composite: scope_type:scope_id:endpoint
    scope_type VARCHAR(30) NOT NULL,
    scope_id UUID,
    application_id UUID REFERENCES app.application_registry(application_id),
    user_id UUID,
    ip_address INET,
    
    -- Current window
    window_start TIMESTAMPTZ NOT NULL,
    window_end TIMESTAMPTZ NOT NULL,
    
    -- Usage counters
    request_count INTEGER DEFAULT 0,
    bandwidth_used_bytes BIGINT DEFAULT 0,
    concurrent_count INTEGER DEFAULT 0,
    cost_used INTEGER DEFAULT 0,
    
    -- Token bucket state (for burst handling)
    tokens_available NUMERIC(10,2) DEFAULT 0,
    last_token_update TIMESTAMPTZ DEFAULT NOW(),
    
    -- Status
    is_blocked BOOLEAN DEFAULT FALSE,
    blocked_until TIMESTAMPTZ,
    block_reason TEXT,
    
    -- Metadata
    first_request_at TIMESTAMPTZ DEFAULT NOW(),
    last_request_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW(),
    
    UNIQUE(quota_key, window_start)
);

COMMENT ON TABLE app.api_quota_tracking IS 'Real-time API quota usage tracking';

CREATE INDEX IF NOT EXISTS idx_api_quota_lookup ON app.api_quota_tracking(quota_key, window_end);
CREATE INDEX IF NOT EXISTS idx_api_quota_active ON app.api_quota_tracking(scope_type, scope_id, window_end) WHERE window_end IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_api_quota_blocked ON app.api_quota_tracking(is_blocked, blocked_until) WHERE is_blocked = TRUE;

-- =============================================================================
-- TABLE: rate_limit_violations - Violation Audit Log
-- =============================================================================

CREATE TABLE IF NOT EXISTS app.rate_limit_violations (
    violation_id UUID NOT NULL DEFAULT gen_random_uuid(),
    
    -- Context
    policy_id UUID REFERENCES app.rate_limit_policies(policy_id),
    quota_key TEXT NOT NULL,
    
    -- Request details
    request_id UUID,
    application_id UUID,
    user_id UUID,
    ip_address INET,
    endpoint TEXT,
    http_method VARCHAR(10),
    
    -- Violation details
    violation_type VARCHAR(20) NOT NULL,
    limit_value INTEGER NOT NULL,
    actual_value INTEGER NOT NULL,
    exceeded_by INTEGER GENERATED ALWAYS AS (actual_value - limit_value) STORED,
    
    -- Response
    action_taken VARCHAR(20),
    response_status INTEGER,
    retry_after_seconds INTEGER,
    
    -- Metadata
    user_agent TEXT,
    request_headers JSONB,
    
    created_at TIMESTAMPTZ DEFAULT NOW(),
    PRIMARY KEY (violation_id, created_at)
);

-- =============================================================================
-- CONVERT TO TIMESCALEDB HYPERTABLE
-- =============================================================================

SELECT create_hypertable(
    'app.rate_limit_violations',
    'created_at',
    chunk_time_interval => INTERVAL '1 day',
    if_not_exists => TRUE
);

CREATE INDEX IF NOT EXISTS idx_rate_limit_violations_time ON app.rate_limit_violations(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_rate_limit_violations_app ON app.rate_limit_violations(application_id, created_at DESC);

-- =============================================================================
-- FUNCTION: Check Rate Limit
-- =============================================================================

CREATE OR REPLACE FUNCTION app.check_rate_limit(
    p_scope_type VARCHAR(30),
    p_scope_id UUID,
    p_endpoint TEXT,
    p_http_method VARCHAR(10),
    p_ip_address INET,
    p_request_cost INTEGER DEFAULT 1
) RETURNS TABLE (
    allowed BOOLEAN,
    limit_remaining INTEGER,
    retry_after_seconds INTEGER,
    violation_id UUID
) AS $$
DECLARE
    v_policy RECORD;
    v_tracking RECORD;
    v_quota_key TEXT;
    v_now TIMESTAMPTZ := NOW();
    v_window_start TIMESTAMPTZ;
    v_window_end TIMESTAMPTZ;
    v_allowed BOOLEAN := TRUE;
    v_remaining INTEGER;
    v_retry_after INTEGER := 0;
    v_violation_id UUID;
BEGIN
    -- Find applicable policy
    SELECT * INTO v_policy
    FROM app.rate_limit_policies
    WHERE scope_type = p_scope_type
    AND is_active = TRUE
    AND (scope_id IS NULL OR scope_id = p_scope_id)
    AND (endpoint_pattern IS NULL OR p_endpoint ~ endpoint_pattern)
    AND (http_method IS NULL OR http_method = p_http_method)
    ORDER BY priority, window_seconds
    LIMIT 1;
    
    -- No policy found = allowed
    IF NOT FOUND THEN
        RETURN QUERY SELECT TRUE, NULL::INTEGER, 0, NULL::UUID;
        RETURN;
    END IF;
    
    -- Build quota key
    v_quota_key := p_scope_type || ':' || COALESCE(p_scope_id::TEXT, 'global') || ':' || p_endpoint;
    
    -- Calculate window
    v_window_start := DATE_TRUNC(v_policy.window_unit::TEXT, v_now);
    v_window_end := v_window_start + (v_policy.window_size || ' ' || v_policy.window_unit)::INTERVAL;
    
    -- CRITICAL FIX: Use INSERT ... ON CONFLICT to prevent race conditions
    -- This atomically inserts or updates the tracking record
    INSERT INTO app.api_quota_tracking (
        quota_key, scope_type, scope_id, window_start, window_end,
        tokens_available, application_id, request_count, cost_used
    ) VALUES (
        v_quota_key, p_scope_type, p_scope_id, v_window_start, v_window_end,
        v_policy.burst_size, p_scope_id, 0, 0
    )
    ON CONFLICT (quota_key, window_start) 
    DO UPDATE SET
        -- No actual update needed, just prevent error
        updated_at = NOW()
    RETURNING * INTO v_tracking;
    
    -- If no row was returned (shouldn't happen with ON CONFLICT), raise error
    IF v_tracking.tracking_id IS NULL THEN
        RAISE EXCEPTION 'Failed to create or retrieve quota tracking record';
    END IF;
    
    -- Check if blocked
    IF v_tracking.is_blocked AND v_tracking.blocked_until > v_now THEN
        RETURN QUERY SELECT FALSE, 0, 
            EXTRACT(EPOCH FROM (v_tracking.blocked_until - v_now))::INTEGER,
            NULL::UUID;
        RETURN;
    END IF;
    
    -- Update usage
    UPDATE app.api_quota_tracking
    SET request_count = request_count + 1,
        cost_used = cost_used + p_request_cost,
        last_request_at = v_now,
        updated_at = v_now
    WHERE tracking_id = v_tracking.tracking_id;
    
    -- Check limit
    CASE v_policy.limit_type
        WHEN 'REQUEST_COUNT' THEN
            v_remaining := GREATEST(0, v_policy.max_requests - (v_tracking.request_count + 1));
            IF v_tracking.request_count + 1 > v_policy.max_requests THEN
                v_allowed := FALSE;
            END IF;
        WHEN 'COST' THEN
            v_remaining := GREATEST(0, v_policy.max_cost - (v_tracking.cost_used + p_request_cost));
            IF v_tracking.cost_used + p_request_cost > v_policy.max_cost THEN
                v_allowed := FALSE;
            END IF;
        ELSE
            v_remaining := NULL;
    END CASE;
    
    -- Log violation if not allowed
    IF NOT v_allowed THEN
        INSERT INTO app.rate_limit_violations (
            policy_id, quota_key, application_id, endpoint, http_method,
            violation_type, limit_value, actual_value, action_taken
        ) VALUES (
            v_policy.policy_id, v_quota_key, p_scope_id, p_endpoint, p_http_method,
            v_policy.limit_type, 
            CASE v_policy.limit_type 
                WHEN 'REQUEST_COUNT' THEN v_policy.max_requests 
                WHEN 'COST' THEN v_policy.max_cost 
            END,
            CASE v_policy.limit_type 
                WHEN 'REQUEST_COUNT' THEN v_tracking.request_count + 1
                WHEN 'COST' THEN v_tracking.cost_used + p_request_cost
            END,
            v_policy.action_when_exceeded
        )
        RETURNING violation_id INTO v_violation_id;
        
        v_retry_after := v_policy.retry_after_seconds;
    END IF;
    
    RETURN QUERY SELECT v_allowed, v_remaining, v_retry_after, v_violation_id;
END;
$$ LANGUAGE plpgsql;

COMMENT ON FUNCTION app.check_rate_limit IS 'Checks if a request is within rate limits';

-- =============================================================================
-- FUNCTION: Cleanup Old Quota Data
-- =============================================================================

CREATE OR REPLACE FUNCTION app.cleanup_expired_quotas(
    p_older_than_hours INTEGER DEFAULT 24
) RETURNS INTEGER AS $$
DECLARE
    v_deleted INTEGER;
BEGIN
    DELETE FROM app.api_quota_tracking
    WHERE window_end < NOW() - (p_older_than_hours || ' hours')::INTERVAL;
    
    GET DIAGNOSTICS v_deleted = ROW_COUNT;
    RETURN v_deleted;
END;
$$ LANGUAGE plpgsql;

-- =============================================================================
-- SEED DATA: Default Rate Limit Policies
-- =============================================================================

INSERT INTO app.rate_limit_policies (
    policy_name, policy_code, scope_type, limit_type, 
    window_size, window_unit, max_requests, burst_size, 
    action_when_exceeded, retry_after_seconds, description, priority
) VALUES
('Global API Rate Limit', 'GLOBAL_API_LIMIT', 'GLOBAL', 'REQUEST_COUNT', 1, 'MINUTE', 1000, 50, 'REJECT', 60, 'Global protection against abuse', 1000),
('Application Default', 'APP_DEFAULT', 'APPLICATION', 'REQUEST_COUNT', 1, 'MINUTE', 100, 10, 'REJECT', 60, 'Per-application default limit', 900),
('User Login Protection', 'USER_LOGIN', 'USER', 'REQUEST_COUNT', 5, 'MINUTE', 5, 0, 'REJECT', 300, 'Protect against brute force login', 100),
('Transaction Endpoint', 'TXN_ENDPOINT', 'ENDPOINT', 'REQUEST_COUNT', 1, 'MINUTE', 30, 5, 'THROTTLE', 30, 'Transaction submission limits', 500),
('IP Address Limit', 'IP_DEFAULT', 'IP_ADDRESS', 'REQUEST_COUNT', 1, 'MINUTE', 60, 10, 'REJECT', 120, 'Per-IP rate limiting', 800)
ON CONFLICT (policy_code) DO NOTHING;

-- =============================================================================
-- RLS
-- =============================================================================

ALTER TABLE app.rate_limit_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.api_quota_tracking ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.rate_limit_violations ENABLE ROW LEVEL SECURITY;

CREATE POLICY rate_limit_policies_read ON app.rate_limit_policies FOR SELECT TO ussd_kernel_role USING (true);
DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ussd_admin_role') THEN CREATE ROLE ussd_admin_role WITH NOLOGIN; END IF; END $$;

CREATE POLICY rate_limit_policies_write ON app.rate_limit_policies FOR ALL TO ussd_admin_role USING (true);

CREATE POLICY api_quota_kernel ON app.api_quota_tracking FOR ALL TO ussd_kernel_role USING (true);
CREATE POLICY rate_violations_kernel ON app.rate_limit_violations FOR ALL TO ussd_kernel_role USING (true);

-- =============================================================================
-- END OF FILE
-- =============================================================================

COMMIT;
