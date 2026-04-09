-- =============================================================================
-- Migration: V253__security_database_activity_monitoring
-- Description: Security: Database Activity Monitoring (DAM) Implementation
-- Dependencies: V252
-- Generated: 2026-04-02 19:25:00 UTC
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- ============================================================================
-- COMPLIANCE HEADER: ISO/IEC 27001:2022 | PCI DSS 4.0 | SOX | GDPR
-- ============================================================================
-- Security Classification: CONFIDENTIAL
-- Purpose: Real-time monitoring of privileged database activity
-- Standards:
--   - ISO 27001 A.12.4: Logging and monitoring
--   - PCI DSS 10.1-10.7: Audit trail requirements
--   - SOX 302/404: Change tracking for financial systems
-- ============================================================================

CREATE SCHEMA IF NOT EXISTS dam;
COMMENT ON SCHEMA dam IS 'Database Activity Monitoring for security and compliance';

-- =============================================================================
-- MONITORED ACTIVITIES CONFIGURATION
-- =============================================================================

CREATE TABLE IF NOT EXISTS dam.monitoring_policies (
    policy_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    policy_name VARCHAR(100) NOT NULL UNIQUE,
    policy_description TEXT,
    
    -- What to monitor
    target_users TEXT[], -- NULL = all users
    target_roles TEXT[], -- NULL = all roles
    target_schemas TEXT[], -- NULL = all schemas
    target_tables TEXT[], -- NULL = all tables
    target_operations TEXT[], -- SELECT, INSERT, UPDATE, DELETE, DDL, etc.
    
    -- Conditions
    include_privileged_only BOOLEAN DEFAULT TRUE, -- Only track superuser/owner actions
    include_after_hours BOOLEAN DEFAULT TRUE, -- Track outside business hours
    include_bulk_operations BOOLEAN DEFAULT TRUE, -- Track large row count operations
    bulk_threshold_rows INTEGER DEFAULT 1000,
    
    -- Alert configuration
    alert_severity VARCHAR(20) DEFAULT 'WARNING', -- INFO, WARNING, HIGH, CRITICAL
    alert_channels TEXT[], -- EMAIL, SMS, WEBHOOK, SIEM
    alert_recipients TEXT[],
    
    -- Status
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    created_by UUID REFERENCES core.account_registry(account_id),
    
    CONSTRAINT valid_severity CHECK (alert_severity IN ('INFO', 'WARNING', 'HIGH', 'CRITICAL'))
);

-- Default monitoring policies
INSERT INTO dam.monitoring_policies (
    policy_name, policy_description, target_operations,
    include_privileged_only, alert_severity
) VALUES 
(
    'PRIVILEGED_ACCESS_MONITOR',
    'Monitor all privileged user access to sensitive tables',
    ARRAY['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'DDL'],
    TRUE, 'WARNING'
),
(
    'AFTER_HOURS_ACCESS_ALERT',
    'Alert on database access outside business hours (8PM-6AM)',
    ARRAY['SELECT', 'INSERT', 'UPDATE', 'DELETE'],
    FALSE, 'HIGH'
),
(
    'BULK_DATA_EXPORT_DETECTION',
    'Detect potential data exfiltration via bulk exports',
    ARRAY['SELECT', 'COPY'],
    FALSE, 'CRITICAL'
),
(
    'SCHEMA_CHANGE_AUDIT',
    'Track all DDL changes for compliance',
    ARRAY['DDL'],
    FALSE, 'HIGH'
)
ON CONFLICT (policy_name) DO NOTHING;

-- =============================================================================
-- ACTIVITY LOG - Comprehensive audit trail
-- =============================================================================

CREATE TABLE IF NOT EXISTS dam.activity_log (
    activity_id BIGSERIAL,
    
    -- Session identification
    session_id TEXT,
    backend_pid INTEGER,
    backend_start TIMESTAMPTZ,
    
    -- User identification
    username TEXT NOT NULL,
    rolename TEXT,
    client_ip INET,
    client_hostname TEXT,
    application_name TEXT,
    
    -- Activity details
    activity_type VARCHAR(50) NOT NULL, -- SELECT, INSERT, UPDATE, DELETE, DDL, LOGIN, LOGOUT, etc.
    activity_timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    
    -- Query details
    query_id BIGINT,
    query_text TEXT,
    query_hash VARCHAR(64),
    normalized_query TEXT, -- Query with literals removed
    
    -- Target object
    target_schema VARCHAR(100),
    target_table VARCHAR(100),
    target_columns TEXT[],
    
    -- Execution details
    rows_affected BIGINT,
    rows_returned BIGINT,
    execution_time_ms NUMERIC,
    shared_blks_hit BIGINT,
    shared_blks_read BIGINT,
    
    -- Security analysis
    is_privileged_user BOOLEAN,
    is_after_hours BOOLEAN,
    is_bulk_operation BOOLEAN,
    risk_score INTEGER DEFAULT 0, -- 0-100
    
    -- Data classification
    data_sensitivity VARCHAR(20), -- PUBLIC, INTERNAL, CONFIDENTIAL, RESTRICTED
    pii_accessed BOOLEAN DEFAULT FALSE,
    financial_data_accessed BOOLEAN DEFAULT FALSE,
    
    -- Alert status
    alert_triggered BOOLEAN DEFAULT FALSE,
    alert_severity VARCHAR(20),
    alert_sent_at TIMESTAMPTZ,
    
    -- Partition key
    partition_date DATE NOT NULL DEFAULT CURRENT_DATE,
    
    PRIMARY KEY (activity_id, activity_timestamp)
);

SELECT create_hypertable('dam.activity_log', 'activity_timestamp', 
                         chunk_time_interval => INTERVAL '1 day', 
                         if_not_exists => TRUE);

-- Indexes for analysis
CREATE INDEX IF NOT EXISTS idx_activity_log_user ON dam.activity_log(username, activity_timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_activity_log_type ON dam.activity_log(activity_type, activity_timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_activity_log_table ON dam.activity_log(target_schema, target_table, activity_timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_activity_log_risk ON dam.activity_log(risk_score, activity_timestamp DESC) WHERE risk_score > 50;
CREATE INDEX IF NOT EXISTS idx_activity_log_alert ON dam.activity_log(alert_triggered, activity_timestamp DESC) WHERE alert_triggered = TRUE;

-- =============================================================================
-- ANOMALY DETECTION RULES
-- =============================================================================

CREATE TABLE IF NOT EXISTS dam.anomaly_rules (
    rule_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    rule_name VARCHAR(100) NOT NULL UNIQUE,
    rule_description TEXT,
    
    -- Detection criteria
    anomaly_type VARCHAR(50) NOT NULL, -- ACCESS_PATTERN, VOLUME, VELOCITY, GEOLOCATION, TIME_BASED
    detection_logic JSONB NOT NULL, -- Rule-specific parameters
    
    -- Thresholds
    baseline_period_days INTEGER DEFAULT 30,
    threshold_deviation_percent INTEGER DEFAULT 200, -- 200% = 3x normal
    minimum_occurrences INTEGER DEFAULT 3,
    
    -- Alerting
    alert_severity VARCHAR(20) DEFAULT 'HIGH',
    alert_template TEXT, -- Template for alert message
    
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- Default anomaly detection rules
INSERT INTO dam.anomaly_rules (
    rule_name, rule_description, anomaly_type, detection_logic, alert_severity
) VALUES 
(
    'UNUSUAL_LOGIN_TIME',
    'Detect logins outside normal working hours for the user',
    'TIME_BASED',
    '{"hours_start": 22, "hours_end": 6}'::JSONB,
    'HIGH'
),
(
    'RAPID_QUERY_EXECUTION',
    'Detect unusually high query velocity (potential scraping)',
    'VELOCITY',
    '{"queries_per_minute_threshold": 1000}'::JSONB,
    'CRITICAL'
),
(
    'LARGE_DATA_EXPORT',
    'Detect large data exports (potential exfiltration)',
    'VOLUME',
    '{"rows_threshold": 10000, "tables": ["core.account_registry", "core.transaction_log"]}'::JSONB,
    'CRITICAL'
),
(
    'NEW_IP_ACCESS',
    'Detect access from new IP addresses',
    'GEOLOCATION',
    '{"require_history_days": 30}'::JSONB,
    'WARNING'
),
(
    'FAILED_LOGIN_SPIKE',
    'Detect spike in failed authentication attempts',
    'ACCESS_PATTERN',
    '{"failed_attempts_threshold": 5, "time_window_minutes": 5}'::JSONB,
    'HIGH'
)
ON CONFLICT (rule_name) DO NOTHING;

-- =============================================================================
-- ANOMALY DETECTION RESULTS
-- =============================================================================

CREATE TABLE IF NOT EXISTS dam.detected_anomalies (
    anomaly_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    rule_id UUID REFERENCES dam.anomaly_rules(rule_id),
    
    -- Detection context
    detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    username TEXT,
    client_ip INET,
    session_id TEXT,
    
    -- Anomaly details
    anomaly_type VARCHAR(50),
    anomaly_description TEXT,
    baseline_value NUMERIC,
    actual_value NUMERIC,
    deviation_percent NUMERIC,
    
    -- Evidence
    supporting_evidence JSONB, -- Related activity log IDs, query samples, etc.
    
    -- Status
    status VARCHAR(20) DEFAULT 'OPEN', -- OPEN, INVESTIGATING, CONFIRMED, FALSE_POSITIVE, CLOSED
    assigned_to UUID,
    investigated_at TIMESTAMPTZ,
    investigation_notes TEXT,
    resolved_at TIMESTAMPTZ,
    resolution_notes TEXT
);

CREATE INDEX IF NOT EXISTS idx_detected_anomalies_status ON dam.detected_anomalies(status, detected_at DESC);
CREATE INDEX IF NOT EXISTS idx_detected_anomalies_user ON dam.detected_anomalies(username, detected_at DESC);

-- =============================================================================
-- LOGIN MONITORING
-- =============================================================================

CREATE TABLE IF NOT EXISTS dam.login_attempts (
    attempt_id BIGSERIAL NOT NULL,
    attempt_time TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (attempt_id, attempt_time),
    attempt_time TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    
    -- Authentication details
    username TEXT NOT NULL,
    authentication_method VARCHAR(50), -- PASSWORD, CERTIFICATE, TOKEN, etc.
    
    -- Client information
    client_ip INET,
    client_hostname TEXT,
    client_application TEXT,
    
    -- Result
    success BOOLEAN NOT NULL,
    failure_reason TEXT, -- INVALID_CREDENTIALS, ACCOUNT_LOCKED, IP_BLOCKED, etc.
    
    -- Security
    is_suspicious BOOLEAN DEFAULT FALSE,
    risk_score INTEGER DEFAULT 0,
    
    -- MFA details
    mfa_used BOOLEAN DEFAULT FALSE,
    mfa_method VARCHAR(20), -- TOTP, SMS, EMAIL, HARDWARE_TOKEN
    mfa_success BOOLEAN
);

SELECT create_hypertable('dam.login_attempts', 'attempt_time', 
                         chunk_time_interval => INTERVAL '1 day', 
                         if_not_exists => TRUE);

CREATE INDEX IF NOT EXISTS idx_login_attempts_user ON dam.login_attempts(username, attempt_time DESC);
CREATE INDEX IF NOT EXISTS idx_login_attempts_ip ON dam.login_attempts(client_ip, attempt_time DESC);
CREATE INDEX IF NOT EXISTS idx_login_attempts_failed ON dam.login_attempts(username, attempt_time DESC) WHERE success = FALSE;

-- =============================================================================
-- DAM FUNCTIONS
-- =============================================================================

-- Function: Log database activity
CREATE OR REPLACE FUNCTION dam.log_activity()
RETURNS event_trigger AS $$
DECLARE
    v_object_type TEXT;
    v_schema_name TEXT;
    v_object_identity TEXT;
BEGIN
    -- Get DDL command info
    SELECT object_type, schema_name, object_identity 
    INTO v_object_type, v_schema_name, v_object_identity
    FROM pg_event_trigger_ddl_commands()
    LIMIT 1;
    
    -- Log to activity table
    INSERT INTO dam.activity_log (
        session_id, backend_pid, username, rolename,
        client_ip, application_name, activity_type,
        target_schema, target_table, is_privileged_user,
        data_sensitivity, alert_triggered
    )
    SELECT 
        pg_backend_pid()::TEXT,
        pg_backend_pid(),
        session_user,
        current_user,
        inet_client_addr(),
        current_setting('application_name', true),
        'DDL',
        v_schema_name,
        split_part(v_object_identity, '.', 2),
        pg_has_role(current_user, 'pg_execute_server_program', 'MEMBER'),
        'RESTRICTED',
        TRUE -- All DDL triggers alert
    WHERE EXISTS (
        SELECT 1 FROM dam.monitoring_policies 
        WHERE is_active = TRUE 
        AND 'DDL' = ANY(target_operations)
    );
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- Create DDL event trigger
DROP EVENT TRIGGER IF EXISTS dam_ddl_trigger;
CREATE EVENT TRIGGER dam_ddl_trigger
    ON ddl_command_end
    EXECUTE FUNCTION dam.log_activity();

-- Function: Check for anomalies in real-time
CREATE OR REPLACE FUNCTION dam.check_anomalies(
    p_username TEXT,
    p_client_ip INET,
    p_activity_type VARCHAR(50)
)
RETURNS TABLE (
    anomaly_detected BOOLEAN,
    anomaly_rule VARCHAR(100),
    risk_score INTEGER,
    recommended_action VARCHAR(50)
) AS $$
DECLARE
    v_rule RECORD;
    v_recent_count INTEGER;
    v_baseline NUMERIC;
BEGIN
    anomaly_detected := FALSE;
    anomaly_rule := NULL;
    risk_score := 0;
    recommended_action := 'ALLOW';
    
    -- Check each active anomaly rule
    FOR v_rule IN 
        SELECT * FROM dam.anomaly_rules 
        WHERE is_active = TRUE
    LOOP
        CASE v_rule.anomaly_type
            WHEN 'VELOCITY' THEN
                -- Check query velocity
                SELECT COUNT(*) INTO v_recent_count
                FROM dam.activity_log
                WHERE username = p_username
                AND activity_timestamp > NOW() - INTERVAL '1 minute';
                
                IF v_recent_count > (v_rule.detection_logic->>'queries_per_minute_threshold')::INTEGER THEN
                    anomaly_detected := TRUE;
                    anomaly_rule := v_rule.rule_name;
                    risk_score := 75;
                    recommended_action := 'BLOCK';
                    
                    -- Record anomaly
                    INSERT INTO dam.detected_anomalies (
                        rule_id, username, client_ip, anomaly_type,
                        anomaly_description, baseline_value, actual_value,
                        deviation_percent, status
                    ) VALUES (
                        v_rule.rule_id, p_username, p_client_ip, v_rule.anomaly_type,
                        format('User %s executed %s queries in 1 minute (threshold: %s)', 
                               p_username, v_recent_count, v_rule.detection_logic->>'queries_per_minute_threshold'),
                        (v_rule.detection_logic->>'queries_per_minute_threshold')::NUMERIC,
                        v_recent_count,
                        (v_recent_count::NUMERIC / (v_rule.detection_logic->>'queries_per_minute_threshold')::NUMERIC - 1) * 100,
                        'OPEN'
                    );
                    
                    RETURN NEXT;
                    RETURN;
                END IF;
                
            WHEN 'TIME_BASED' THEN
                -- Check after-hours access
                IF EXTRACT(HOUR FROM NOW()) BETWEEN 
                   (v_rule.detection_logic->>'hours_start')::INTEGER AND
                   (v_rule.detection_logic->>'hours_end')::INTEGER THEN
                    anomaly_detected := TRUE;
                    anomaly_rule := v_rule.rule_name;
                    risk_score := 50;
                    recommended_action := 'CHALLENGE';
                    
                    RETURN NEXT;
                    RETURN;
                END IF;
        END CASE;
    END LOOP;
    
    RETURN NEXT;
END;
$$ LANGUAGE plpgsql;

-- Function: Analyze login patterns
CREATE OR REPLACE FUNCTION dam.analyze_login_pattern(
    p_username TEXT,
    p_client_ip INET
)
RETURNS TABLE (
    is_anomalous BOOLEAN,
    risk_factors TEXT[],
    recommendation VARCHAR(50)
) AS $$
DECLARE
    v_risk_factors TEXT[] := ARRAY[]::TEXT[];
    v_is_anomalous BOOLEAN := FALSE;
    v_failed_recent INTEGER;
    v_ip_history INTEGER;
BEGIN
    -- Check for recent failed attempts
    SELECT COUNT(*) INTO v_failed_recent
    FROM dam.login_attempts
    WHERE username = p_username
    AND success = FALSE
    AND attempt_time > NOW() - INTERVAL '15 minutes';
    
    IF v_failed_recent >= 3 THEN
        v_is_anomalous := TRUE;
        v_risk_factors := array_append(v_risk_factors, 'MULTIPLE_FAILED_ATTEMPTS');
    END IF;
    
    -- Check for new IP address
    SELECT COUNT(*) INTO v_ip_history
    FROM dam.login_attempts
    WHERE username = p_username
    AND client_ip = p_client_ip
    AND success = TRUE
    AND attempt_time > NOW() - INTERVAL '30 days';
    
    IF v_ip_history = 0 THEN
        v_is_anomalous := TRUE;
        v_risk_factors := array_append(v_risk_factors, 'NEW_IP_ADDRESS');
    END IF;
    
    -- Check for after-hours login
    IF EXTRACT(HOUR FROM NOW()) BETWEEN 22 AND 6 THEN
        v_is_anomalous := TRUE;
        v_risk_factors := array_append(v_risk_factors, 'AFTER_HOURS_LOGIN');
    END IF;
    
    is_anomalous := v_is_anomalous;
    risk_factors := v_risk_factors;
    recommendation := CASE 
        WHEN v_failed_recent >= 5 THEN 'BLOCK'
        WHEN v_is_anomalous THEN 'MFA_CHALLENGE'
        ELSE 'ALLOW'
    END;
    
    RETURN NEXT;
END;
$$ LANGUAGE plpgsql;

-- Function: Get suspicious activity report
CREATE OR REPLACE FUNCTION dam.get_suspicious_activity_report(
    p_start_time TIMESTAMPTZ DEFAULT NOW() - INTERVAL '24 hours',
    p_end_time TIMESTAMPTZ DEFAULT NOW(),
    p_min_risk_score INTEGER DEFAULT 50
)
RETURNS TABLE (
    activity_timestamp TIMESTAMPTZ,
    username TEXT,
    client_ip INET,
    activity_type VARCHAR(50),
    target_table TEXT,
    risk_score INTEGER,
    query_text TEXT,
    alert_severity VARCHAR(20)
) AS $$
BEGIN
    RETURN QUERY
    SELECT 
        al.activity_timestamp,
        al.username,
        al.client_ip,
        al.activity_type,
        COALESCE(al.target_schema || '.' || al.target_table, 'N/A'),
        al.risk_score,
        LEFT(al.query_text, 200),
        al.alert_severity
    FROM dam.activity_log al
    WHERE al.activity_timestamp BETWEEN p_start_time AND p_end_time
    AND al.risk_score >= p_min_risk_score
    ORDER BY al.risk_score DESC, al.activity_timestamp DESC
    LIMIT 100;
END;
$$ LANGUAGE plpgsql STABLE;

-- Function: Generate compliance report
CREATE OR REPLACE FUNCTION dam.generate_compliance_report(
    p_report_period_start DATE,
    p_report_period_end DATE,
    p_compliance_standard VARCHAR(50) DEFAULT 'PCI_DSS'
)
RETURNS TABLE (
    metric_name TEXT,
    metric_value BIGINT,
    metric_description TEXT,
    compliance_status VARCHAR(20)
) AS $$
DECLARE
    v_total_logins BIGINT;
    v_failed_logins BIGINT;
    v_ddl_changes BIGINT;
    v_privileged_access BIGINT;
    v_anomalies BIGINT;
BEGIN
    -- Total login attempts
    SELECT COUNT(*) INTO v_total_logins
    FROM dam.login_attempts
    WHERE attempt_time::DATE BETWEEN p_report_period_start AND p_report_period_end;
    
    metric_name := 'TOTAL_LOGIN_ATTEMPTS';
    metric_value := v_total_logins;
    metric_description := 'Total authentication attempts during reporting period';
    compliance_status := 'PASS';
    RETURN NEXT;
    
    -- Failed logins
    SELECT COUNT(*) INTO v_failed_logins
    FROM dam.login_attempts
    WHERE attempt_time::DATE BETWEEN p_report_period_start AND p_report_period_end
    AND success = FALSE;
    
    metric_name := 'FAILED_LOGIN_ATTEMPTS';
    metric_value := v_failed_logins;
    metric_description := 'Failed authentication attempts';
    compliance_status := CASE 
        WHEN v_failed_logins::NUMERIC / NULLIF(v_total_logins, 0) < 0.05 THEN 'PASS'
        ELSE 'WARNING'
    END;
    RETURN NEXT;
    
    -- DDL changes
    SELECT COUNT(*) INTO v_ddl_changes
    FROM dam.activity_log
    WHERE partition_date BETWEEN p_report_period_start AND p_report_period_end
    AND activity_type = 'DDL';
    
    metric_name := 'DDL_CHANGES';
    metric_value := v_ddl_changes;
    metric_description := 'Database schema changes';
    compliance_status := 'PASS';
    RETURN NEXT;
    
    -- Detected anomalies
    SELECT COUNT(*) INTO v_anomalies
    FROM dam.detected_anomalies
    WHERE detected_at::DATE BETWEEN p_report_period_start AND p_report_period_end
    AND status IN ('OPEN', 'CONFIRMED');
    
    metric_name := 'OPEN_SECURITY_ANOMALIES';
    metric_value := v_anomalies;
    metric_description := 'Unresolved security anomalies';
    compliance_status := CASE WHEN v_anomalies = 0 THEN 'PASS' ELSE 'FAIL' END;
    RETURN NEXT;
END;
$$ LANGUAGE plpgsql STABLE;

-- =============================================================================
-- AUTO-LOGGING TRIGGERS FOR CRITICAL TABLES
-- =============================================================================

-- Function: Log access to sensitive tables
CREATE OR REPLACE FUNCTION dam.log_sensitive_access()
RETURNS TRIGGER AS $$
DECLARE
    v_activity_type VARCHAR(50);
    v_risk_score INTEGER := 0;
    v_alert_triggered BOOLEAN := FALSE;
    v_user_info RECORD;
BEGIN
    -- Determine activity type
    v_activity_type := TG_OP;
    
    -- Get user session info
    SELECT 
        session_user as username,
        current_user as rolename,
        inet_client_addr() as client_ip,
        current_setting('application_name', true) as app_name
    INTO v_user_info;
    
    -- Calculate risk score
    IF v_user_info.username = 'postgres' OR v_user_info.rolename = 'ussd_kernel_role' THEN
        v_risk_score := 25;
    END IF;
    
    IF EXTRACT(HOUR FROM NOW()) BETWEEN 22 AND 6 THEN
        v_risk_score := v_risk_score + 20;
    END IF;
    
    IF TG_OP IN ('UPDATE', 'DELETE') THEN
        v_risk_score := v_risk_score + 15;
    END IF;
    
    IF v_risk_score >= 50 THEN
        v_alert_triggered := TRUE;
    END IF;
    
    -- Log the activity
    INSERT INTO dam.activity_log (
        session_id, username, rolename, client_ip,
        application_name, activity_type, target_schema,
        target_table, is_privileged_user, is_after_hours,
        risk_score, alert_triggered, alert_severity
    ) VALUES (
        pg_backend_pid()::TEXT,
        v_user_info.username,
        v_user_info.rolename,
        v_user_info.client_ip,
        v_user_info.app_name,
        v_activity_type,
        TG_TABLE_SCHEMA,
        TG_TABLE_NAME,
        pg_has_role(current_user, 'pg_execute_server_program', 'MEMBER'),
        EXTRACT(HOUR FROM NOW()) BETWEEN 22 AND 6,
        v_risk_score,
        v_alert_triggered,
        CASE WHEN v_risk_score >= 70 THEN 'HIGH' WHEN v_risk_score >= 50 THEN 'WARNING' ELSE 'INFO' END
    );
    
    -- Check for real-time anomalies
    PERFORM dam.check_anomalies(v_user_info.username, v_user_info.client_ip, v_activity_type);
    
    RETURN COALESCE(NEW, OLD);
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- Apply triggers to critical tables
-- Note: Triggers can only be created on tables, not functions
-- DROP TRIGGER IF EXISTS dam_log_account_registry ON dam.generate_compliance_report;
CREATE TRIGGER dam_log_account_registry
    AFTER SELECT OR INSERT OR UPDATE OR DELETE ON core.account_registry
    FOR EACH STATEMENT
    EXECUTE FUNCTION dam.log_sensitive_access();

DROP TRIGGER IF EXISTS dam_log_transaction_log ON core.transaction_log;
CREATE TRIGGER dam_log_transaction_log
    AFTER INSERT ON core.transaction_log
    FOR EACH STATEMENT
    EXECUTE FUNCTION dam.log_sensitive_access();

-- =============================================================================
-- RLS POLICIES
-- =============================================================================

ALTER TABLE dam.activity_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE dam.detected_anomalies ENABLE ROW LEVEL SECURITY;
ALTER TABLE dam.login_attempts ENABLE ROW LEVEL SECURITY;

CREATE POLICY dam_activity_auditor ON dam.activity_log
    FOR SELECT TO ussd_audit
    USING (true);

CREATE POLICY dam_anomalies_admin ON dam.detected_anomalies
    FOR ALL TO ussd_kernel_role
    USING (true);

-- =============================================================================
-- INITIAL DATA
-- =============================================================================

-- Seed with initial login tracking
INSERT INTO dam.login_attempts (
    username, authentication_method, client_ip,
    success, mfa_used
)
SELECT 
    'SYSTEM_INIT',
    'CERTIFICATE',
    '127.0.0.1'::INET,
    TRUE,
    TRUE;

-- =============================================================================
-- COMMENTS
-- =============================================================================

COMMENT ON TABLE dam.activity_log IS 'Comprehensive database activity monitoring log (PCI DSS 10)';
COMMENT ON TABLE dam.detected_anomalies IS 'Security anomaly detection results';
COMMENT ON TABLE dam.monitoring_policies IS 'Configurable policies for activity monitoring';
COMMENT ON FUNCTION dam.check_anomalies IS 'Real-time anomaly detection for database activity';
COMMENT ON FUNCTION dam.generate_compliance_report IS 'Generate compliance reports for audit';

-- =============================================================================
-- END OF MIGRATION
-- =============================================================================

COMMIT;
