-- =============================================================================
-- Migration: V258__observability_framework
-- Description: Observability: Monitoring, Distributed Tracing, and Dashboards
-- Dependencies: V257
-- Generated: 2026-04-02 19:50:00 UTC
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- ============================================================================
-- COMPLIANCE HEADER: ISO/IEC 27001:2022 | ISO/IEC 20000
-- ============================================================================
-- Purpose: Comprehensive observability framework for monitoring and alerting
-- Standards:
--   - ISO 27001 A.12.4: Logging and monitoring
--   - ISO 20000: Service management
--   - ITIL: Incident management integration
-- ============================================================================

CREATE SCHEMA IF NOT EXISTS observability;
COMMENT ON SCHEMA observability IS 'Observability, monitoring, and alerting framework';

-- =============================================================================
-- SYSTEM METRICS COLLECTION
-- =============================================================================

CREATE TABLE IF NOT EXISTS observability.system_metrics (
    metric_id BIGSERIAL,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    
    -- Metric identification
    metric_name VARCHAR(100) NOT NULL,
    metric_category VARCHAR(50), -- 'CPU', 'MEMORY', 'DISK', 'NETWORK', 'DATABASE', 'APPLICATION'
    metric_unit VARCHAR(20), -- 'PERCENT', 'BYTES', 'COUNT', 'MILLISECONDS', 'OPERATIONS'
    
    -- Metric value
    metric_value NUMERIC NOT NULL,
    metric_value_min NUMERIC,
    metric_value_max NUMERIC,
    metric_value_avg NUMERIC,
    
    -- Dimensions/labels
    labels JSONB DEFAULT '{}', -- host, instance, database, etc.
    node_id UUID REFERENCES ha.cluster_nodes(node_id),
    
    -- Metadata
    collection_interval_seconds INTEGER DEFAULT 60
);

SELECT create_hypertable('observability.system_metrics', 'recorded_at', 
                         chunk_time_interval => INTERVAL '1 hour', 
                         if_not_exists => TRUE);

CREATE INDEX IF NOT EXISTS idx_system_metrics_name ON observability.system_metrics(metric_name, recorded_at DESC);
CREATE INDEX IF NOT EXISTS idx_system_metrics_category ON observability.system_metrics(metric_category, recorded_at DESC);

-- =============================================================================
-- BUSINESS METRICS
-- =============================================================================

CREATE TABLE IF NOT EXISTS observability.business_metrics (
    metric_id BIGSERIAL,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    
    -- Metric identification
    metric_name VARCHAR(100) NOT NULL,
    metric_description TEXT,
    
    -- Business dimensions
    application_id UUID,
    transaction_type VARCHAR(50),
    region VARCHAR(50),
    
    -- Metric value
    metric_value NUMERIC NOT NULL,
    metric_currency VARCHAR(3),
    
    -- Aggregation
    aggregation_period VARCHAR(20) -- 'REALTIME', 'HOURLY', 'DAILY'
);

SELECT create_hypertable('observability.business_metrics', 'recorded_at', 
                         chunk_time_interval => INTERVAL '1 hour', 
                         if_not_exists => TRUE);

-- =============================================================================
-- DISTRIBUTED TRACING
-- =============================================================================

CREATE TABLE IF NOT EXISTS observability.traces (
    trace_id UUID NOT NULL,
    span_id UUID NOT NULL,
    parent_span_id UUID,
    
    -- Timing
    trace_start_time TIMESTAMPTZ NOT NULL,
    span_start_time TIMESTAMPTZ NOT NULL,
    span_end_time TIMESTAMPTZ,
    duration_ms NUMERIC,
    
    -- Service information
    service_name VARCHAR(100) NOT NULL,
    service_version VARCHAR(20),
    service_instance VARCHAR(100),
    
    -- Operation details
    operation_name VARCHAR(200) NOT NULL,
    operation_type VARCHAR(50), -- 'DATABASE', 'HTTP', 'GRPC', 'CACHE', 'EXTERNAL'
    span_kind VARCHAR(20), -- 'SERVER', 'CLIENT', 'PRODUCER', 'CONSUMER', 'INTERNAL'
    
    -- Status
    status_code VARCHAR(20), -- 'OK', 'ERROR', 'UNSET'
    status_message TEXT,
    error_type VARCHAR(50),
    error_details JSONB,
    
    -- Context
    attributes JSONB DEFAULT '{}',
    events JSONB[], -- Array of span events
    links JSONB[], -- Links to other spans
    
    -- Resource attributes
    resource_attributes JSONB DEFAULT '{}',
    
    PRIMARY KEY (trace_id, span_id)
) PARTITION BY HASH (trace_id);

-- Create partitions for traces
CREATE TABLE IF NOT EXISTS observability.traces_p0 PARTITION OF observability.traces
    FOR VALUES WITH (MODULUS 16, REMAINDER 0);
CREATE TABLE IF NOT EXISTS observability.traces_p1 PARTITION OF observability.traces
    FOR VALUES WITH (MODULUS 16, REMAINDER 1);
-- Additional partitions would be created similarly

CREATE INDEX IF NOT EXISTS idx_traces_trace_id ON observability.traces(trace_id, span_start_time DESC);
CREATE INDEX IF NOT EXISTS idx_traces_service ON observability.traces(service_name, span_start_time DESC);
CREATE INDEX IF NOT EXISTS idx_traces_operation ON observability.traces(operation_name, span_start_time DESC);

-- =============================================================================
-- ALERTING RULES
-- =============================================================================

CREATE TABLE IF NOT EXISTS observability.alert_rules (
    rule_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    rule_name VARCHAR(100) NOT NULL,
    rule_description TEXT,
    
    -- Alert condition
    metric_name VARCHAR(100) NOT NULL,
    metric_labels JSONB DEFAULT '{}', -- Match specific labels
    
    -- Threshold configuration
    condition_type VARCHAR(20) NOT NULL, -- 'GT', 'LT', 'EQ', 'NEQ', 'RANGE'
    threshold_value NUMERIC NOT NULL,
    threshold_value_max NUMERIC, -- For RANGE condition
    
    -- Duration (how long condition must persist)
    evaluation_window_minutes INTEGER DEFAULT 5,
    required_violations INTEGER DEFAULT 1, -- Number of violations in window
    
    -- Severity
    severity VARCHAR(20) NOT NULL DEFAULT 'WARNING', -- 'INFO', 'WARNING', 'CRITICAL', 'EMERGENCY'
    
    -- Notification
    notification_channels TEXT[], -- 'EMAIL', 'SMS', 'SLACK', 'PAGERDUTY', 'WEBHOOK'
    notification_recipients TEXT[],
    notification_template TEXT,
    
    -- Auto-remediation
    auto_remediation_enabled BOOLEAN DEFAULT FALSE,
    auto_remediation_action TEXT,
    
    -- Status
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW(),
    
    CONSTRAINT valid_condition_type CHECK (condition_type IN ('GT', 'LT', 'EQ', 'NEQ', 'RANGE')),
    CONSTRAINT valid_severity CHECK (severity IN ('INFO', 'WARNING', 'CRITICAL', 'EMERGENCY'))
);

-- Default alert rules
INSERT INTO observability.alert_rules (
    rule_name, rule_description, metric_name,
    condition_type, threshold_value, evaluation_window_minutes,
    severity, notification_channels
) VALUES 
(
    'HIGH_CPU_USAGE',
    'CPU usage exceeds 80% for more than 5 minutes',
    'cpu_usage_percent',
    'GT', 80, 5,
    'WARNING', ARRAY['EMAIL', 'SLACK']
),
(
    'CRITICAL_CPU_USAGE',
    'CPU usage exceeds 95%',
    'cpu_usage_percent',
    'GT', 95, 2,
    'CRITICAL', ARRAY['EMAIL', 'SMS', 'PAGERDUTY']
),
(
    'HIGH_MEMORY_USAGE',
    'Memory usage exceeds 85%',
    'memory_usage_percent',
    'GT', 85, 5,
    'WARNING', ARRAY['EMAIL', 'SLACK']
),
(
    'DATABASE_CONNECTIONS_HIGH',
    'Database connections exceed 80% of max',
    'database_connections_active',
    'GT', 800, 5,
    'WARNING', ARRAY['EMAIL']
),
(
    'TRANSACTION_ERROR_RATE_HIGH',
    'Transaction error rate exceeds 5%',
    'transaction_error_rate_percent',
    'GT', 5, 10,
    'CRITICAL', ARRAY['EMAIL', 'SMS', 'PAGERDUTY']
),
(
    'REPLICATION_LAG_HIGH',
    'Replication lag exceeds 30 seconds',
    'replication_lag_seconds',
    'GT', 30, 5,
    'CRITICAL', ARRAY['EMAIL', 'SLACK']
),
(
    'DISK_SPACE_LOW',
    'Disk usage exceeds 85%',
    'disk_usage_percent',
    'GT', 85, 5,
    'WARNING', ARRAY['EMAIL', 'SLACK']
),
(
    'DISK_SPACE_CRITICAL',
    'Disk usage exceeds 95%',
    'disk_usage_percent',
    'GT', 95, 2,
    'EMERGENCY', ARRAY['EMAIL', 'SMS', 'PAGERDUTY']
)
ON CONFLICT (rule_name) DO NOTHING;

-- =============================================================================
-- ALERT INSTANCES
-- =============================================================================

CREATE TABLE IF NOT EXISTS observability.alerts (
    alert_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    rule_id UUID NOT NULL REFERENCES observability.alert_rules(rule_id),
    
    -- Alert state
    alert_state VARCHAR(20) DEFAULT 'FIRING', -- 'FIRING', 'PENDING', 'RESOLVED', 'SUPRESSED'
    severity VARCHAR(20) NOT NULL,
    
    -- Timing
    fired_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    resolved_at TIMESTAMPTZ,
    acknowledged_at TIMESTAMPTZ,
    
    -- Alert details
    alert_summary TEXT NOT NULL,
    alert_description TEXT,
    metric_value NUMERIC,
    threshold_value NUMERIC,
    
    -- Labels
    labels JSONB DEFAULT '{}',
    
    -- Resolution
    resolution_reason TEXT,
    resolved_by UUID REFERENCES core.account_registry(account_id),
    acknowledged_by UUID REFERENCES core.account_registry(account_id),
    
    -- Notification status
    notifications_sent JSONB DEFAULT '[]',
    
    -- Correlation
    related_alerts UUID[], -- Other related alerts
    root_cause_alert_id UUID
);

CREATE INDEX IF NOT EXISTS idx_alerts_state ON observability.alerts(alert_state, fired_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_rule ON observability.alerts(rule_id, fired_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON observability.alerts(severity, fired_at DESC);

-- =============================================================================
-- DASHBOARD CONFIGURATION
-- =============================================================================

CREATE TABLE IF NOT EXISTS observability.dashboards (
    dashboard_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    dashboard_name VARCHAR(100) NOT NULL,
    dashboard_description TEXT,
    
    -- Configuration
    dashboard_config JSONB NOT NULL, -- Panel layout, queries, etc.
    
    -- Access control
    owner_id UUID REFERENCES core.account_registry(account_id),
    shared_with_roles TEXT[],
    is_public BOOLEAN DEFAULT FALSE,
    
    -- Metadata
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW(),
    refresh_interval_seconds INTEGER DEFAULT 30
);

-- Default dashboards
INSERT INTO observability.dashboards (
    dashboard_name, dashboard_description, dashboard_config, refresh_interval_seconds
) VALUES 
(
    'System Health Overview',
    'High-level system health metrics and status',
    '{
        "panels": [
            {"title": "CPU Usage", "type": "gauge", "metric": "cpu_usage_percent"},
            {"title": "Memory Usage", "type": "gauge", "metric": "memory_usage_percent"},
            {"title": "Database Connections", "type": "graph", "metric": "database_connections_active"},
            {"title": "Transaction Rate", "type": "graph", "metric": "transactions_per_second"}
        ]
    }'::JSONB,
    30
),
(
    'Transaction Monitoring',
    'Real-time transaction processing metrics',
    '{
        "panels": [
            {"title": "Transactions/sec", "type": "graph", "metric": "transaction_rate"},
            {"title": "Error Rate", "type": "graph", "metric": "transaction_error_rate"},
            {"title": "Avg Response Time", "type": "graph", "metric": "transaction_latency_avg"},
            {"title": "99th Percentile Latency", "type": "graph", "metric": "transaction_latency_p99"}
        ]
    }'::JSONB,
    10
),
(
    'Security Monitoring',
    'Security events and anomaly detection',
    '{
        "panels": [
            {"title": "Failed Login Attempts", "type": "graph", "metric": "failed_login_count"},
            {"title": "Anomalous Activity", "type": "table", "source": "dam.detected_anomalies"},
            {"title": "Active Sessions", "type": "graph", "metric": "active_session_count"},
            {"title": "Fraud Score Distribution", "type": "heatmap", "metric": "fraud_score"}
        ]
    }'::JSONB,
    60
),
(
    'Business Metrics',
    'Business-level KPIs and metrics',
    '{
        "panels": [
            {"title": "Daily Transaction Volume", "type": "graph", "metric": "daily_transaction_volume"},
            {"title": "Active Users", "type": "graph", "metric": "active_users_count"},
            {"title": "Revenue", "type": "graph", "metric": "daily_revenue"},
            {"title": "Top Applications", "type": "table", "query": "SELECT application_id, COUNT(*) FROM core.transaction_log GROUP BY 1 ORDER BY 2 DESC LIMIT 10"}
        ]
    }'::JSONB,
    300
)
ON CONFLICT DO NOTHING;

-- =============================================================================
-- OBSERVABILITY FUNCTIONS
-- =============================================================================

-- Function: Record system metric
CREATE OR REPLACE FUNCTION observability.record_metric(
    p_metric_name VARCHAR(100),
    p_metric_value NUMERIC,
    p_metric_category VARCHAR(50) DEFAULT 'DATABASE',
    p_metric_unit VARCHAR(20) DEFAULT 'COUNT',
    p_labels JSONB DEFAULT '{}',
    p_node_id UUID DEFAULT NULL
)
RETURNS BIGINT AS $$
DECLARE
    v_metric_id BIGINT;
BEGIN
    INSERT INTO observability.system_metrics (
        metric_name, metric_category, metric_unit,
        metric_value, labels, node_id
    ) VALUES (
        p_metric_name, p_metric_category, p_metric_unit,
        p_metric_value, p_labels, p_node_id
    )
    RETURNING metric_id INTO v_metric_id;
    
    RETURN v_metric_id;
END;
$$ LANGUAGE plpgsql;

-- Function: Start a trace span
CREATE OR REPLACE FUNCTION observability.start_span(
    p_trace_id UUID,
    p_span_id UUID,
    p_parent_span_id UUID,
    p_service_name VARCHAR(100),
    p_operation_name VARCHAR(200),
    p_operation_type VARCHAR(50) DEFAULT 'DATABASE',
    p_span_kind VARCHAR(20) DEFAULT 'SERVER',
    p_attributes JSONB DEFAULT '{}'
)
RETURNS UUID AS $$
DECLARE
    v_span_id UUID;
BEGIN
    INSERT INTO observability.traces (
        trace_id, span_id, parent_span_id,
        trace_start_time, span_start_time,
        service_name, operation_name, operation_type, span_kind,
        attributes
    ) VALUES (
        p_trace_id, p_span_id, p_parent_span_id,
        NOW(), NOW(),
        p_service_name, p_operation_name, p_operation_type, p_span_kind,
        p_attributes
    );
    
    RETURN p_span_id;
END;
$$ LANGUAGE plpgsql;

-- Function: End a trace span
CREATE OR REPLACE FUNCTION observability.end_span(
    p_trace_id UUID,
    p_span_id UUID,
    p_status_code VARCHAR(20) DEFAULT 'OK',
    p_status_message TEXT DEFAULT NULL,
    p_error_type VARCHAR(50) DEFAULT NULL,
    p_error_details JSONB DEFAULT NULL
)
RETURNS VOID AS $$
BEGIN
    UPDATE observability.traces
    SET span_end_time = NOW(),
        duration_ms = EXTRACT(EPOCH FROM (NOW() - span_start_time)) * 1000,
        status_code = p_status_code,
        status_message = p_status_message,
        error_type = p_error_type,
        error_details = p_error_details
    WHERE trace_id = p_trace_id
    AND span_id = p_span_id;
END;
$$ LANGUAGE plpgsql;

-- Function: Evaluate alert rules
CREATE OR REPLACE FUNCTION observability.evaluate_alert_rules()
RETURNS INTEGER AS $$
DECLARE
    v_rule RECORD;
    v_metric_value NUMERIC;
    v_violation_count INTEGER;
    v_alert_id UUID;
    v_alert_count INTEGER := 0;
BEGIN
    FOR v_rule IN 
        SELECT * FROM observability.alert_rules WHERE is_active = TRUE
    LOOP
        -- Get latest metric value
        SELECT metric_value INTO v_metric_value
        FROM observability.system_metrics
        WHERE metric_name = v_rule.metric_name
        AND labels @> v_rule.metric_labels
        ORDER BY recorded_at DESC
        LIMIT 1;
        
        IF v_metric_value IS NULL THEN
            CONTINUE;
        END IF;
        
        -- Check condition
        v_violation_count := CASE
            WHEN v_rule.condition_type = 'GT' AND v_metric_value > v_rule.threshold_value THEN 1
            WHEN v_rule.condition_type = 'LT' AND v_metric_value < v_rule.threshold_value THEN 1
            WHEN v_rule.condition_type = 'EQ' AND v_metric_value = v_rule.threshold_value THEN 1
            ELSE 0
        END;
        
        -- Check for existing firing alert
        SELECT alert_id INTO v_alert_id
        FROM observability.alerts
        WHERE rule_id = v_rule.rule_id
        AND alert_state = 'FIRING';
        
        IF v_violation_count > 0 AND v_alert_id IS NULL THEN
            -- Create new alert
            INSERT INTO observability.alerts (
                rule_id, severity, alert_summary, alert_description,
                metric_value, threshold_value, alert_state
            ) VALUES (
                v_rule.rule_id,
                v_rule.severity,
                format('%s: %s = %s (threshold: %s)', 
                       v_rule.rule_name, v_rule.metric_name, 
                       v_metric_value, v_rule.threshold_value),
                v_rule.rule_description,
                v_metric_value,
                v_rule.threshold_value,
                'FIRING'
            );
            
            v_alert_count := v_alert_count + 1;
            
        ELSIF v_violation_count = 0 AND v_alert_id IS NOT NULL THEN
            -- Resolve alert
            UPDATE observability.alerts
            SET alert_state = 'RESOLVED',
                resolved_at = NOW(),
                resolution_reason = 'Metric returned to normal'
            WHERE alert_id = v_alert_id;
        END IF;
    END LOOP;
    
    RETURN v_alert_count;
END;
$$ LANGUAGE plpgsql;

-- Function: Get system health overview
CREATE OR REPLACE FUNCTION observability.get_system_health()
RETURNS TABLE (
    component VARCHAR(50),
    status VARCHAR(20),
    metric_value NUMERIC,
    threshold NUMERIC,
    last_updated TIMESTAMPTZ
) AS $$
BEGIN
    -- CPU Health
    RETURN QUERY
    SELECT 
        'CPU'::VARCHAR(50),
        CASE 
            WHEN AVG(metric_value) > 95 THEN 'CRITICAL'
            WHEN AVG(metric_value) > 80 THEN 'WARNING'
            ELSE 'HEALTHY'
        END::VARCHAR(20),
        ROUND(AVG(metric_value)::NUMERIC, 2),
        80::NUMERIC,
        MAX(recorded_at)
    FROM observability.system_metrics
    WHERE metric_name = 'cpu_usage_percent'
    AND recorded_at > NOW() - INTERVAL '5 minutes';
    
    -- Memory Health
    RETURN QUERY
    SELECT 
        'MEMORY'::VARCHAR(50),
        CASE 
            WHEN AVG(metric_value) > 95 THEN 'CRITICAL'
            WHEN AVG(metric_value) > 85 THEN 'WARNING'
            ELSE 'HEALTHY'
        END::VARCHAR(20),
        ROUND(AVG(metric_value)::NUMERIC, 2),
        85::NUMERIC,
        MAX(recorded_at)
    FROM observability.system_metrics
    WHERE metric_name = 'memory_usage_percent'
    AND recorded_at > NOW() - INTERVAL '5 minutes';
    
    -- Database Health
    RETURN QUERY
    SELECT 
        'DATABASE'::VARCHAR(50),
        CASE 
            WHEN AVG(metric_value) > 900 THEN 'CRITICAL'
            WHEN AVG(metric_value) > 700 THEN 'WARNING'
            ELSE 'HEALTHY'
        END::VARCHAR(20),
        ROUND(AVG(metric_value)::NUMERIC, 2),
        800::NUMERIC,
        MAX(recorded_at)
    FROM observability.system_metrics
    WHERE metric_name = 'database_connections_active'
    AND recorded_at > NOW() - INTERVAL '5 minutes';
    
    -- Transaction Health
    RETURN QUERY
    SELECT 
        'TRANSACTIONS'::VARCHAR(50),
        CASE 
            WHEN AVG(metric_value) > 10 THEN 'CRITICAL'
            WHEN AVG(metric_value) > 5 THEN 'WARNING'
            ELSE 'HEALTHY'
        END::VARCHAR(20),
        ROUND(AVG(metric_value)::NUMERIC, 2),
        5::NUMERIC,
        MAX(recorded_at)
    FROM observability.system_metrics
    WHERE metric_name = 'transaction_error_rate_percent'
    AND recorded_at > NOW() - INTERVAL '5 minutes';
END;
$$ LANGUAGE plpgsql STABLE;

-- Function: Get trace tree
CREATE OR REPLACE FUNCTION observability.get_trace_tree(
    p_trace_id UUID
)
RETURNS TABLE (
    span_id UUID,
    parent_span_id UUID,
    operation_name VARCHAR(200),
    service_name VARCHAR(100),
    duration_ms NUMERIC,
    status_code VARCHAR(20),
    depth INTEGER
) AS $$
BEGIN
    RETURN QUERY
    WITH RECURSIVE span_tree AS (
        -- Root spans
        SELECT 
            t.span_id,
            t.parent_span_id,
            t.operation_name,
            t.service_name,
            t.duration_ms,
            t.status_code,
            0 as depth
        FROM observability.traces t
        WHERE t.trace_id = p_trace_id
        AND t.parent_span_id IS NULL
        
        UNION ALL
        
        -- Child spans
        SELECT 
            t.span_id,
            t.parent_span_id,
            t.operation_name,
            t.service_name,
            t.duration_ms,
            t.status_code,
            st.depth + 1
        FROM observability.traces t
        INNER JOIN span_tree st ON t.parent_span_id = st.span_id
        WHERE t.trace_id = p_trace_id
        AND st.depth < 10 -- Prevent infinite recursion
    )
    SELECT * FROM span_tree
    ORDER BY depth, span_start_time;
END;
$$ LANGUAGE plpgsql STABLE;

-- Function: Collect business metrics
CREATE OR REPLACE FUNCTION observability.collect_business_metrics()
RETURNS INTEGER AS $$
DECLARE
    v_count INTEGER := 0;
BEGIN
    -- Transaction volume
    INSERT INTO observability.business_metrics (
        metric_name, metric_value, aggregation_period
    )
    SELECT 
        'hourly_transaction_volume',
        COUNT(*),
        'HOURLY'
    FROM core.transaction_log
    WHERE committed_at > NOW() - INTERVAL '1 hour';
    
    v_count := v_count + 1;
    
    -- Active users
    INSERT INTO observability.business_metrics (
        metric_name, metric_value, aggregation_period
    )
    SELECT 
        'daily_active_users',
        COUNT(DISTINCT initiator_account_id),
        'DAILY'
    FROM core.transaction_log
    WHERE committed_at > NOW() - INTERVAL '1 day';
    
    v_count := v_count + 1;
    
    -- Transaction volume by application
    INSERT INTO observability.business_metrics (
        metric_name, application_id, metric_value, aggregation_period
    )
    SELECT 
        'hourly_volume_by_app',
        application_id,
        COUNT(*),
        'HOURLY'
    FROM core.transaction_log
    WHERE committed_at > NOW() - INTERVAL '1 hour'
    AND application_id IS NOT NULL
    GROUP BY application_id;
    
    v_count := v_count + 1;
    
    RETURN v_count;
END;
$$ LANGUAGE plpgsql;

-- =============================================================================
-- VIEWS FOR DASHBOARDS
-- =============================================================================

-- View: Real-time system metrics
CREATE OR REPLACE VIEW observability.v_system_metrics_realtime AS
SELECT 
    metric_name,
    metric_category,
    metric_value,
    metric_unit,
    labels,
    recorded_at,
    LAG(metric_value) OVER (PARTITION BY metric_name ORDER BY recorded_at) as previous_value,
    metric_value - LAG(metric_value) OVER (PARTITION BY metric_name ORDER BY recorded_at) as value_change
FROM observability.system_metrics
WHERE recorded_at > NOW() - INTERVAL '1 hour';

-- View: Alert summary
CREATE OR REPLACE VIEW observability.v_alert_summary AS
SELECT 
    a.alert_id,
    a.alert_state,
    a.severity,
    ar.rule_name,
    a.alert_summary,
    a.fired_at,
    a.resolved_at,
    EXTRACT(EPOCH FROM (COALESCE(a.resolved_at, NOW()) - a.fired_at))/60 as duration_minutes,
    a.acknowledged_by,
    a.labels
FROM observability.alerts a
JOIN observability.alert_rules ar ON a.rule_id = ar.rule_id
WHERE a.fired_at > NOW() - INTERVAL '7 days';

-- =============================================================================
-- COMMENTS
-- =============================================================================

COMMENT ON TABLE observability.system_metrics IS 'System-level metrics for monitoring (ISO 27001 A.12.4)';
COMMENT ON TABLE observability.traces IS 'Distributed tracing data for request correlation';
COMMENT ON TABLE observability.alerts IS 'Alert instances for incident management';
COMMENT ON FUNCTION observability.get_system_health IS 'Get real-time system health status for all components';

-- =============================================================================
-- END OF MIGRATION
-- =============================================================================

COMMIT;
