-- =============================================================================
-- Migration: V267__business_continuity_monitoring
-- Description: Business Continuity Monitoring - RPO/RTO, Failover, Recovery
-- Compliance: ISO 27001 A.17.1, PCI DSS 9.5, SOX IT General Controls
-- Standards: NIST SP 800-34, ISO 22301
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = true;

BEGIN;

-- =============================================================================
-- SECTION 1: BUSINESS CONTINUITY SCHEMA
-- =============================================================================

CREATE SCHEMA IF NOT EXISTS business_continuity;
COMMENT ON SCHEMA business_continuity IS 'Business continuity, disaster recovery, and resilience monitoring';

-- =============================================================================
-- SECTION 2: RECOVERY OBJECTIVES CONFIGURATION
-- =============================================================================

CREATE TABLE IF NOT EXISTS business_continuity.recovery_objectives (
    objective_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    -- Scope
    system_name VARCHAR(100) NOT NULL,
    system_category VARCHAR(50), -- CRITICAL, HIGH, MEDIUM, LOW
    
    -- Recovery objectives
    rpo_minutes INTEGER NOT NULL, -- Recovery Point Objective
    rto_minutes INTEGER NOT NULL, -- Recovery Time Objective
    mtpd_minutes INTEGER, -- Maximum Tolerable Period of Disruption
    
    -- Measurement
    rpo_actual_avg INTEGER, -- Measured average RPO
    rto_actual_avg INTEGER, -- Measured average RTO
    
    -- Compliance tracking
    rpo_violations_30d INTEGER DEFAULT 0,
    rto_violations_30d INTEGER DEFAULT 0,
    
    -- Dependencies
    upstream_dependencies TEXT[],
    downstream_dependencies TEXT[],
    
    -- Contact info
    primary_contact_id UUID,
    secondary_contact_id UUID,
    escalation_contact_id UUID,
    
    -- Status
    is_active BOOLEAN DEFAULT TRUE,
    last_dr_test_date DATE,
    next_dr_test_date DATE,
    
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW(),
    
    UNIQUE(system_name)
);

INSERT INTO business_continuity.recovery_objectives (
    system_name, system_category, rpo_minutes, rto_minutes, mtpd_minutes
) VALUES 
    ('transaction_processing', 'CRITICAL', 1, 5, 15),
    ('account_registry', 'CRITICAL', 0, 2, 10),
    ('reporting_system', 'HIGH', 60, 30, 120),
    ('audit_logging', 'CRITICAL', 0, 10, 30),
    ('backup_system', 'HIGH', 5, 15, 60)
ON CONFLICT (system_name) DO NOTHING;

COMMENT ON TABLE business_continuity.recovery_objectives IS 
'Recovery Point Objective (RPO) and Recovery Time Objective (RTO) definitions';

-- =============================================================================
-- SECTION 3: REPLICATION STATUS TRACKING
-- =============================================================================

CREATE TABLE IF NOT EXISTS business_continuity.replication_status (
    status_id BIGSERIAL,
    PRIMARY KEY (status_id, recorded_at),
    
    -- Node identification
    node_id UUID NOT NULL,
    node_name VARCHAR(100) NOT NULL,
    node_role VARCHAR(50) NOT NULL, -- PRIMARY, SYNCHRONOUS_REPLICA, ASYNC_REPLICA, CASCADE_REPLICA
    region VARCHAR(50),
    availability_zone VARCHAR(50),
    
    -- Replication metrics
    last_wal_replay_time TIMESTAMPTZ,
    last_wal_receive_time TIMESTAMPTZ,
    replay_lag_seconds NUMERIC(10, 3),
    receive_lag_seconds NUMERIC(10, 3),
    
    -- WAL position
    sent_lsn VARCHAR(100),
    replay_lsn VARCHAR(100),
    flush_lsn VARCHAR(100),
    
    -- Lag in bytes
    replay_lag_bytes BIGINT,
    
    -- Connection status
    connected BOOLEAN DEFAULT TRUE,
    connection_error TEXT,
    last_heartbeat TIMESTAMPTZ DEFAULT NOW(),
    
    -- RPO calculation
    calculated_rpo_seconds NUMERIC(10, 3),
    rpo_compliance_status VARCHAR(20), -- COMPLIANT, WARNING, VIOLATION
    
    recorded_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_bc_repl_node ON business_continuity.replication_status(node_id, recorded_at DESC);
CREATE INDEX IF NOT EXISTS idx_bc_repl_status ON business_continuity.replication_status(rpo_compliance_status);

-- Convert to hypertable
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'timescaledb') THEN
        PERFORM create_hypertable(
            'business_continuity.replication_status',
            'recorded_at',
            chunk_time_interval => INTERVAL '1 day',
            if_not_exists => TRUE
        );
    END IF;
EXCEPTION WHEN OTHERS THEN
    RAISE NOTICE 'TimescaleDB hypertable creation skipped: %', SQLERRM;
END;
$$;

COMMENT ON TABLE business_continuity.replication_status IS 
'Replication lag and RPO compliance monitoring (time-series)';

-- =============================================================================
-- SECTION 4: FAILOVER EVENTS LOG
-- =============================================================================

CREATE TABLE IF NOT EXISTS business_continuity.failover_events (
    event_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    -- Event identification
    event_reference VARCHAR(100) UNIQUE NOT NULL,
    event_type VARCHAR(50) NOT NULL, -- PLANNED_SWITCHOVER, UNPLANNED_FAILOVER, TEST
    
    -- Timeline
    detected_at TIMESTAMPTZ NOT NULL,
    initiated_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    
    -- Nodes involved
    source_node_id UUID,
    source_node_name VARCHAR(100),
    target_node_id UUID,
    target_node_name VARCHAR(100),
    
    -- Trigger reason
    trigger_reason VARCHAR(100), -- PRIMARY_FAILURE, MAINTENANCE, TEST, MANUAL
    failure_details JSONB,
    
    -- Performance metrics
    detection_time_seconds NUMERIC(10, 3),
    failover_time_seconds NUMERIC(10, 3),
    total_downtime_seconds NUMERIC(10, 3),
    
    -- RTO compliance
    rto_target_seconds INTEGER,
    rto_achieved BOOLEAN,
    rto_violation_seconds NUMERIC(10, 3),
    
    -- Data loss
    estimated_data_loss_seconds NUMERIC(10, 3),
    estimated_data_loss_transactions INTEGER,
    
    -- Status
    event_status VARCHAR(50) DEFAULT 'IN_PROGRESS', -- DETECTED, IN_PROGRESS, COMPLETED, ROLLED_BACK, FAILED
    
    -- Verification
    post_failover_checks_passed BOOLEAN,
    verification_notes TEXT,
    
    -- Communication
    notifications_sent JSONB,
    incident_ticket_id VARCHAR(100),
    
    created_at TIMESTAMPTZ DEFAULT NOW(),
    created_by UUID
);

CREATE INDEX IF NOT EXISTS idx_bc_failover_status ON business_continuity.failover_events(event_status);
CREATE INDEX IF NOT EXISTS idx_bc_failover_timeline ON business_continuity.failover_events(detected_at DESC);

COMMENT ON TABLE business_continuity.failover_events IS 
'Log of all failover events with RTO compliance tracking';

-- =============================================================================
-- SECTION 5: BACKUP VERIFICATION
-- =============================================================================

CREATE TABLE IF NOT EXISTS business_continuity.backup_verification (
    verification_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    -- Backup details
    backup_type VARCHAR(50) NOT NULL, -- FULL, INCREMENTAL, WAL, CONFIG
    backup_location VARCHAR(200) NOT NULL,
    backup_size_bytes BIGINT,
    backup_checksum VARCHAR(64),
    
    -- Timing
    backup_started_at TIMESTAMPTZ,
    backup_completed_at TIMESTAMPTZ,
    backup_duration_seconds INTEGER,
    
    -- Verification
    verified_at TIMESTAMPTZ,
    verification_status VARCHAR(50), -- SUCCESS, FAILED, IN_PROGRESS
    verification_method VARCHAR(50), -- CHECKSUM, RESTORE_TEST, QUERY_TEST
    restore_test_location VARCHAR(200),
    
    -- Test queries executed
    test_queries_run INTEGER,
    test_queries_passed INTEGER,
    
    -- Issues
    verification_errors TEXT[],
    
    -- Retention
    retention_expires_at TIMESTAMPTZ,
    
    recorded_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_bc_backup_verification ON business_continuity.backup_verification(backup_type, verification_status);

COMMENT ON TABLE business_continuity.backup_verification IS 
'Backup verification and restore testing log';

-- =============================================================================
-- SECTION 6: RPO COMPLIANCE VIEW
-- =============================================================================

CREATE OR REPLACE VIEW business_continuity.v_rpo_compliance AS
WITH latest_metrics AS (
    SELECT DISTINCT ON (node_id)
        node_id,
        node_name,
        node_role,
        region,
        last_wal_replay_time,
        replay_lag_seconds,
        replay_lag_bytes,
        calculated_rpo_seconds,
        rpo_compliance_status,
        recorded_at
    FROM business_continuity.replication_status
    ORDER BY node_id, recorded_at DESC
),
objectives AS (
    SELECT 
        CASE 
            WHEN system_name = 'transaction_processing' THEN 1
            WHEN system_name = 'account_registry' THEN 0
            ELSE 5
        END as rpo_target_seconds
    FROM business_continuity.recovery_objectives
    WHERE system_name = 'transaction_processing'
)
SELECT 
    lm.node_id,
    lm.node_name,
    lm.node_role,
    lm.region,
    lm.last_wal_replay_time,
    NOW() - lm.last_wal_replay_time as actual_lag_interval,
    EXTRACT(EPOCH FROM (NOW() - lm.last_wal_replay_time))::NUMERIC(10, 3) as actual_lag_seconds,
    lm.replay_lag_bytes,
    lm.calculated_rpo_seconds,
    COALESCE(obj.rpo_target_seconds, 5) as rpo_target_seconds,
    lm.rpo_compliance_status,
    CASE 
        WHEN lm.calculated_rpo_seconds <= COALESCE(obj.rpo_target_seconds, 5) THEN 'COMPLIANT'
        WHEN lm.calculated_rpo_seconds <= COALESCE(obj.rpo_target_seconds, 5) * 2 THEN 'WARNING'
        ELSE 'VIOLATION'
    END as calculated_compliance,
    lm.recorded_at as last_check,
    -- Health score
    CASE 
        WHEN lm.calculated_rpo_seconds <= COALESCE(obj.rpo_target_seconds, 5) THEN 100
        WHEN lm.calculated_rpo_seconds <= COALESCE(obj.rpo_target_seconds, 5) * 1.5 THEN 75
        WHEN lm.calculated_rpo_seconds <= COALESCE(obj.rpo_target_seconds, 5) * 2 THEN 50
        ELSE 25
    END as rpo_health_score
FROM latest_metrics lm
CROSS JOIN objectives obj
WHERE lm.node_role IN ('SYNCHRONOUS_REPLICA', 'ASYNC_REPLICA')
ORDER BY lm.calculated_rpo_seconds DESC;

COMMENT ON VIEW business_continuity.v_rpo_compliance IS 
'Recovery Point Objective (RPO) compliance monitoring';

-- =============================================================================
-- SECTION 7: RTO READINESS VIEW
-- =============================================================================

CREATE OR REPLACE VIEW business_continuity.v_rto_readiness AS
WITH node_health AS (
    SELECT 
        cn.node_id,
        cn.node_name,
        cn.node_role,
        cn.hostname,
        cn.ip_address,
        cn.region,
        cn.node_status,
        cn.last_health_check_at,
        CASE 
            WHEN cn.node_status = 'ONLINE' 
                 AND cn.last_health_check_at > NOW() - INTERVAL '5 minutes' 
            THEN 'HEALTHY'
            WHEN cn.node_status = 'ONLINE' 
                 AND cn.last_health_check_at > NOW() - INTERVAL '15 minutes' 
            THEN 'DEGRADED'
            ELSE 'UNHEALTHY'
        END as health_status
    FROM ha.cluster_nodes cn
),
failover_estimate AS (
    SELECT 
        node_id,
        AVG(failover_time_seconds) as avg_failover_time,
        MAX(failover_time_seconds) as max_failover_time
    FROM business_continuity.failover_events
    WHERE event_status = 'COMPLETED'
    AND detected_at > NOW() - INTERVAL '90 days'
    GROUP BY node_id
)
SELECT 
    nh.node_id,
    nh.node_name,
    nh.node_role,
    nh.hostname,
    nh.region,
    nh.health_status,
    nh.last_health_check_at,
    -- RTO calculation
    CASE nh.node_role
        WHEN 'PRIMARY' THEN 'N/A - Active Primary'
        WHEN 'SYNCHRONOUS_REPLICA' THEN '< 30 seconds (synchronous)'
        WHEN 'ASYNC_REPLICA' THEN COALESCE(
            ROUND(fe.avg_failover_time::NUMERIC, 1)::TEXT || ' seconds (historical avg)',
            'Unknown - No recent failover data'
        )
        ELSE 'Not eligible for failover'
    END as estimated_failover_time,
    COALESCE(fe.avg_failover_time, 30) as estimated_failover_seconds,
    -- RTO targets
    CASE nh.node_role
        WHEN 'PRIMARY' THEN NULL
        ELSE 30  -- 30 second RTO target
    END as rto_target_seconds,
    -- Compliance
    CASE 
        WHEN nh.node_role = 'PRIMARY' THEN 'ACTIVE'
        WHEN nh.health_status != 'HEALTHY' THEN 'NOT_READY'
        WHEN COALESCE(fe.avg_failover_time, 30) <= 30 THEN 'RTO_COMPLIANT'
        WHEN COALESCE(fe.avg_failover_time, 30) <= 60 THEN 'RTO_AT_RISK'
        ELSE 'RTO_VIOLATION_RISK'
    END as rto_readiness_status,
    -- Health score
    CASE 
        WHEN nh.node_role = 'PRIMARY' THEN NULL
        WHEN nh.health_status != 'HEALTHY' THEN 0
        WHEN COALESCE(fe.avg_failover_time, 30) <= 15 THEN 100
        WHEN COALESCE(fe.avg_failover_time, 30) <= 30 THEN 90
        WHEN COALESCE(fe.avg_failover_time, 30) <= 45 THEN 75
        WHEN COALESCE(fe.avg_failover_time, 30) <= 60 THEN 60
        ELSE 40
    END as rto_health_score
FROM node_health nh
LEFT JOIN failover_estimate fe ON nh.node_id = fe.node_id
ORDER BY 
    CASE nh.node_role
        WHEN 'PRIMARY' THEN 1
        WHEN 'SYNCHRONOUS_REPLICA' THEN 2
        WHEN 'ASYNC_REPLICA' THEN 3
        ELSE 4
    END,
    nh.node_name;

COMMENT ON VIEW business_continuity.v_rto_readiness IS 
'Recovery Time Objective (RTO) readiness assessment for all cluster nodes';

-- =============================================================================
-- SECTION 8: ESTIMATE FAILOVER TIME FUNCTION
-- =============================================================================

CREATE OR REPLACE FUNCTION business_continuity.estimate_failover_time(
    p_node_id UUID,
    p_include_sync_overhead BOOLEAN DEFAULT TRUE
)
RETURNS NUMERIC(10, 3)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = business_continuity, pg_temp
AS $$
DECLARE
    v_avg_time NUMERIC(10, 3);
    v_sync_overhead NUMERIC(10, 3);
BEGIN
    -- Get historical average failover time for this node
    SELECT AVG(failover_time_seconds)
    INTO v_avg_time
    FROM business_continuity.failover_events
    WHERE target_node_id = p_node_id
    AND event_status = 'COMPLETED'
    AND detected_at > NOW() - INTERVAL '90 days';
    
    -- If no history, use role-based estimate
    IF v_avg_time IS NULL THEN
        SELECT CASE node_role
            WHEN 'SYNCHRONOUS_REPLICA' THEN 5
            WHEN 'ASYNC_REPLICA' THEN 15
            ELSE 30
        END INTO v_avg_time
        FROM ha.cluster_nodes
        WHERE node_id = p_node_id;
    END IF;
    
    -- Add synchronization overhead if requested
    IF p_include_sync_overhead THEN
        SELECT COALESCE(AVG(replay_lag_seconds), 0) / 2
        INTO v_sync_overhead
        FROM business_continuity.replication_status
        WHERE node_id = p_node_id
        AND recorded_at > NOW() - INTERVAL '1 hour';
        
        v_avg_time := v_avg_time + v_sync_overhead;
    END IF;
    
    RETURN COALESCE(v_avg_time, 30);
END;
$$;

COMMENT ON FUNCTION business_continuity.estimate_failover_time IS 
'Estimates failover time for a specific node based on historical data';

-- =============================================================================
-- SECTION 9: BACKUP COMPLIANCE VIEW
-- =============================================================================

CREATE OR REPLACE VIEW business_continuity.v_backup_compliance AS
WITH latest_backups AS (
    SELECT DISTINCT ON (backup_type)
        backup_type,
        backup_location,
        backup_size_bytes,
        backup_completed_at,
        verified_at,
        verification_status,
        retention_expires_at
    FROM business_continuity.backup_verification
    ORDER BY backup_type, backup_completed_at DESC
)
SELECT 
    lb.backup_type,
    lb.backup_location,
    pg_size_pretty(lb.backup_size_bytes) as backup_size,
    lb.backup_completed_at as last_backup,
    EXTRACT(EPOCH FROM (NOW() - lb.backup_completed_at))/3600 as hours_since_backup,
    lb.verified_at as last_verified,
    lb.verification_status,
    lb.retention_expires_at,
    -- Compliance status
    CASE 
        WHEN lb.backup_type = 'FULL' AND lb.backup_completed_at < NOW() - INTERVAL '24 hours' THEN 'BACKUP_OVERDUE'
        WHEN lb.backup_type = 'WAL' AND lb.backup_completed_at < NOW() - INTERVAL '1 hour' THEN 'BACKUP_OVERDUE'
        WHEN lb.verification_status != 'SUCCESS' THEN 'VERIFICATION_FAILED'
        WHEN lb.retention_expires_at < NOW() + INTERVAL '7 days' THEN 'RETENTION_WARNING'
        ELSE 'COMPLIANT'
    END as compliance_status,
    -- Recovery capability
    CASE lb.backup_type
        WHEN 'FULL' THEN 'Can restore to: ' || lb.backup_completed_at::TEXT
        WHEN 'WAL' THEN 'PITR available to: ' || NOW()::TEXT
        ELSE 'N/A'
    END as recovery_capability
FROM latest_backups lb
ORDER BY 
    CASE lb.backup_type
        WHEN 'FULL' THEN 1
        WHEN 'WAL' THEN 2
        ELSE 3
    END;

COMMENT ON VIEW business_continuity.v_backup_compliance IS 
'Backup compliance and verification status';

-- =============================================================================
-- SECTION 10: DR READINESS DASHBOARD
-- =============================================================================

CREATE OR REPLACE VIEW business_continuity.v_dr_readiness_dashboard AS
SELECT 
    'RPO' as metric_category,
    'Recovery Point Objective' as metric_name,
    (SELECT COUNT(*) FROM business_continuity.v_rpo_compliance WHERE calculated_compliance = 'COMPLIANT')::TEXT || 
        '/' || 
        (SELECT COUNT(*) FROM business_continuity.v_rpo_compliance)::TEXT as current_status,
    (SELECT AVG(rpo_health_score)::INTEGER FROM business_continuity.v_rpo_compliance) as health_score,
    CASE 
        WHEN EXISTS (SELECT 1 FROM business_continuity.v_rpo_compliance WHERE calculated_compliance = 'VIOLATION')
        THEN 'CRITICAL'
        WHEN EXISTS (SELECT 1 FROM business_continuity.v_rpo_compliance WHERE calculated_compliance = 'WARNING')
        THEN 'WARNING'
        ELSE 'HEALTHY'
    END as overall_status

UNION ALL

SELECT 
    'RTO' as metric_category,
    'Recovery Time Objective' as metric_name,
    (SELECT COUNT(*) FROM business_continuity.v_rto_readiness WHERE rto_readiness_status = 'RTO_COMPLIANT')::TEXT ||
        ' nodes ready'
        as current_status,
    (SELECT AVG(rto_health_score)::INTEGER FROM business_continuity.v_rto_readiness WHERE rto_health_score IS NOT NULL) as health_score,
    CASE 
        WHEN EXISTS (SELECT 1 FROM business_continuity.v_rto_readiness WHERE rto_readiness_status = 'NOT_READY')
        THEN 'CRITICAL'
        WHEN EXISTS (SELECT 1 FROM business_continuity.v_rto_readiness WHERE rto_readiness_status = 'RTO_AT_RISK')
        THEN 'WARNING'
        ELSE 'HEALTHY'
    END as overall_status

UNION ALL

SELECT 
    'BACKUP' as metric_category,
    'Backup Compliance' as metric_name,
    (SELECT COUNT(*) FROM business_continuity.v_backup_compliance WHERE compliance_status = 'COMPLIANT')::TEXT ||
        '/' ||
        (SELECT COUNT(*) FROM business_continuity.v_backup_compliance)::TEXT ||
        ' backup types compliant'
        as current_status,
    (SELECT (COUNT(*) FILTER (WHERE compliance_status = 'COMPLIANT') * 100 / NULLIF(COUNT(*), 0))::INTEGER 
     FROM business_continuity.v_backup_compliance) as health_score,
    CASE 
        WHEN EXISTS (SELECT 1 FROM business_continuity.v_backup_compliance WHERE compliance_status = 'BACKUP_OVERDUE')
        THEN 'CRITICAL'
        WHEN EXISTS (SELECT 1 FROM business_continuity.v_backup_compliance WHERE compliance_status IN ('VERIFICATION_FAILED', 'RETENTION_WARNING'))
        THEN 'WARNING'
        ELSE 'HEALTHY'
    END as overall_status

UNION ALL

SELECT 
    'REPLICATION' as metric_category,
    'Replication Health' as metric_name,
    (SELECT COUNT(*) FROM ha.cluster_nodes WHERE node_status = 'ONLINE')::TEXT ||
        ' nodes online'
        as current_status,
    (SELECT (COUNT(*) FILTER (WHERE node_status = 'ONLINE') * 100 / NULLIF(COUNT(*), 0))::INTEGER
     FROM ha.cluster_nodes) as health_score,
    CASE 
        WHEN (SELECT COUNT(*) FROM ha.cluster_nodes WHERE node_status != 'ONLINE') > 1
        THEN 'CRITICAL'
        WHEN (SELECT COUNT(*) FROM ha.cluster_nodes WHERE node_status != 'ONLINE') = 1
        THEN 'WARNING'
        ELSE 'HEALTHY'
    END as overall_status;

COMMENT ON VIEW business_continuity.v_dr_readiness_dashboard IS 
'Disaster Recovery readiness dashboard with overall health scores';

-- =============================================================================
-- SECTION 11: RECORD REPLICATION METRICS FUNCTION
-- =============================================================================

CREATE OR REPLACE FUNCTION business_continuity.record_replication_metrics(
    p_node_id UUID,
    p_replay_lag_seconds NUMERIC,
    p_replay_lag_bytes BIGINT
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = business_continuity, pg_temp
AS $$
DECLARE
    v_status_id BIGINT;
    v_rpo_target NUMERIC;
    v_compliance_status VARCHAR(20);
BEGIN
    -- Get RPO target for the system
    SELECT rpo_minutes * 60 INTO v_rpo_target
    FROM business_continuity.recovery_objectives
    WHERE system_name = 'transaction_processing';
    
    v_rpo_target := COALESCE(v_rpo_target, 5); -- Default 5 seconds
    
    -- Determine compliance status
    v_compliance_status := CASE 
        WHEN p_replay_lag_seconds <= v_rpo_target THEN 'COMPLIANT'
        WHEN p_replay_lag_seconds <= v_rpo_target * 2 THEN 'WARNING'
        ELSE 'VIOLATION'
    END;
    
    INSERT INTO business_continuity.replication_status (
        node_id,
        node_name,
        node_role,
        replay_lag_seconds,
        replay_lag_bytes,
        calculated_rpo_seconds,
        rpo_compliance_status,
        last_wal_replay_time,
        recorded_at
    )
    SELECT 
        p_node_id,
        node_name,
        node_role,
        p_replay_lag_seconds,
        p_replay_lag_bytes,
        p_replay_lag_seconds,
        v_compliance_status,
        NOW() - (p_replay_lag_seconds || ' seconds')::INTERVAL,
        NOW()
    FROM ha.cluster_nodes
    WHERE node_id = p_node_id
    RETURNING status_id INTO v_status_id;
    
    RETURN v_status_id;
END;
$$;

COMMENT ON FUNCTION business_continuity.record_replication_metrics IS 
'Records replication lag metrics for RPO compliance tracking';

-- =============================================================================
-- SECTION 12: GRANTS
-- =============================================================================

GRANT USAGE ON SCHEMA business_continuity TO ussd_audit;
GRANT SELECT ON business_continuity.recovery_objectives TO ussd_audit;
GRANT SELECT ON business_continuity.failover_events TO ussd_audit;
GRANT SELECT ON business_continuity.backup_verification TO ussd_audit;
GRANT SELECT ON business_continuity.v_rpo_compliance TO ussd_audit;
GRANT SELECT ON business_continuity.v_rto_readiness TO ussd_audit;
GRANT SELECT ON business_continuity.v_backup_compliance TO ussd_audit;
GRANT SELECT ON business_continuity.v_dr_readiness_dashboard TO ussd_audit;
GRANT EXECUTE ON FUNCTION business_continuity.estimate_failover_time TO ussd_audit;
GRANT EXECUTE ON FUNCTION business_continuity.record_replication_metrics TO ussd_app_user;

COMMIT;

-- Verification
DO $$
BEGIN
    RAISE NOTICE '============================================';
    RAISE NOTICE 'Business Continuity Monitoring Complete';
    RAISE NOTICE '============================================';
    RAISE NOTICE 'Tables created:';
    RAISE NOTICE '  - recovery_objectives';
    RAISE NOTICE '  - replication_status';
    RAISE NOTICE '  - failover_events';
    RAISE NOTICE '  - backup_verification';
    RAISE NOTICE 'Views created:';
    RAISE NOTICE '  - v_rpo_compliance';
    RAISE NOTICE '  - v_rto_readiness';
    RAISE NOTICE '  - v_backup_compliance';
    RAISE NOTICE '  - v_dr_readiness_dashboard';
    RAISE NOTICE 'Functions created:';
    RAISE NOTICE '  - estimate_failover_time';
    RAISE NOTICE '  - record_replication_metrics';
    RAISE NOTICE '============================================';
END;
$$;
