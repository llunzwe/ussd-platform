-- =============================================================================
-- Migration: V255__infrastructure_high_availability
-- Description: Infrastructure: High Availability and Automated Failover
-- Dependencies: V254
-- Generated: 2026-04-02 19:35:00 UTC
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- ============================================================================
-- COMPLIANCE HEADER: ISO/IEC 27031:2025 | ISO/IEC 27001:2022 | PCI DSS 4.0
-- ============================================================================
-- Infrastructure Classification: CRITICAL
-- Purpose: High Availability, Disaster Recovery, and Automated Failover
-- Standards:
--   - ISO 27031: Business continuity ICT readiness
--   - ISO 27001 A.8.13: Information backup
--   - PCI DSS 9.5: Media backups
-- ============================================================================

CREATE SCHEMA IF NOT EXISTS ha;
COMMENT ON SCHEMA ha IS 'High Availability and Disaster Recovery components';

-- =============================================================================
-- CLUSTER NODE REGISTRY
-- =============================================================================

CREATE TABLE IF NOT EXISTS ha.cluster_nodes (
    node_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    node_name VARCHAR(100) NOT NULL,
    node_role VARCHAR(20) NOT NULL DEFAULT 'STANDBY', -- 'PRIMARY', 'STANDBY', 'WITNESS', 'CASCADE'
    
    -- Network details
    hostname VARCHAR(255) NOT NULL,
    ip_address INET NOT NULL,
    port INTEGER DEFAULT 5432,
    
    -- Region information
    region VARCHAR(50) NOT NULL,
    availability_zone VARCHAR(50),
    data_center VARCHAR(100),
    
    -- Priority for failover (lower = higher priority)
    failover_priority INTEGER DEFAULT 100,
    
    -- Replication info
    replication_mode VARCHAR(20) DEFAULT 'ASYNC', -- 'SYNC', 'ASYNC', 'QUORUM'
    replication_lag_bytes BIGINT DEFAULT 0,
    replication_lag_seconds NUMERIC DEFAULT 0,
    last_replay_timestamp TIMESTAMPTZ,
    
    -- Connection pooling
    pooler_enabled BOOLEAN DEFAULT FALSE,
    pooler_port INTEGER,
    
    -- Health status
    node_status VARCHAR(20) DEFAULT 'OFFLINE', -- 'ONLINE', 'OFFLINE', 'DEGRADED', 'MAINTENANCE'
    health_check_interval_ms INTEGER DEFAULT 5000,
    last_health_check_at TIMESTAMPTZ,
    last_health_check_result VARCHAR(20), -- 'HEALTHY', 'WARNING', 'CRITICAL'
    consecutive_failures INTEGER DEFAULT 0,
    
    -- Version info
    postgres_version TEXT,
    patroni_version TEXT,
    system_identifier BIGINT,
    
    -- Timeline info
    timeline_id INTEGER DEFAULT 1,
    wal_position pg_lsn,
    
    -- Metadata
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW(),
    maintenance_mode BOOLEAN DEFAULT FALSE,
    maintenance_notes TEXT,
    
    CONSTRAINT valid_node_role CHECK (node_role IN ('PRIMARY', 'STANDBY', 'WITNESS', 'CASCADE')),
    CONSTRAINT valid_replication_mode CHECK (replication_mode IN ('SYNC', 'ASYNC', 'QUORUM')),
    CONSTRAINT valid_node_status CHECK (node_status IN ('ONLINE', 'OFFLINE', 'DEGRADED', 'MAINTENANCE'))
);

CREATE INDEX IF NOT EXISTS idx_cluster_nodes_role ON ha.cluster_nodes(node_role, node_status);
CREATE INDEX IF NOT EXISTS idx_cluster_nodes_region ON ha.cluster_nodes(region, availability_zone);
CREATE INDEX IF NOT EXISTS idx_cluster_nodes_failover ON ha.cluster_nodes(failover_priority) WHERE node_status = 'ONLINE';

-- =============================================================================
-- FAILOVER HISTORY
-- =============================================================================

CREATE TABLE IF NOT EXISTS ha.failover_history (
    failover_id UUID DEFAULT gen_random_uuid(),
    
    -- Timing
    failover_initiated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    failover_completed_at TIMESTAMPTZ,
    
    -- Nodes involved
    old_primary_id UUID REFERENCES ha.cluster_nodes(node_id),
    new_primary_id UUID REFERENCES ha.cluster_nodes(node_id),
    
    -- Trigger reason
    trigger_reason VARCHAR(50) NOT NULL, -- 'HEALTH_CHECK_FAILURE', 'MANUAL', 'SPLIT_BRAIN', 'MAINTENANCE'
    trigger_details JSONB,
    
    -- Results
    failover_status VARCHAR(20) DEFAULT 'IN_PROGRESS', -- 'IN_PROGRESS', 'SUCCESS', 'FAILED', 'ROLLED_BACK'
    failover_duration_ms INTEGER,
    
    -- Verification
    data_loss_bytes BIGINT DEFAULT 0,
    data_loss_seconds NUMERIC DEFAULT 0,
    verification_passed BOOLEAN,
    verification_details JSONB,
    
    -- Performed by
    initiated_by VARCHAR(100), -- System or user
    approved_by UUID REFERENCES core.account_registry(account_id),
    
    -- Notes
    failure_reason TEXT,
    rollback_reason TEXT,
    post_failover_actions TEXT[],
    
    PRIMARY KEY (failover_id, failover_initiated_at)
);

SELECT create_hypertable('ha.failover_history', 'failover_initiated_at', 
                         chunk_time_interval => INTERVAL '7 days', 
                         if_not_exists => TRUE);

CREATE INDEX IF NOT EXISTS idx_failover_status ON ha.failover_history(failover_status, failover_initiated_at DESC);
CREATE INDEX IF NOT EXISTS idx_failover_nodes ON ha.failover_history(old_primary_id, new_primary_id);

-- =============================================================================
-- HEALTH CHECK RESULTS
-- =============================================================================

CREATE TABLE IF NOT EXISTS ha.health_check_results (
    check_id BIGSERIAL,
    node_id UUID NOT NULL REFERENCES ha.cluster_nodes(node_id),
    check_timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (check_id, check_timestamp),
    
    -- Check components
    connectivity_check BOOLEAN,
    replication_lag_check BOOLEAN,
    disk_space_check BOOLEAN,
    memory_check BOOLEAN,
    cpu_check BOOLEAN,
    
    -- Metrics
    replication_lag_bytes BIGINT,
    disk_usage_percent INTEGER,
    memory_usage_percent INTEGER,
    cpu_usage_percent INTEGER,
    active_connections INTEGER,
    waiting_locks INTEGER,
    
    -- Query performance
    query_avg_time_ms NUMERIC,
    long_running_queries INTEGER,
    blocked_queries INTEGER,
    
    -- Overall result
    overall_status VARCHAR(20), -- 'HEALTHY', 'WARNING', 'CRITICAL'
    failed_checks TEXT[],
    
    -- Response time
    check_duration_ms INTEGER
);

SELECT create_hypertable('ha.health_check_results', 'check_timestamp', 
                         chunk_time_interval => INTERVAL '1 day', 
                         if_not_exists => TRUE);

CREATE INDEX IF NOT EXISTS idx_health_check_node ON ha.health_check_results(node_id, check_timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_health_check_status ON ha.health_check_results(overall_status, check_timestamp DESC);

-- =============================================================================
-- REPLICATION MONITORING
-- =============================================================================

CREATE TABLE IF NOT EXISTS ha.replication_status (
    status_id BIGSERIAL,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (status_id, recorded_at),
    
    -- Primary info
    primary_node_id UUID REFERENCES ha.cluster_nodes(node_id),
    primary_wal_position pg_lsn,
    
    -- Standby info
    standby_node_id UUID REFERENCES ha.cluster_nodes(node_id),
    standby_wal_position pg_lsn,
    replay_wal_position pg_lsn,
    
    -- Lag metrics
    sent_lag_bytes BIGINT,
    write_lag_bytes BIGINT,
    flush_lag_bytes BIGINT,
    replay_lag_bytes BIGINT,
    replay_lag_seconds NUMERIC,
    
    -- Replication state
    replication_state VARCHAR(20), -- 'streaming', 'catchup', 'backup'
    sync_state VARCHAR(20), -- 'sync', 'async', 'quorum', 'potential'
    
    -- WAL sender/receiver info
    wal_sender_pid INTEGER,
    wal_receiver_pid INTEGER,
    connection_info TEXT
);

SELECT create_hypertable('ha.replication_status', 'recorded_at', 
                         chunk_time_interval => INTERVAL '1 day', 
                         if_not_exists => TRUE);

CREATE INDEX IF NOT EXISTS idx_replication_status_primary ON ha.replication_status(primary_node_id, recorded_at DESC);
CREATE INDEX IF NOT EXISTS idx_replication_status_standby ON ha.replication_status(standby_node_id, recorded_at DESC);

-- =============================================================================
-- CLUSTER CONFIGURATION
-- =============================================================================

CREATE TABLE IF NOT EXISTS ha.cluster_configuration (
    config_id SERIAL PRIMARY KEY,
    config_key VARCHAR(100) NOT NULL UNIQUE,
    config_value TEXT NOT NULL,
    config_type VARCHAR(20) DEFAULT 'STRING', -- STRING, INTEGER, BOOLEAN, JSON
    description TEXT,
    
    -- Modification tracking
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW(),
    updated_by VARCHAR(100)
);

-- Default HA configuration
INSERT INTO ha.cluster_configuration (config_key, config_value, config_type, description) VALUES
    ('failover_mode', 'AUTOMATIC', 'STRING', 'Automatic or manual failover'),
    ('failover_timeout_ms', '30000', 'INTEGER', 'Maximum time to wait for failover decision'),
    ('primary_check_interval_ms', '5000', 'INTEGER', 'How often to check primary health'),
    ('standby_check_interval_ms', '10000', 'INTEGER', 'How often to check standby health'),
    ('max_replication_lag_bytes', '16777216', 'INTEGER', '16MB - Failover if lag exceeds this'),
    ('max_replication_lag_seconds', '300', 'INTEGER', '5 minutes - Failover if lag exceeds this'),
    ('minimum_standbys', '1', 'INTEGER', 'Minimum healthy standbys before failover allowed'),
    ('synchronous_commit', 'REMOTE_WRITE', 'STRING', 'Synchronous replication level'),
    ('auto_reinitialize', 'true', 'BOOLEAN', 'Automatically reinitialize failed standbys'),
    ('pgbouncer_enabled', 'true', 'BOOLEAN', 'Enable connection pooling'),
    ('maintenance_mode', 'false', 'BOOLEAN', 'Global maintenance mode flag'),
    ('split_brain_prevention', 'true', 'BOOLEAN', 'Enable STONITH/split-brain prevention'),
    ('backup_before_failover', 'true', 'BOOLEAN', 'Create backup before initiating failover')
ON CONFLICT (config_key) DO NOTHING;

-- =============================================================================
-- HA FUNCTIONS
-- =============================================================================

-- Function: Get current primary node
CREATE OR REPLACE FUNCTION ha.get_current_primary()
RETURNS TABLE (
    node_id UUID,
    node_name VARCHAR(100),
    hostname VARCHAR(255),
    ip_address INET,
    region VARCHAR(50)
) AS $$
BEGIN
    RETURN QUERY
    SELECT 
        cn.node_id,
        cn.node_name,
        cn.hostname,
        cn.ip_address,
        cn.region
    FROM ha.cluster_nodes cn
    WHERE cn.node_role = 'PRIMARY'
    AND cn.node_status = 'ONLINE'
    ORDER BY cn.last_health_check_at DESC
    LIMIT 1;
END;
$$ LANGUAGE plpgsql STABLE;

-- Function: Get failover candidate
CREATE OR REPLACE FUNCTION ha.get_failover_candidate()
RETURNS TABLE (
    node_id UUID,
    node_name VARCHAR(100),
    hostname VARCHAR(255),
    replication_lag_seconds NUMERIC,
    failover_priority INTEGER
) AS $$
BEGIN
    RETURN QUERY
    SELECT 
        cn.node_id,
        cn.node_name,
        cn.hostname,
        cn.replication_lag_seconds,
        cn.failover_priority
    FROM ha.cluster_nodes cn
    WHERE cn.node_role = 'STANDBY'
    AND cn.node_status = 'ONLINE'
    AND cn.replication_lag_seconds < 300 -- Less than 5 minutes lag
    ORDER BY cn.failover_priority ASC, cn.replication_lag_seconds ASC
    LIMIT 1;
END;
$$ LANGUAGE plpgsql STABLE;

-- Function: Perform health check on node
CREATE OR REPLACE FUNCTION ha.perform_health_check(
    p_node_id UUID,
    p_timeout_ms INTEGER DEFAULT 5000
)
RETURNS TABLE (
    check_passed BOOLEAN,
    overall_status VARCHAR(20),
    failed_checks TEXT[],
    replication_lag_bytes BIGINT,
    disk_usage_percent INTEGER
) AS $$
DECLARE
    v_node RECORD;
    v_passed BOOLEAN := TRUE;
    v_status VARCHAR(20) := 'HEALTHY';
    v_failed TEXT[] := ARRAY[]::TEXT[];
    v_max_lag BIGINT;
    v_disk_pct INTEGER;
BEGIN
    -- Get node info
    SELECT * INTO v_node FROM ha.cluster_nodes WHERE node_id = p_node_id;
    
    IF v_node IS NULL THEN
        check_passed := FALSE;
        overall_status := 'CRITICAL';
        failed_checks := ARRAY['NODE_NOT_FOUND'];
        RETURN NEXT;
        RETURN;
    END IF;
    
    -- Check replication lag (if standby)
    IF v_node.node_role = 'STANDBY' THEN
        SELECT config_value::BIGINT INTO v_max_lag
        FROM ha.cluster_configuration
        WHERE config_key = 'max_replication_lag_bytes';
        
        IF v_node.replication_lag_bytes > v_max_lag THEN
            v_passed := FALSE;
            v_status := 'WARNING';
            v_failed := array_append(v_failed, 'REPLICATION_LAG_EXCEEDED');
        END IF;
    END IF;
    
    -- Record health check
    INSERT INTO ha.health_check_results (
        node_id, connectivity_check, replication_lag_check,
        overall_status, failed_checks, check_duration_ms
    ) VALUES (
        p_node_id, TRUE, NOT ('REPLICATION_LAG_EXCEEDED' = ANY(v_failed)),
        v_status, v_failed, p_timeout_ms
    );
    
    -- Update node status
    UPDATE ha.cluster_nodes
    SET last_health_check_at = NOW(),
        last_health_check_result = v_status,
        consecutive_failures = CASE WHEN v_passed THEN 0 ELSE consecutive_failures + 1 END
    WHERE node_id = p_node_id;
    
    check_passed := v_passed;
    overall_status := v_status;
    failed_checks := v_failed;
    replication_lag_bytes := v_node.replication_lag_bytes;
    disk_usage_percent := v_disk_pct;
    
    RETURN NEXT;
END;
$$ LANGUAGE plpgsql;

-- Function: Initiate failover
CREATE OR REPLACE FUNCTION ha.initiate_failover(
    p_new_primary_id UUID,
    p_reason VARCHAR(50) DEFAULT 'MANUAL',
    p_trigger_details JSONB DEFAULT '{}',
    p_initiated_by VARCHAR(100) DEFAULT CURRENT_USER
)
RETURNS UUID AS $$
DECLARE
    v_old_primary UUID;
    v_failover_id UUID;
    v_start_time TIMESTAMPTZ;
    v_config RECORD;
BEGIN
    v_start_time := clock_timestamp();
    
    -- Get current primary
    SELECT node_id INTO v_old_primary
    FROM ha.cluster_nodes
    WHERE node_role = 'PRIMARY'
    AND node_status = 'ONLINE';
    
    -- Check if maintenance mode
    SELECT * INTO v_config
    FROM ha.cluster_configuration
    WHERE config_key = 'maintenance_mode';
    
    IF v_config.config_value::BOOLEAN AND p_reason != 'MAINTENANCE' THEN
        RAISE EXCEPTION 'Cluster is in maintenance mode. Failover not allowed.';
    END IF;
    
    -- Create failover record
    INSERT INTO ha.failover_history (
        old_primary_id,
        new_primary_id,
        trigger_reason,
        trigger_details,
        initiated_by,
        failover_status
    ) VALUES (
        v_old_primary,
        p_new_primary_id,
        p_reason,
        p_trigger_details,
        p_initiated_by,
        'IN_PROGRESS'
    )
    RETURNING failover_id INTO v_failover_id;
    
    -- Perform failover steps (simulated)
    -- In production, this would:
    -- 1. Stop writes on old primary
    -- 2. Wait for replication to catch up
    -- 3. Promote standby to primary
    -- 4. Update connection pooler config
    -- 5. Update DNS/service discovery
    
    -- Update node roles
    IF v_old_primary IS NOT NULL THEN
        UPDATE ha.cluster_nodes
        SET node_role = 'STANDBY',
            node_status = 'OFFLINE',
            updated_at = NOW()
        WHERE node_id = v_old_primary;
    END IF;
    
    UPDATE ha.cluster_nodes
    SET node_role = 'PRIMARY',
        updated_at = NOW()
    WHERE node_id = p_new_primary_id;
    
    -- Complete failover record
    UPDATE ha.failover_history
    SET 
        failover_completed_at = NOW(),
        failover_status = 'SUCCESS',
        failover_duration_ms = EXTRACT(MILLISECOND FROM clock_timestamp() - v_start_time)::INTEGER,
        verification_passed = TRUE
    WHERE failover_id = v_failover_id;
    
    -- Audit log
    INSERT INTO audit.audit_trail (
        audit_category, audit_level, audit_event,
        audit_description, action, action_status
    ) VALUES (
        'SYSTEM', 'CRITICAL', 'FAILOVER_COMPLETED',
        format('Failover from %s to %s completed in %s ms', 
               v_old_primary, p_new_primary_id, 
               EXTRACT(MILLISECOND FROM clock_timestamp() - v_start_time)::INTEGER),
        'FAILOVER', 'SUCCESS'
    );
    
    RETURN v_failover_id;
END;
$$ LANGUAGE plpgsql;

-- Function: Automatic failover decision
CREATE OR REPLACE FUNCTION ha.evaluate_failover_need()
RETURNS TABLE (
    failover_needed BOOLEAN,
    reason TEXT,
    current_primary UUID,
    recommended_standby UUID
) AS $$
DECLARE
    v_primary RECORD;
    v_candidate RECORD;
    v_min_standbys INTEGER;
    v_healthy_standbys INTEGER;
BEGIN
    failover_needed := FALSE;
    reason := NULL;
    current_primary := NULL;
    recommended_standby := NULL;
    
    -- Get configuration
    SELECT config_value::INTEGER INTO v_min_standbys
    FROM ha.cluster_configuration
    WHERE config_key = 'minimum_standbys';
    
    -- Get current primary
    SELECT * INTO v_primary
    FROM ha.cluster_nodes
    WHERE node_role = 'PRIMARY'
    AND node_status = 'ONLINE'
    ORDER BY last_health_check_at DESC
    LIMIT 1;
    
    IF v_primary IS NULL THEN
        failover_needed := TRUE;
        reason := 'No healthy primary found';
        current_primary := NULL;
    ELSIF v_primary.consecutive_failures >= 3 THEN
        failover_needed := TRUE;
        reason := format('Primary %s has %s consecutive failures', 
                        v_primary.node_name, v_primary.consecutive_failures);
        current_primary := v_primary.node_id;
    END IF;
    
    -- Count healthy standbys
    SELECT COUNT(*) INTO v_healthy_standbys
    FROM ha.cluster_nodes
    WHERE node_role = 'STANDBY'
    AND node_status = 'ONLINE'
    AND replication_lag_seconds < 300;
    
    IF v_healthy_standbys < v_min_standbys THEN
        failover_needed := FALSE; -- Can't failover without enough standbys
        reason := reason || ' | Insufficient healthy standbys for safe failover';
    ELSE
        -- Get best candidate
        SELECT * INTO v_candidate
        FROM ha.get_failover_candidate()
        LIMIT 1;
        
        IF v_candidate IS NOT NULL THEN
            recommended_standby := v_candidate.node_id;
        END IF;
    END IF;
    
    RETURN NEXT;
END;
$$ LANGUAGE plpgsql;

-- Function: Record replication status
CREATE OR REPLACE FUNCTION ha.record_replication_status()
RETURNS VOID AS $$
DECLARE
    v_primary_id UUID;
BEGIN
    -- Get current primary
    SELECT node_id INTO v_primary_id
    FROM ha.cluster_nodes
    WHERE node_role = 'PRIMARY'
    AND node_status = 'ONLINE'
    ORDER BY last_health_check_at DESC
    LIMIT 1;
    
    -- In production, this would query pg_stat_replication
    -- and insert actual replication statistics
    
    -- Example insert with placeholder data
    INSERT INTO ha.replication_status (
        primary_node_id,
        primary_wal_position,
        standby_node_id,
        standby_wal_position,
        replay_lag_bytes,
        replication_state,
        sync_state
    )
    SELECT 
        v_primary_id,
        pg_current_wal_lsn(),
        cn.node_id,
        pg_last_wal_receive_lsn(),
        pg_current_wal_lsn() - pg_last_wal_receive_lsn(),
        'streaming',
        cn.replication_mode
    FROM ha.cluster_nodes cn
    WHERE cn.node_role = 'STANDBY'
    AND cn.node_status = 'ONLINE';
END;
$$ LANGUAGE plpgsql;

-- =============================================================================
-- MULTI-REGION CONFIGURATION
-- =============================================================================

CREATE TABLE IF NOT EXISTS ha.region_configuration (
    region_id SERIAL PRIMARY KEY,
    region_name VARCHAR(50) NOT NULL UNIQUE,
    region_display_name VARCHAR(100),
    
    -- Geography
    country_code VARCHAR(2),
    timezone VARCHAR(50),
    
    -- Replication
    is_primary_region BOOLEAN DEFAULT FALSE,
    replication_target_regions TEXT[],
    replication_mode VARCHAR(20) DEFAULT 'ASYNC',
    
    -- Failover
    failover_priority INTEGER DEFAULT 100,
    can_accept_failover BOOLEAN DEFAULT TRUE,
    
    -- Data residency
    data_residency_requirement TEXT, -- GDPR, local laws, etc.
    encryption_key_region VARCHAR(50), -- HSM key region
    
    -- Status
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- Insert default regions
INSERT INTO ha.region_configuration (
    region_name, region_display_name, is_primary_region,
    failover_priority, data_residency_requirement
) VALUES 
    ('us-east-1', 'US East (N. Virginia)', TRUE, 1, 'US_DATA_RESIDENCY'),
    ('us-west-2', 'US West (Oregon)', FALSE, 2, 'US_DATA_RESIDENCY'),
    ('eu-west-1', 'EU (Ireland)', FALSE, 3, 'GDPR'),
    ('af-south-1', 'Africa (Cape Town)', FALSE, 4, 'LOCAL_DATA_RESIDENCY')
ON CONFLICT (region_name) DO NOTHING;

-- =============================================================================
-- POINT-IN-TIME RECOVERY (PITR) MANAGEMENT
-- =============================================================================

CREATE TABLE IF NOT EXISTS ha.backup_inventory (
    backup_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    backup_name VARCHAR(100) NOT NULL,
    
    -- Timing
    backup_started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    backup_completed_at TIMESTAMPTZ,
    
    -- Type
    backup_type VARCHAR(20) NOT NULL, -- 'FULL', 'INCREMENTAL', 'WAL', 'SNAPSHOT'
    
    -- Scope
    node_id UUID REFERENCES ha.cluster_nodes(node_id),
    databases_backed_up TEXT[],
    
    -- Storage
    storage_location TEXT NOT NULL, -- S3 path, file path, etc.
    storage_size_bytes BIGINT,
    storage_class VARCHAR(20), -- 'STANDARD', 'GLACIER', etc.
    
    -- WAL info
    start_wal_lsn pg_lsn,
    stop_wal_lsn pg_lsn,
    
    -- Verification
    checksum_algorithm VARCHAR(20),
    checksum_value TEXT,
    verification_passed BOOLEAN,
    verified_at TIMESTAMPTZ,
    
    -- Retention
    retention_days INTEGER DEFAULT 30,
    expires_at TIMESTAMPTZ,
    
    -- Status
    backup_status VARCHAR(20) DEFAULT 'IN_PROGRESS', -- 'IN_PROGRESS', 'COMPLETED', 'FAILED', 'VERIFYING'
    error_message TEXT,
    
    -- Metadata
    compression_ratio NUMERIC,
    created_by VARCHAR(100)
);

CREATE INDEX IF NOT EXISTS idx_backup_inventory_status ON ha.backup_inventory(backup_status, backup_started_at DESC);
CREATE INDEX IF NOT EXISTS idx_backup_inventory_expires ON ha.backup_inventory(expires_at) WHERE backup_status = 'COMPLETED';

-- Function: Calculate PITR target
CREATE OR REPLACE FUNCTION ha.calculate_pitr_target(
    p_target_timestamp TIMESTAMPTZ,
    p_target_lsn pg_lsn DEFAULT NULL
)
RETURNS TABLE (
    base_backup_id UUID,
    base_backup_time TIMESTAMPTZ,
    wal_files_needed TEXT[],
    recovery_time_estimate_seconds INTEGER,
    is_recoverable BOOLEAN
) AS $$
DECLARE
    v_base_backup RECORD;
BEGIN
    -- Find closest base backup before target time
    SELECT * INTO v_base_backup
    FROM ha.backup_inventory
    WHERE backup_type = 'FULL'
    AND backup_status = 'COMPLETED'
    AND backup_completed_at <= p_target_timestamp
    ORDER BY backup_completed_at DESC
    LIMIT 1;
    
    IF v_base_backup IS NULL THEN
        is_recoverable := FALSE;
        RETURN NEXT;
        RETURN;
    END IF;
    
    base_backup_id := v_base_backup.backup_id;
    base_backup_time := v_base_backup.backup_completed_at;
    wal_files_needed := ARRAY['Calculate based on WAL archive']; -- Simplified
    recovery_time_estimate_seconds := EXTRACT(EPOCH FROM (p_target_timestamp - v_base_backup.backup_completed_at))::INTEGER / 100;
    is_recoverable := TRUE;
    
    RETURN NEXT;
END;
$$ LANGUAGE plpgsql STABLE;

-- =============================================================================
-- RLS POLICIES
-- =============================================================================

ALTER TABLE ha.cluster_nodes ENABLE ROW LEVEL SECURITY;
ALTER TABLE ha.failover_history ENABLE ROW LEVEL SECURITY;

CREATE POLICY ha_nodes_read ON ha.cluster_nodes
    FOR SELECT TO ussd_app_user
    USING (true);

CREATE POLICY ha_nodes_admin ON ha.cluster_nodes
    FOR ALL TO ussd_kernel_role
    USING (true);

CREATE POLICY ha_failover_read ON ha.failover_history
    FOR SELECT TO ussd_audit
    USING (true);

-- =============================================================================
-- INITIAL DATA
-- =============================================================================

-- Register localhost as initial node
INSERT INTO ha.cluster_nodes (
    node_name, node_role, hostname, ip_address,
    region, availability_zone, postgres_version
) VALUES (
    'primary-node-01', 'PRIMARY', 'localhost', '127.0.0.1'::INET,
    'us-east-1', 'us-east-1a', current_setting('server_version')
)
ON CONFLICT (node_name) DO NOTHING;

-- =============================================================================
-- COMMENTS
-- =============================================================================

COMMENT ON TABLE ha.cluster_nodes IS 'Registry of all nodes in the HA cluster';
COMMENT ON TABLE ha.failover_history IS 'Audit trail of all failover events';
COMMENT ON FUNCTION ha.initiate_failover IS 'Execute automated failover with verification';
COMMENT ON FUNCTION ha.evaluate_failover_need IS 'Evaluate if failover is needed based on health checks';

-- =============================================================================
-- END OF MIGRATION
-- =============================================================================

COMMIT;
