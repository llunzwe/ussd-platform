-- =============================================================================
-- Migration: V217__tiger_free_advanced_features
-- Description: tiger_free: advanced_features
-- Dependencies: V216
-- Generated: 2026-04-02 16:56:49 UTC
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- ============================================================================
-- TIMESCALEDB FREE EDITION - ADVANCED FEATURES
-- USSD Immutable Ledger v1.0 - Enterprise Grade
-- ============================================================================
-- License: Apache 2.0 (TimescaleDB Community Edition - FREE)
-- Purpose: Advanced optimizations using FREE TimescaleDB features only
-- Version: TimescaleDB 2.11+
-- ============================================================================
-- Features:
--   - SkipScan optimization (FREE)
--   - Chunk reordering (FREE)
--   - Retention policies (FREE)
--   - BRIN indexes (PostgreSQL FREE)
--   - Advanced monitoring views (FREE)
-- ============================================================================

-- =============================================================================
-- SKIPSCAN OPTIMIZATION (FREE in TimescaleDB 2.2+)
-- =============================================================================

-- SkipScan accelerates DISTINCT queries by intelligently skipping duplicates
-- This is ideal for getting unique accounts, devices from large datasets

-- Create optimal index for SkipScan
CREATE INDEX IF NOT EXISTS idx_transaction_log_skipscan 
ON core.transaction_log (initiator_account_id, committed_at DESC);

-- Function to get unique active accounts efficiently using SkipScan
CREATE OR REPLACE FUNCTION core.get_unique_active_accounts_free(
    p_start_time TIMESTAMPTZ,
    p_end_time TIMESTAMPTZ,
    p_limit INTEGER DEFAULT 1000
) RETURNS TABLE (
    account_id BIGINT,
    last_activity TIMESTAMPTZ
) AS $$
BEGIN
    -- SkipScan optimization is automatically applied by TimescaleDB
    -- when using DISTINCT ON with appropriate indexes
    RETURN QUERY
    SELECT DISTINCT ON (initiator_account_id)
        initiator_account_id AS account_id,
        committed_at AS last_activity
    FROM core.transaction_log
    WHERE committed_at BETWEEN p_start_time AND p_end_time
      AND status = 'committed'
    ORDER BY initiator_account_id, committed_at DESC
    LIMIT p_limit;
END;
$$ LANGUAGE plpgsql STABLE;

COMMENT ON FUNCTION core.get_unique_active_accounts_free() IS 
    'Get unique active accounts using FREE SkipScan optimization';

-- Get unique applications with transactions
CREATE OR REPLACE FUNCTION core.get_unique_applications_free(
    p_start_time TIMESTAMPTZ
) RETURNS TABLE (
    application_id INTEGER,
    first_seen TIMESTAMPTZ,
    last_seen TIMESTAMPTZ,
    tx_count BIGINT
) AS $$
BEGIN
    RETURN QUERY
    SELECT DISTINCT ON (t.application_id)
        t.application_id,
        first(t.committed_at, t.committed_at) AS first_seen,
        last(t.committed_at, t.committed_at) AS last_seen,
        COUNT(*) OVER (PARTITION BY t.application_id) AS tx_count
    FROM core.transaction_log t
    WHERE t.committed_at >= p_start_time
      AND t.status = 'committed'
    ORDER BY t.application_id, t.committed_at DESC;
END;
$$ LANGUAGE plpgsql STABLE;

COMMENT ON FUNCTION core.get_unique_applications_free() IS 
    'Get unique applications using FREE SkipScan and window functions';

-- =============================================================================
-- BRIN INDEXES FOR TIME-SERIES (PostgreSQL FREE)
-- =============================================================================

-- BRIN (Block Range Index) is perfect for time-series data
-- Very small index size, excellent for time-range queries

-- BRIN index for time-range scans on transaction log
CREATE INDEX IF NOT EXISTS idx_transaction_log_time_brin 
ON core.transaction_log USING BRIN (committed_at)
WITH (pages_per_range = 128);

COMMENT ON INDEX idx_transaction_log_time_brin IS 
    'BRIN index for efficient time-range queries (FREE PostgreSQL feature)';

-- BRIN index for audit trail
CREATE INDEX IF NOT EXISTS idx_audit_trail_time_brin 
ON core.audit_trail USING BRIN (created_at)
WITH (pages_per_range = 128);

-- BRIN index for session history
CREATE INDEX IF NOT EXISTS idx_session_history_time_brin 
ON ussd.session_history USING BRIN (created_at)
WITH (pages_per_range = 128);

-- =============================================================================
-- CHUNK REORDERING FOR OPTIMIZATION (FREE)
-- =============================================================================

-- Reorder chunks to improve compression and query performance
CREATE OR REPLACE PROCEDURE core.reorder_all_chunks_job()
AS $$
DECLARE
    v_chunk RECORD;
BEGIN
    -- Reorder chunks based on segmentby columns for better compression
    FOR v_chunk IN 
        SELECT chunk_schema, chunk_name, hypertable_name
        FROM timescaledb_information.chunks
        WHERE is_compressed = false
          AND range_end < NOW() - INTERVAL '7 days'
        ORDER BY range_end DESC
        LIMIT 5
    LOOP
        BEGIN
            -- Reorder by the main time column
            EXECUTE format(
                'CLUSTER %I.%I USING %I',
                v_chunk.chunk_schema, 
                v_chunk.chunk_name,
                'idx_' || v_chunk.hypertable_name || '_committed_at'
            );
            
            RAISE NOTICE 'Reordered chunk: %.%', 
                v_chunk.chunk_schema, v_chunk.chunk_name;
        EXCEPTION WHEN OTHERS THEN
            RAISE WARNING 'Failed to reorder chunk %.%: %',
                v_chunk.chunk_schema, v_chunk.chunk_name, SQLERRM;
        END;
    END LOOP;
END;
$$ LANGUAGE plpgsql;

-- Schedule weekly reordering
SELECT add_job('core.reorder_all_chunks_job', '1 week');

COMMENT ON PROCEDURE core.reorder_all_chunks_job() IS 
    'Reorder chunks for better compression using FREE feature';

-- =============================================================================
-- RETENTION POLICIES (FREE)
-- =============================================================================

-- Core transaction data - 7 year retention (regulatory requirement)
SELECT add_retention_policy('core.transaction_log', drop_after => INTERVAL '7 years');

-- Audit trail - 10 year retention
SELECT add_retention_policy('core.audit_trail', drop_after => INTERVAL '10 years');

-- Movement postings - 10 year retention
SELECT add_retention_policy('core.movement_postings', drop_after => INTERVAL '10 years');

-- Verification results - 90 days
SELECT add_retention_policy('core.verification_results', drop_after => INTERVAL '90 days');

-- PCI audit events - 10 year retention
SELECT add_retention_policy('compliance.pci_audit_events', drop_after => INTERVAL '10 years');

-- AML alerts - 10 year retention
SELECT add_retention_policy('compliance.aml_alerts', drop_after => INTERVAL '10 years');

-- Session data - shorter retention
SELECT add_retention_policy('ussd.session_history', drop_after => INTERVAL '2 years');
SELECT add_retention_policy('ussd.session_events', drop_after => INTERVAL '1 year');

-- Fingerprint data - 2 years
SELECT add_retention_policy('ussd.fingerprint_events', drop_after => INTERVAL '2 years');

-- Route access logs - 1 year
SELECT add_retention_policy('ussd.route_access_logs', drop_after => INTERVAL '1 year');

-- App data
SELECT add_retention_policy('app.inference_log', drop_after => INTERVAL '1 year');
SELECT add_retention_policy('app.feature_flag_evaluations', drop_after => INTERVAL '90 days');
SELECT add_retention_policy('app.matching_results', drop_after => INTERVAL '1 year');

-- Operational data
SELECT add_retention_policy('operational.notification_queue', drop_after => INTERVAL '30 days');
SELECT add_retention_policy('operational.notification_delivery_log', drop_after => INTERVAL '1 year');
SELECT add_retention_policy('operational.rate_limit_violations', drop_after => INTERVAL '3 years');

-- =============================================================================
-- RETENTION MONITORING (FREE)
-- =============================================================================

CREATE OR REPLACE VIEW monitoring.retention_policy_status_free AS
SELECT 
    h.hypertable_name,
    MIN(c.range_start) AS oldest_data,
    MAX(c.range_end) AS newest_data,
    j.config->>'drop_after' AS retention_period,
    CASE 
        WHEN MIN(c.range_start) < NOW() - (j.config->>'drop_after')::INTERVAL
        THEN 'VIOLATION: Data exceeds retention'
        ELSE 'COMPLIANT'
    END AS compliance_status,
    COUNT(c.chunk_name) AS total_chunks,
    pg_size_pretty(SUM(c.before_compression_total_bytes)) AS total_size
FROM timescaledb_information.hypertables h
JOIN timescaledb_information.chunks c ON c.hypertable_name = h.hypertable_name
LEFT JOIN timescaledb_information.jobs j ON j.hypertable_name = h.hypertable_name 
    AND j.proc_name = 'policy_retention'
GROUP BY h.hypertable_name, j.config->>'drop_after'
ORDER BY h.hypertable_name;

COMMENT ON VIEW monitoring.retention_policy_status_free IS 
    'Monitor retention policy compliance using FREE system views';

-- =============================================================================
-- ADVANCED MONITORING VIEWS (FREE)
-- =============================================================================

-- Chunk health monitoring
CREATE OR REPLACE VIEW monitoring.chunk_health_free AS
SELECT 
    c.hypertable_name,
    c.chunk_name,
    c.range_start,
    c.range_end,
    c.is_compressed,
    c.before_compression_total_bytes AS uncompressed_bytes,
    c.after_compression_total_bytes AS compressed_bytes,
    CASE 
        WHEN c.is_compressed AND c.after_compression_total_bytes > 0
        THEN ROUND(c.before_compression_total_bytes::NUMERIC / c.after_compression_total_bytes, 2)
        ELSE NULL
    END AS compression_ratio,
    NOW() - c.range_end AS age,
    CASE 
        WHEN c.range_end < NOW() - INTERVAL '1 year' THEN 'COLD'
        WHEN c.range_end < NOW() - INTERVAL '30 days' THEN 'WARM'
        ELSE 'HOT'
    END AS data_temperature
FROM timescaledb_information.chunks c
ORDER BY c.range_end DESC;

COMMENT ON VIEW monitoring.chunk_health_free IS 
    'Monitor chunk health and compression status (FREE)';

-- Hypertable statistics
CREATE OR REPLACE VIEW monitoring.hypertable_stats_free AS
SELECT 
    h.hypertable_name,
    h.number_partitions AS num_partitions,
    h.compression_enabled,
    COUNT(c.chunk_name) AS total_chunks,
    COUNT(CASE WHEN c.is_compressed THEN 1 END) AS compressed_chunks,
    pg_size_pretty(SUM(c.before_compression_total_bytes)) AS total_uncompressed,
    pg_size_pretty(SUM(c.after_compression_total_bytes)) AS total_compressed,
    pg_size_pretty(SUM(c.before_compression_total_bytes) - SUM(c.after_compression_total_bytes)) AS space_saved
FROM timescaledb_information.hypertables h
LEFT JOIN timescaledb_information.chunks c ON c.hypertable_name = h.hypertable_name
GROUP BY h.hypertable_name, h.number_partitions, h.compression_enabled
ORDER BY h.hypertable_name;

COMMENT ON VIEW monitoring.hypertable_stats_free IS 
    'Hypertable statistics overview (FREE)';

-- =============================================================================
-- QUERY PERFORMANCE MONITORING (FREE using pg_stat_statements)
-- =============================================================================

-- View for slow queries (requires pg_stat_statements extension)
CREATE OR REPLACE VIEW monitoring.slow_queries_free AS
SELECT 
    queryid,
    query,
    calls,
    total_exec_time,
    mean_exec_time,
    max_exec_time,
    rows,
    shared_blks_hit,
    shared_blks_read
FROM pg_stat_statements
WHERE query LIKE '%transaction_log%'
   OR query LIKE '%audit_trail%'
   OR query LIKE '%session_history%'
ORDER BY mean_exec_time DESC
LIMIT 20;

COMMENT ON VIEW monitoring.slow_queries_free IS 
    'Monitor slow queries (requires pg_stat_statements extension, FREE)';

-- =============================================================================
-- TABLE SIZE MONITORING (FREE)
-- =============================================================================

CREATE OR REPLACE VIEW monitoring.table_sizes_free AS
SELECT 
    schemaname,
    relname AS table_name,
    pg_size_pretty(pg_total_relation_size(relid)) AS total_size,
    pg_size_pretty(pg_relation_size(relid)) AS table_size,
    pg_size_pretty(pg_indexes_size(relid)) AS indexes_size,
    pg_size_pretty(pg_total_relation_size(relid) - pg_relation_size(relid)) AS toast_size,
    n_live_tup AS live_tuples,
    n_dead_tup AS dead_tuples,
    CASE 
        WHEN n_live_tup > 0 THEN ROUND(100.0 * n_dead_tup / (n_live_tup + n_dead_tup), 2)
        ELSE 0 
    END AS dead_tuple_ratio
FROM pg_stat_user_tables
WHERE schemaname IN ('core', 'compliance', 'security', 'ussd', 'app', 'operational')
ORDER BY pg_total_relation_size(relid) DESC;

COMMENT ON VIEW monitoring.table_sizes_free IS 
    'Table size monitoring using FREE PostgreSQL statistics';

-- =============================================================================
-- INDEX USAGE MONITORING (FREE)
-- =============================================================================

CREATE OR REPLACE VIEW monitoring.index_usage_free AS
SELECT 
    schemaname,
    relname AS table_name,
    indexrelname AS index_name,
    idx_scan AS index_scans,
    idx_tup_read AS tuples_read,
    idx_tup_fetch AS tuples_fetched,
    pg_size_pretty(pg_relation_size(indexrelid)) AS index_size,
    CASE 
        WHEN idx_scan > 0 THEN 'USED'
        ELSE 'UNUSED'
    END AS usage_status
FROM pg_stat_user_indexes
WHERE schemaname IN ('core', 'compliance', 'security', 'ussd', 'app', 'operational')
ORDER BY idx_scan DESC;

COMMENT ON VIEW monitoring.index_usage_free IS 
    'Index usage monitoring using FREE PostgreSQL statistics';

-- =============================================================================
-- CONNECTION MONITORING (FREE)
-- =============================================================================

CREATE OR REPLACE VIEW monitoring.connection_stats_free AS
SELECT 
    datname AS database,
    usename AS username,
    application_name,
    client_addr,
    state,
    COUNT(*) AS connection_count,
    MAX(EXTRACT(EPOCH FROM (NOW() - backend_start)))::INTEGER AS oldest_connection_sec,
    MAX(EXTRACT(EPOCH FROM (NOW() - state_change)))::INTEGER AS longest_state_sec
FROM pg_stat_activity
WHERE datname = current_database()
GROUP BY datname, usename, application_name, client_addr, state
ORDER BY connection_count DESC;

COMMENT ON VIEW monitoring.connection_stats_free IS 
    'Connection monitoring using FREE pg_stat_activity';

-- =============================================================================
-- LOCK MONITORING (FREE)
-- =============================================================================

CREATE OR REPLACE VIEW monitoring.lock_stats_free AS
SELECT 
    l.locktype,
    l.relation::regclass AS table_name,
    l.mode,
    l.granted,
    a.usename,
    a.application_name,
    a.client_addr,
    a.state,
    a.query,
    EXTRACT(EPOCH FROM (NOW() - a.query_start))::INTEGER AS query_duration_sec
FROM pg_locks l
JOIN pg_stat_activity a ON l.pid = a.pid
WHERE l.relation IS NOT NULL
  AND l.granted = false
ORDER BY query_duration_sec DESC;

COMMENT ON VIEW monitoring.lock_stats_free IS 
    'Lock monitoring using FREE PostgreSQL system views';

-- =============================================================================
-- REPLICATION MONITORING (FREE)
-- =============================================================================

CREATE OR REPLACE VIEW monitoring.replication_status_free AS
SELECT 
    client_addr,
    usename,
    application_name,
    state,
    sent_lsn,
    write_lsn,
    flush_lsn,
    replay_lsn,
    pg_wal_lsn_diff(sent_lsn, replay_lsn) AS replay_lag_bytes,
    EXTRACT(EPOCH FROM (NOW() - backend_start))::INTEGER AS connected_seconds
FROM pg_stat_replication;

COMMENT ON VIEW monitoring.replication_status_free IS 
    'Replication monitoring using FREE pg_stat_replication';

-- =============================================================================
-- MAINTENANCE PROCEDURES (FREE)
-- =============================================================================

-- Analyze all hypertables
CREATE OR REPLACE PROCEDURE core.analyze_all_hypertables()
AS $$
DECLARE
    v_table RECORD;
BEGIN
    FOR v_table IN 
        SELECT hypertable_name, hypertable_schema
        FROM timescaledb_information.hypertables
    LOOP
        EXECUTE format('ANALYZE %I.%I', 
            v_table.hypertable_schema, v_table.hypertable_name);
        RAISE NOTICE 'Analyzed %.%', 
            v_table.hypertable_schema, v_table.hypertable_name;
    END LOOP;
END;
$$ LANGUAGE plpgsql;

SELECT add_job('core.analyze_all_hypertables', '6 hours');

COMMENT ON PROCEDURE core.analyze_all_hypertables() IS 
    'Analyze all hypertables using FREE ANALYZE command';

-- Vacuum statistics
CREATE OR REPLACE PROCEDURE core.vacuum_statistics_job()
AS $$
BEGIN
    -- Vacuum analyze system tables
    VACUUM ANALYZE;
    
    RAISE NOTICE 'Vacuum completed at %', NOW();
END;
$$ LANGUAGE plpgsql;

SELECT add_job('core.vacuum_statistics_job', '24 hours');

COMMENT ON PROCEDURE core.vacuum_statistics_job() IS 
    'Daily vacuum using FREE PostgreSQL VACUUM command';

-- =============================================================================
-- VERIFICATION FUNCTION (FREE)
-- =============================================================================

CREATE OR REPLACE FUNCTION verify_free_setup()
RETURNS TABLE (
    check_name TEXT,
    status TEXT,
    details TEXT
) AS $$
BEGIN
    -- Check compression
    RETURN QUERY
    SELECT 
        'Compression Enabled'::TEXT,
        CASE WHEN COUNT(*) > 0 THEN 'OK' ELSE 'WARNING' END,
        format('%s tables have compression', COUNT(*))::TEXT
    FROM timescaledb_information.hypertables
    WHERE compression_enabled = true;
    
    -- Check retention policies
    RETURN QUERY
    SELECT 
        'Retention Policies'::TEXT,
        CASE WHEN COUNT(*) > 0 THEN 'OK' ELSE 'WARNING' END,
        format('%s retention policies configured', COUNT(*))::TEXT
    FROM timescaledb_information.jobs
    WHERE proc_name = 'policy_retention';
    
    -- Check continuous aggregates
    RETURN QUERY
    SELECT 
        'Continuous Aggregates'::TEXT,
        CASE WHEN COUNT(*) > 0 THEN 'OK' ELSE 'WARNING' END,
        format('%s continuous aggregates defined', COUNT(*))::TEXT
    FROM timescaledb_information.continuous_aggregates;
    
    -- Check user-defined jobs
    RETURN QUERY
    SELECT 
        'Automation Jobs'::TEXT,
        CASE WHEN COUNT(*) > 0 THEN 'OK' ELSE 'WARNING' END,
        format('%s custom jobs scheduled', COUNT(*))::TEXT
    FROM timescaledb_information.jobs
    WHERE proc_name NOT LIKE 'policy_%';
    
    -- Check indexes
    RETURN QUERY
    SELECT 
        'BRIN Indexes'::TEXT,
        CASE WHEN COUNT(*) > 0 THEN 'OK' ELSE 'WARNING' END,
        format('%s BRIN indexes found', COUNT(*))::TEXT
    FROM pg_indexes
    WHERE indexdef LIKE '%USING brin%';
END;
$$ LANGUAGE plpgsql;

COMMENT ON FUNCTION verify_free_setup() IS 
    'Verify all FREE TimescaleDB features are properly configured';

COMMIT;
