-- =============================================================================
-- Migration: V256__performance_optimization
-- Description: Performance: TimescaleDB Tuning and Query Optimization
-- Dependencies: V255
-- Generated: 2026-04-02 19:40:00 UTC
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- ============================================================================
-- COMPLIANCE HEADER: ISO/IEC 27001:2022 | PCI DSS 4.0
-- ============================================================================
-- Purpose: Performance optimization for high-volume transaction processing
-- Standards:
--   - ISO 27001 A.8.6: Capacity management
--   - PCI DSS: Performance requirements for transaction processing
-- ============================================================================

CREATE SCHEMA IF NOT EXISTS performance;
COMMENT ON SCHEMA performance IS 'Performance monitoring and optimization components';

-- =============================================================================
-- QUERY PERFORMANCE MONITORING
-- =============================================================================

CREATE TABLE IF NOT EXISTS performance.query_performance (
    query_id BIGSERIAL,
    captured_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    
    -- Query identification
    query_hash VARCHAR(64) NOT NULL,
    normalized_query TEXT,
    query_type VARCHAR(50), -- SELECT, INSERT, UPDATE, DELETE, DDL
    
    -- Execution statistics
    calls BIGINT DEFAULT 0,
    total_time_ms NUMERIC,
    avg_time_ms NUMERIC,
    min_time_ms NUMERIC,
    max_time_ms NUMERIC,
    stddev_time_ms NUMERIC,
    
    -- I/O statistics
    shared_blks_hit BIGINT,
    shared_blks_read BIGINT,
    shared_blks_dirtied BIGINT,
    shared_blks_written BIGINT,
    temp_blks_read BIGINT,
    temp_blks_written BIGINT,
    
    -- Row statistics
    rows_returned BIGINT,
    rows_affected BIGINT,
    
    -- Planning statistics
    plan_time_ms NUMERIC,
    
    -- Index usage
    index_scans BIGINT,
    index_only_scans BIGINT,
    seq_scans BIGINT,
    
    -- Target tables
    target_tables TEXT[],
    
    -- Performance classification
    performance_tier VARCHAR(20), -- 'OPTIMAL', 'ACCEPTABLE', 'SLOW', 'CRITICAL'
    
    PRIMARY KEY (query_id, captured_at)
);

SELECT create_hypertable('performance.query_performance', 'captured_at', 
                         chunk_time_interval => INTERVAL '1 day', 
                         if_not_exists => TRUE);

CREATE INDEX IF NOT EXISTS idx_query_performance_hash ON performance.query_performance(query_hash, captured_at DESC);
CREATE INDEX IF NOT EXISTS idx_query_performance_tier ON performance.query_performance(performance_tier, captured_at DESC);

-- =============================================================================
-- SLOW QUERY LOG
-- =============================================================================

CREATE TABLE IF NOT EXISTS performance.slow_queries (
    slow_query_id BIGSERIAL,
    detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (slow_query_id, detected_at),
    
    -- Query details
    query_text TEXT,
    query_hash VARCHAR(64),
    query_type VARCHAR(50),
    
    -- Execution details
    execution_time_ms NUMERIC NOT NULL,
    planning_time_ms NUMERIC,
    rows_affected BIGINT,
    rows_returned BIGINT,
    
    -- Context
    username TEXT,
    application_name TEXT,
    client_ip INET,
    database_name TEXT,
    
    -- Resource usage
    shared_buffers_hit BIGINT,
    shared_buffers_read BIGINT,
    temp_files_created INTEGER,
    temp_file_size_bytes BIGINT,
    
    -- Execution plan (JSON)
    execution_plan JSONB,
    plan_cost_estimate NUMERIC,
    
    -- Alert status
    alert_sent BOOLEAN DEFAULT FALSE,
    investigation_status VARCHAR(20) DEFAULT 'OPEN', -- 'OPEN', 'INVESTIGATING', 'OPTIMIZED', 'ACCEPTED'
    optimization_notes TEXT,
    assigned_to UUID REFERENCES core.account_registry(account_id)
);

SELECT create_hypertable('performance.slow_queries', 'detected_at', 
                         chunk_time_interval => INTERVAL '1 day', 
                         if_not_exists => TRUE);

CREATE INDEX IF NOT EXISTS idx_slow_queries_time ON performance.slow_queries(execution_time_ms DESC, detected_at DESC);
CREATE INDEX IF NOT EXISTS idx_slow_queries_status ON performance.slow_queries(investigation_status, detected_at DESC);

-- =============================================================================
-- TABLE STATISTICS AND ANALYSIS
-- =============================================================================

CREATE TABLE IF NOT EXISTS performance.table_statistics (
    stat_id BIGSERIAL,
    collected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (stat_id, collected_at),
    collected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    
    -- Table identification
    schema_name VARCHAR(100) NOT NULL,
    table_name VARCHAR(100) NOT NULL,
    
    -- Size statistics
    table_size_bytes BIGINT,
    index_size_bytes BIGINT,
    toast_size_bytes BIGINT,
    total_size_bytes BIGINT,
    
    -- Row statistics
    estimated_row_count BIGINT,
    dead_tuple_count BIGINT,
    live_tuple_count BIGINT,
    
    -- Activity statistics
    seq_scan_count BIGINT,
    idx_scan_count BIGINT,
    n_tup_ins BIGINT,
    n_tup_upd BIGINT,
    n_tup_del BIGINT,
    n_tup_hot_upd BIGINT,
    
    -- Maintenance statistics
    last_vacuum_at TIMESTAMPTZ,
    last_autovacuum_at TIMESTAMPTZ,
    last_analyze_at TIMESTAMPTZ,
    last_autoanalyze_at TIMESTAMPTZ,
    vacuum_count INTEGER,
    autovacuum_count INTEGER,
    
    -- Fragmentation
    fragmentation_ratio NUMERIC,
    bloat_ratio NUMERIC
);

SELECT create_hypertable('performance.table_statistics', 'collected_at', 
                         chunk_time_interval => INTERVAL '1 day', 
                         if_not_exists => TRUE);

CREATE INDEX IF NOT EXISTS idx_table_statistics_table ON performance.table_statistics(schema_name, table_name, collected_at DESC);

-- =============================================================================
-- INDEX USAGE ANALYSIS
-- =============================================================================

CREATE TABLE IF NOT EXISTS performance.index_usage (
    usage_id BIGSERIAL,
    captured_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (usage_id, captured_at),
    captured_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    
    -- Index identification
    schema_name VARCHAR(100) NOT NULL,
    table_name VARCHAR(100) NOT NULL,
    index_name VARCHAR(100) NOT NULL,
    
    -- Usage statistics
    idx_scan_count BIGINT,
    idx_tup_read BIGINT,
    idx_tup_fetch BIGINT,
    
    -- Size
    index_size_bytes BIGINT,
    
    -- Efficiency
    avg_tuples_per_scan NUMERIC,
    
    -- Recommendations
    usage_category VARCHAR(20), -- 'HEAVILY_USED', 'MODERATELY_USED', 'RARELY_USED', 'UNUSED'
    recommendation VARCHAR(100) -- 'KEEP', 'MONITOR', 'CONSOLIDATE', 'REMOVE'
);

SELECT create_hypertable('performance.index_usage', 'captured_at', 
                         chunk_time_interval => INTERVAL '1 day', 
                         if_not_exists => TRUE);

-- =============================================================================
-- CONNECTION POOL MONITORING
-- =============================================================================

CREATE TABLE IF NOT EXISTS performance.connection_pool_stats (
    stat_id BIGSERIAL,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (stat_id, recorded_at),
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    
    -- Pool identification
    pool_name VARCHAR(100),
    node_id UUID REFERENCES ha.cluster_nodes(node_id),
    
    -- Connection stats
    total_connections INTEGER,
    active_connections INTEGER,
    idle_connections INTEGER,
    waiting_clients INTEGER,
    
    -- Transaction stats
    transactions_per_second NUMERIC,
    queries_per_second NUMERIC,
    
    -- Wait stats
    avg_wait_time_ms NUMERIC,
    max_wait_time_ms NUMERIC,
    wait_queue_length INTEGER
);

SELECT create_hypertable('performance.connection_pool_stats', 'recorded_at', 
                         chunk_time_interval => INTERVAL '1 hour', 
                         if_not_exists => TRUE);

-- =============================================================================
-- PERFORMANCE OPTIMIZATION FUNCTIONS
-- =============================================================================

-- Function: Collect table statistics
CREATE OR REPLACE FUNCTION performance.collect_table_stats()
RETURNS INTEGER AS $$
DECLARE
    v_count INTEGER := 0;
    v_record RECORD;
BEGIN
    FOR v_record IN 
        SELECT schemaname, relname
        FROM pg_stat_user_tables
        WHERE schemaname IN ('core', 'app', 'ussd', 'security')
    LOOP
        INSERT INTO performance.table_statistics (
            schema_name, table_name,
            table_size_bytes, index_size_bytes, total_size_bytes,
            estimated_row_count, dead_tuple_count, live_tuple_count,
            seq_scan_count, idx_scan_count,
            n_tup_ins, n_tup_upd, n_tup_del,
            last_vacuum_at, last_autovacuum_at, last_analyze_at
        )
        SELECT 
            v_record.schemaname,
            v_record.relname,
            pg_total_relation_size(v_record.schemaname || '.' || v_record.relname),
            pg_indexes_size(v_record.schemaname || '.' || v_record.relname),
            pg_total_relation_size(v_record.schemaname || '.' || v_record.relname),
            s.n_live_tup,
            s.n_dead_tup,
            s.n_live_tup,
            s.seq_scan,
            s.idx_scan,
            s.n_tup_ins,
            s.n_tup_upd,
            s.n_tup_del,
            s.last_vacuum,
            s.last_autovacuum,
            s.last_analyze
        FROM pg_stat_user_tables s
        WHERE s.schemaname = v_record.schemaname
        AND s.relname = v_record.relname;
        
        v_count := v_count + 1;
    END LOOP;
    
    RETURN v_count;
END;
$$ LANGUAGE plpgsql;

-- Function: Identify missing indexes
CREATE OR REPLACE FUNCTION performance.identify_missing_indexes(
    p_min_seq_scans INTEGER DEFAULT 100,
    p_min_table_size_bytes BIGINT DEFAULT 10485760 -- 10MB
)
RETURNS TABLE (
    schema_name VARCHAR(100),
    table_name VARCHAR(100),
    column_name TEXT,
    seq_scan_count BIGINT,
    idx_scan_count BIGINT,
    estimated_rows_scanned BIGINT,
    recommendation TEXT,
    priority VARCHAR(20)
) AS $$
BEGIN
    RETURN QUERY
    SELECT 
        s.schemaname::VARCHAR(100),
        s.relname::VARCHAR(100),
        'TBD'::TEXT as column_name, -- Would analyze WHERE clauses
        s.seq_scan,
        s.idx_scan,
        (s.seq_scan * s.n_live_tup)::BIGINT as estimated_rows_scanned,
        format('Consider adding index on table %s.%s', s.schemaname, s.relname)::TEXT,
        CASE 
            WHEN s.seq_scan > 10000 AND s.seq_scan > s.idx_scan * 10 THEN 'HIGH'
            WHEN s.seq_scan > 1000 THEN 'MEDIUM'
            ELSE 'LOW'
        END::VARCHAR(20)
    FROM pg_stat_user_tables s
    JOIN pg_class c ON c.relname = s.relname
    WHERE s.seq_scan > p_min_seq_scans
    AND (s.idx_scan IS NULL OR s.seq_scan > s.idx_scan * 5)
    AND pg_total_relation_size(s.schemaname || '.' || s.relname) > p_min_table_size_bytes
    ORDER BY s.seq_scan * s.n_live_tup DESC
    LIMIT 50;
END;
$$ LANGUAGE plpgsql STABLE;

-- Function: Identify unused indexes
CREATE OR REPLACE FUNCTION performance.identify_unused_indexes(
    p_min_size_bytes BIGINT DEFAULT 10485760 -- 10MB
)
RETURNS TABLE (
    schema_name VARCHAR(100),
    table_name VARCHAR(100),
    index_name VARCHAR(100),
    index_size_bytes BIGINT,
    idx_scan_count BIGINT,
    last_scan_at TIMESTAMPTZ,
    recommendation TEXT,
    potential_space_savings_bytes BIGINT
) AS $$
BEGIN
    RETURN QUERY
    SELECT 
        s.schemaname::VARCHAR(100),
        s.relname::VARCHAR(100),
        s.indexrelname::VARCHAR(100),
        pg_relation_size(s.indexrelid)::BIGINT,
        s.idx_scan,
        s.last_idx_scan,
        'Consider removing if not used for 30+ days'::TEXT,
        pg_relation_size(s.indexrelid)::BIGINT
    FROM pg_stat_user_indexes s
    JOIN pg_index i ON i.indexrelid = s.indexrelid
    WHERE s.idx_scan < 10
    AND pg_relation_size(s.indexrelid) > p_min_size_bytes
    AND NOT i.indisunique -- Don't suggest removing unique constraints
    AND NOT i.indisprimary -- Don't suggest removing primary keys
    ORDER BY pg_relation_size(s.indexrelid) DESC;
END;
$$ LANGUAGE plpgsql STABLE;

-- Function: Analyze query performance
CREATE OR REPLACE FUNCTION performance.analyze_query_performance(
    p_query_hash VARCHAR(64) DEFAULT NULL,
    p_start_time TIMESTAMPTZ DEFAULT NOW() - INTERVAL '24 hours',
    p_end_time TIMESTAMPTZ DEFAULT NOW()
)
RETURNS TABLE (
    query_hash VARCHAR(64),
    normalized_query TEXT,
    total_calls BIGINT,
    avg_time_ms NUMERIC,
    max_time_ms NUMERIC,
    total_time_ms NUMERIC,
    performance_tier VARCHAR(20),
    optimization_suggestion TEXT
) AS $$
BEGIN
    RETURN QUERY
    SELECT 
        qp.query_hash,
        LEFT(qp.normalized_query, 200),
        qp.calls,
        ROUND(qp.avg_time_ms::NUMERIC, 3),
        ROUND(qp.max_time_ms::NUMERIC, 3),
        ROUND(qp.total_time_ms::NUMERIC, 3),
        CASE 
            WHEN qp.avg_time_ms < 10 THEN 'OPTIMAL'
            WHEN qp.avg_time_ms < 100 THEN 'ACCEPTABLE'
            WHEN qp.avg_time_ms < 1000 THEN 'SLOW'
            ELSE 'CRITICAL'
        END,
        CASE 
            WHEN qp.seq_scans > qp.index_scans * 10 THEN 'Add indexes to reduce seq scans'
            WHEN qp.temp_blks_written > 0 THEN 'Optimize to reduce temp file usage'
            WHEN qp.avg_time_ms > 1000 THEN 'Consider query rewrite or caching'
            ELSE 'No immediate action needed'
        END
    FROM performance.query_performance qp
    WHERE (p_query_hash IS NULL OR qp.query_hash = p_query_hash)
    AND qp.captured_at BETWEEN p_start_time AND p_end_time
    ORDER BY qp.total_time_ms DESC
    LIMIT 100;
END;
$$ LANGUAGE plpgsql STABLE;

-- Function: Get performance recommendations
CREATE OR REPLACE FUNCTION performance.get_recommendations()
RETURNS TABLE (
    category VARCHAR(50),
    severity VARCHAR(20),
    recommendation TEXT,
    estimated_impact TEXT,
    automation_possible BOOLEAN
) AS $$
BEGIN
    -- Check for missing indexes
    RETURN QUERY
    SELECT 
        'INDEX'::VARCHAR(50),
        priority::VARCHAR(20),
        recommendation::TEXT,
        format('Reduce query time by ~%s%% on %s.%s', 
               CASE priority WHEN 'HIGH' THEN '80' WHEN 'MEDIUM' THEN '50' ELSE '20' END,
               schema_name, table_name)::TEXT,
        FALSE
    FROM performance.identify_missing_indexes(100, 10485760)
    WHERE priority = 'HIGH'
    LIMIT 5;
    
    -- Check for unused indexes
    RETURN QUERY
    SELECT 
        'INDEX'::VARCHAR(50),
        'LOW'::VARCHAR(20),
        format('Remove unused index %s on %s.%s (saves %s)', 
               index_name, schema_name, table_name, 
               pg_size_pretty(potential_space_savings_bytes))::TEXT,
        format('Reclaim %s of disk space', pg_size_pretty(potential_space_savings_bytes))::TEXT,
        FALSE
    FROM performance.identify_unused_indexes(10485760)
    LIMIT 5;
    
    -- Check for bloated tables
    RETURN QUERY
    SELECT 
        'MAINTENANCE'::VARCHAR(50),
        'MEDIUM'::VARCHAR(20),
        format('Run VACUUM ANALYZE on %s.%s (bloat ratio: %s%%)',
               schema_name, table_name, ROUND(bloat_ratio * 100, 2))::TEXT,
        'Improve query performance and reclaim space'::TEXT,
        TRUE
    FROM performance.table_statistics
    WHERE collected_at > NOW() - INTERVAL '1 day'
    AND bloat_ratio > 0.2
    ORDER BY bloat_ratio DESC
    LIMIT 5;
    
    -- Check for slow queries
    RETURN QUERY
    SELECT 
        'QUERY'::VARCHAR(50),
        performance_tier::VARCHAR(20),
        format('Optimize slow query (avg: %s ms): %s', 
               ROUND(avg_time_ms, 2), LEFT(normalized_query, 100))::TEXT,
        format('Reduce average query time from %s ms to <100 ms', ROUND(avg_time_ms, 2))::TEXT,
        FALSE
    FROM performance.analyze_query_performance(NULL, NOW() - INTERVAL '24 hours', NOW())
    WHERE performance_tier IN ('SLOW', 'CRITICAL')
    LIMIT 5;
END;
$$ LANGUAGE plpgsql STABLE;

-- =============================================================================
-- TIMESCALEDB OPTIMIZATION
-- =============================================================================

-- Function: Optimize TimescaleDB chunk sizes
CREATE OR REPLACE FUNCTION performance.optimize_chunk_sizes()
RETURNS TABLE (
    hypertable_name TEXT,
    current_chunk_interval INTERVAL,
    recommended_interval INTERVAL,
    avg_chunk_size_bytes BIGINT,
    reason TEXT
) AS $$
DECLARE
    v_chunk_stats RECORD;
BEGIN
    FOR v_chunk_stats IN 
        SELECT 
            c.hypertable_name::TEXT,
            c.chunk_name,
            pg_total_relation_size(c.chunk_name::regclass) as chunk_size
        FROM timescaledb_information.chunks c
        WHERE c.range_start > NOW() - INTERVAL '7 days'
    LOOP
        hypertable_name := v_chunk_stats.hypertable_name;
        current_chunk_interval := '1 day'::INTERVAL; -- Default assumption
        
        -- Calculate recommended interval based on chunk size
        IF v_chunk_stats.chunk_size > 1073741824 THEN -- > 1GB
            recommended_interval := '12 hours'::INTERVAL;
            reason := 'Chunks are too large (>1GB), consider smaller intervals';
        ELSIF v_chunk_stats.chunk_size < 10485760 THEN -- < 10MB
            recommended_interval := '7 days'::INTERVAL;
            reason := 'Chunks are too small (<10MB), consider larger intervals';
        ELSE
            recommended_interval := current_chunk_interval;
            reason := 'Chunk sizes are optimal';
        END IF;
        
        avg_chunk_size_bytes := v_chunk_stats.chunk_size;
        
        RETURN NEXT;
    END LOOP;
END;
$$ LANGUAGE plpgsql;

-- Function: Configure optimal compression
CREATE OR REPLACE FUNCTION performance.configure_compression(
    p_hypertable TEXT,
    p_compress_after INTERVAL DEFAULT INTERVAL '7 days'
)
RETURNS JSONB AS $$
DECLARE
    v_result JSONB;
BEGIN
    -- Determine optimal segmentby columns based on query patterns
    -- This is a simplified version - production would analyze actual queries
    
    EXECUTE format(
        'ALTER TABLE %I SET (
            timescaledb.compress = true,
            timescaledb.compress_segmentby = ''application_id,initiator_account_id'',
            timescaledb.compress_orderby = ''committed_at DESC''
        )',
        p_hypertable
    );
    
    SELECT add_compression_policy(p_hypertable, p_compress_after);
    
    v_result := jsonb_build_object(
        'status', 'SUCCESS',
        'hypertable', p_hypertable,
        'compress_after', p_compress_after::TEXT,
        'segmentby', 'application_id,initiator_account_id',
        'orderby', 'committed_at DESC'
    );
    
    RETURN v_result;
EXCEPTION WHEN OTHERS THEN
    RETURN jsonb_build_object(
        'status', 'ERROR',
        'message', SQLERRM
    );
END;
$$ LANGUAGE plpgsql;

-- =============================================================================
-- CONTINUOUS AGGREGATES FOR PERFORMANCE
-- =============================================================================

-- Create continuous aggregate for transaction summaries
CREATE MATERIALIZED VIEW IF NOT EXISTS performance.mv_transaction_hourly_summary
WITH (timescaledb.continuous) AS
SELECT 
    time_bucket('1 hour', committed_at) AS bucket,
    application_id,
    transaction_type_id,
    COUNT(*) as transaction_count,
    SUM(amount) as total_amount,
    AVG(amount) as avg_amount,
    COUNT(DISTINCT initiator_account_id) as unique_users,
    PERCENTILE_CONT(0.99) WITHIN GROUP (ORDER BY processing_duration_ms) as p99_processing_time
FROM core.transaction_log
GROUP BY 1, 2, 3;

-- Add refresh policy
SELECT add_continuous_aggregate_policy('performance.mv_transaction_hourly_summary',
    start_offset => INTERVAL '1 month',
    end_offset => INTERVAL '1 hour',
    schedule_interval => INTERVAL '1 hour');

-- Create continuous aggregate for daily account activity
CREATE MATERIALIZED VIEW IF NOT EXISTS performance.mv_account_daily_activity
WITH (timescaledb.continuous) AS
SELECT 
    time_bucket('1 day', committed_at) AS bucket,
    initiator_account_id,
    COUNT(*) as transaction_count,
    SUM(amount) as total_volume,
    COUNT(DISTINCT transaction_type_id) as transaction_types_used
FROM core.transaction_log
GROUP BY 1, 2;

-- =============================================================================
-- CACHING LAYER CONFIGURATION
-- =============================================================================

CREATE TABLE IF NOT EXISTS performance.cache_configuration (
    cache_id SERIAL PRIMARY KEY,
    cache_name VARCHAR(100) NOT NULL,
    cache_type VARCHAR(50) NOT NULL, -- 'QUERY_RESULT', 'TABLE', 'FUNCTION_RESULT'
    
    -- Source
    source_query TEXT,
    source_table VARCHAR(100),
    source_function VARCHAR(100),
    
    -- Cache settings
    cache_duration_seconds INTEGER NOT NULL,
    max_cache_size_bytes BIGINT DEFAULT 1073741824, -- 1GB
    eviction_policy VARCHAR(20) DEFAULT 'LRU', -- LRU, FIFO, LFU
    
    -- Invalidation
    invalidate_on_table_change TEXT[], -- Tables that trigger invalidation
    invalidate_on_schedule BOOLEAN DEFAULT FALSE,
    invalidation_cron TEXT,
    
    -- Status
    is_active BOOLEAN DEFAULT TRUE,
    hit_count BIGINT DEFAULT 0,
    miss_count BIGINT DEFAULT 0,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- Default cache configurations
INSERT INTO performance.cache_configuration (
    cache_name, cache_type, source_query, cache_duration_seconds, invalidate_on_table_change
) VALUES 
(
    'account_lookup_cache',
    'QUERY_RESULT',
    'SELECT account_id, account_type, status FROM core.account_registry WHERE valid_to IS NULL',
    300, -- 5 minutes
    ARRAY['core.account_registry']
),
(
    'transaction_types_cache',
    'TABLE',
    'core.transaction_types',
    3600, -- 1 hour
    ARRAY['core.transaction_types']
),
(
    'routing_config_cache',
    'TABLE',
    'shortcode_routing',
    60, -- 1 minute
    ARRAY['shortcode_routing']
)
ON CONFLICT (cache_name) DO NOTHING;

-- =============================================================================
-- PERFORMANCE ALERTING
-- =============================================================================

CREATE TABLE IF NOT EXISTS performance.performance_alerts (
    alert_id UUID DEFAULT gen_random_uuid(),
    alert_timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    
    -- Alert classification
    alert_type VARCHAR(50) NOT NULL, -- 'SLOW_QUERY', 'HIGH_LOAD', 'CONNECTION_LIMIT', 'LOCK_WAIT'
    severity VARCHAR(20) NOT NULL, -- 'INFO', 'WARNING', 'CRITICAL'
    
    -- Alert details
    alert_message TEXT NOT NULL,
    affected_resource TEXT,
    metric_value NUMERIC,
    threshold_value NUMERIC,
    
    -- Context
    query_hash VARCHAR(64),
    query_sample TEXT,
    
    -- Status
    acknowledged BOOLEAN DEFAULT FALSE,
    acknowledged_by UUID,
    acknowledged_at TIMESTAMPTZ,
    resolved BOOLEAN DEFAULT FALSE,
    resolved_at TIMESTAMPTZ,
    resolution_notes TEXT
    -- Primary key includes partitioning column for TimescaleDB
    PRIMARY KEY (alert_id, alert_timestamp)
);

SELECT create_hypertable('performance.performance_alerts', 'alert_timestamp', 
                         chunk_time_interval => INTERVAL '7 days', 
                         if_not_exists => TRUE);

-- Function: Check performance thresholds and create alerts
CREATE OR REPLACE FUNCTION performance.check_performance_thresholds()
RETURNS INTEGER AS $$
DECLARE
    v_alert_count INTEGER := 0;
    v_avg_query_time NUMERIC;
    v_active_connections INTEGER;
    v_long_running_queries INTEGER;
BEGIN
    -- Check average query time
    SELECT AVG(avg_time_ms) INTO v_avg_query_time
    FROM performance.query_performance
    WHERE captured_at > NOW() - INTERVAL '5 minutes';
    
    IF v_avg_query_time > 1000 THEN -- Queries averaging > 1 second
        INSERT INTO performance.performance_alerts (
            alert_type, severity, alert_message,
            affected_resource, metric_value, threshold_value
        ) VALUES (
            'HIGH_LOAD',
            'WARNING',
            format('Average query time is %s ms, exceeding threshold of 1000 ms', ROUND(v_avg_query_time, 2)),
            'database',
            v_avg_query_time,
            1000
        );
        v_alert_count := v_alert_count + 1;
    END IF;
    
    -- Check for long-running queries
    SELECT COUNT(*) INTO v_long_running_queries
    FROM pg_stat_activity
    WHERE state = 'active'
    AND query_start < NOW() - INTERVAL '5 minutes'
    AND query NOT LIKE '%pg_stat_activity%';
    
    IF v_long_running_queries > 5 THEN
        INSERT INTO performance.performance_alerts (
            alert_type, severity, alert_message,
            affected_resource, metric_value, threshold_value
        ) VALUES (
            'LONG_RUNNING_QUERIES',
            'CRITICAL',
            format('%s queries running longer than 5 minutes', v_long_running_queries),
            'queries',
            v_long_running_queries,
            5
        );
        v_alert_count := v_alert_count + 1;
    END IF;
    
    RETURN v_alert_count;
END;
$$ LANGUAGE plpgsql;

-- =============================================================================
-- COMMENTS
-- =============================================================================

COMMENT ON TABLE performance.query_performance IS 'Historical query performance metrics for analysis';
COMMENT ON TABLE performance.slow_queries IS 'Captured slow queries requiring optimization';
COMMENT ON MATERIALIZED VIEW performance.mv_transaction_hourly_summary IS 'Pre-aggregated transaction metrics for fast dashboard queries';
COMMENT ON FUNCTION performance.get_recommendations IS 'Generate actionable performance optimization recommendations';

-- =============================================================================
-- END OF MIGRATION
-- =============================================================================

COMMIT;
