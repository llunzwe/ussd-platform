-- =============================================================================
-- Migration: V265__performance_optimization_views
-- Description: Performance Optimization Views and Materialized Views
-- Compliance: ISO 27001 A.12.1, PCI DSS 11.4.5
-- Standards: PostgreSQL Best Practices, TimescaleDB Optimization
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = true;

BEGIN;

-- =============================================================================
-- SECTION 1: CREATE OPTIMIZED MATERIALIZED VIEWS
-- =============================================================================

-- Daily transaction aggregates (materialized for performance)
CREATE MATERIALIZED VIEW IF NOT EXISTS observability.mv_daily_transaction_stats AS
SELECT 
    DATE_TRUNC('day', committed_at) as stat_date,
    COUNT(*) as total_transactions,
    SUM(CASE WHEN status = 'COMPLETED' THEN 1 ELSE 0 END) as completed_transactions,
    SUM(CASE WHEN status = 'FAILED' THEN 1 ELSE 0 END) as failed_transactions,
    SUM(CASE WHEN status = 'PENDING' THEN 1 ELSE 0 END) as pending_transactions,
    SUM(amount) as total_volume,
    AVG(amount) as avg_amount,
    MAX(amount) as max_amount,
    MIN(amount) as min_amount,
    COUNT(DISTINCT initiator_account_id) as unique_accounts,
    COUNT(DISTINCT application_id) as unique_applications,
    -- Hourly distribution
    MODE() WITHIN GROUP (ORDER BY date_part('hour', committed_at)) as peak_hour,
    -- Performance metrics
    AVG(EXTRACT(EPOCH FROM (completed_at - committed_at))) as avg_processing_seconds
FROM core.transaction_log
WHERE committed_at > NOW() - INTERVAL '90 days'
GROUP BY DATE_TRUNC('day', committed_at)
ORDER BY stat_date DESC;

CREATE UNIQUE INDEX IF NOT EXISTS idx_mv_daily_stats_date ON observability.mv_daily_transaction_stats(stat_date);
CREATE INDEX IF NOT EXISTS idx_mv_daily_stats_date_lookup ON observability.mv_daily_transaction_stats(stat_date DESC);

COMMENT ON MATERIALIZED VIEW observability.mv_daily_transaction_stats IS 
'Daily aggregated transaction statistics (refresh: hourly)';

-- Hourly system metrics (materialized)
CREATE MATERIALIZED VIEW IF NOT EXISTS observability.mv_hourly_system_metrics AS
SELECT 
    DATE_TRUNC('hour', recorded_at) as metric_hour,
    metric_name,
    metric_category,
    AVG(metric_value) as avg_value,
    MAX(metric_value) as max_value,
    MIN(metric_value) as min_value,
    PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY metric_value) as p95_value,
    PERCENTILE_CONT(0.99) WITHIN GROUP (ORDER BY metric_value) as p99_value,
    COUNT(*) as sample_count
FROM observability.system_metrics
WHERE recorded_at > NOW() - INTERVAL '7 days'
GROUP BY DATE_TRUNC('hour', recorded_at), metric_name, metric_category
ORDER BY metric_hour DESC, metric_name;

CREATE UNIQUE INDEX IF NOT EXISTS idx_mv_hourly_metrics_pk ON observability.mv_hourly_system_metrics(metric_hour, metric_name);
CREATE INDEX IF NOT EXISTS idx_mv_hourly_metrics_name ON observability.mv_hourly_system_metrics(metric_name, metric_hour DESC);

COMMENT ON MATERIALIZED VIEW observability.mv_hourly_system_metrics IS 
'Hourly aggregated system metrics (refresh: every 15 minutes)';

-- Account balance summary (materialized)
CREATE MATERIALIZED VIEW IF NOT EXISTS core.mv_account_balance_summary AS
SELECT 
    ar.account_id,
    ar.display_name,
    ar.account_type,
    ar.status,
    ar.primary_application_id,
    COALESCE(ab.balance, 0) as current_balance,
    COALESCE(ab.currency, 'USD') as currency,
    ab.last_updated as balance_last_updated,
    -- 30 day stats
    COALESCE(stats.txn_count_30d, 0) as txn_count_30d,
    COALESCE(stats.total_volume_30d, 0) as total_volume_30d,
    COALESCE(stats.avg_txn_amount_30d, 0) as avg_txn_amount_30d,
    -- Last activity
    stats.last_transaction_at
FROM core.account_registry ar
LEFT JOIN core.account_balances ab ON ar.account_id = ab.account_id
LEFT JOIN LATERAL (
    SELECT 
        COUNT(*) as txn_count_30d,
        SUM(amount) as total_volume_30d,
        AVG(amount) as avg_txn_amount_30d,
        MAX(committed_at) as last_transaction_at
    FROM core.transaction_log
    WHERE initiator_account_id = ar.account_id
    AND committed_at > NOW() - INTERVAL '30 days'
) stats ON TRUE
WHERE ar.status = 'ACTIVE';

CREATE UNIQUE INDEX IF NOT EXISTS idx_mv_balance_summary_account ON core.mv_account_balance_summary(account_id);
CREATE INDEX IF NOT EXISTS idx_mv_balance_summary_app ON core.mv_account_balance_summary(primary_application_id);
CREATE INDEX IF NOT EXISTS idx_mv_balance_summary_type ON core.mv_account_balance_summary(account_type);

COMMENT ON MATERIALIZED VIEW core.mv_account_balance_summary IS 
'Account balance summary with recent activity (refresh: every 5 minutes)';

-- =============================================================================
-- SECTION 2: REFRESH FUNCTIONS
-- =============================================================================

-- Concurrent refresh function for daily stats
CREATE OR REPLACE FUNCTION observability.refresh_daily_stats_mv()
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = observability, pg_temp
AS $$
BEGIN
    REFRESH MATERIALIZED VIEW CONCURRENTLY observability.mv_daily_transaction_stats;
    
    -- Log refresh
    INSERT INTO observability.system_metrics (
        metric_name, metric_category, metric_value, metric_unit
    ) VALUES (
        'mv_refresh_daily_stats', 'MAINTENANCE', 1, 'COUNT'
    );
END;
$$;

COMMENT ON FUNCTION observability.refresh_daily_stats_mv IS 
'Refreshes daily transaction statistics materialized view (concurrently)';

-- Concurrent refresh function for hourly metrics
CREATE OR REPLACE FUNCTION observability.refresh_hourly_metrics_mv()
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = observability, pg_temp
AS $$
BEGIN
    REFRESH MATERIALIZED VIEW CONCURRENTLY observability.mv_hourly_system_metrics;
    
    INSERT INTO observability.system_metrics (
        metric_name, metric_category, metric_value, metric_unit
    ) VALUES (
        'mv_refresh_hourly_metrics', 'MAINTENANCE', 1, 'COUNT'
    );
END;
$$;

COMMENT ON FUNCTION observability.refresh_hourly_metrics_mv IS 
'Refreshes hourly system metrics materialized view (concurrently)';

-- Refresh account balance summary
CREATE OR REPLACE FUNCTION core.refresh_account_balance_mv()
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = core, pg_temp
AS $$
BEGIN
    REFRESH MATERIALIZED VIEW CONCURRENTLY core.mv_account_balance_summary;
    
    PERFORM observability.record_metric(
        'mv_refresh_balance_summary',
        1,
        'MAINTENANCE',
        'COUNT'
    );
END;
$$;

COMMENT ON FUNCTION core.refresh_account_balance_mv IS 
'Refreshes account balance summary materialized view (concurrently)';

-- Master refresh function for all MVs
CREATE OR REPLACE FUNCTION observability.refresh_all_materialized_views(
    p_refresh_type VARCHAR(20) DEFAULT 'INCREMENTAL'
)
RETURNS TABLE (
    view_name TEXT,
    refresh_status TEXT,
    duration_ms INTEGER
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = observability, core, pg_temp
AS $$
DECLARE
    v_start_time TIMESTAMPTZ;
    v_views TEXT[] := ARRAY[
        'observability.mv_hourly_system_metrics',
        'core.mv_account_balance_summary',
        'observability.mv_daily_transaction_stats'
    ];
    v_view TEXT;
BEGIN
    FOREACH v_view IN ARRAY v_views
    LOOP
        v_start_time := clock_timestamp();
        
        BEGIN
            EXECUTE format('REFRESH MATERIALIZED VIEW CONCURRENTLY %s', v_view);
            
            view_name := v_view;
            refresh_status := 'SUCCESS';
            duration_ms := EXTRACT(MILLISECOND FROM clock_timestamp() - v_start_time)::INTEGER;
        EXCEPTION WHEN OTHERS THEN
            view_name := v_view;
            refresh_status := 'FAILED: ' || SQLERRM;
            duration_ms := EXTRACT(MILLISECOND FROM clock_timestamp() - v_start_time)::INTEGER;
        END;
        
        RETURN NEXT;
    END LOOP;
END;
$$;

COMMENT ON FUNCTION observability.refresh_all_materialized_views IS 
'Refreshes all materialized views with status tracking';

-- =============================================================================
-- SECTION 3: OPTIMIZED QUERY VIEWS
-- =============================================================================

-- Optimized transaction lookup with pre-aggregated data
CREATE OR REPLACE VIEW core.v_transaction_lookup_optimized AS
SELECT 
    tl.transaction_id,
    tl.transaction_uuid,
    tl.initiator_account_id,
    tl.application_id,
    tl.transaction_type,
    tl.amount,
    tl.currency,
    tl.status,
    tl.committed_at,
    -- Pre-joined account info from materialized view
    mbs.display_name as initiator_name,
    mbs.account_type as initiator_type,
    -- Pre-computed aggregations
    CASE 
        WHEN tl.amount > mbs.avg_txn_amount_30d * 3 THEN 'HIGH_VALUE'
        WHEN tl.amount > mbs.avg_txn_amount_30d * 2 THEN 'ELEVATED'
        ELSE 'NORMAL'
    END as value_classification,
    -- Performance: avoid repeated calculations
    date_trunc('hour', tl.committed_at) as commit_hour
FROM core.transaction_log tl
LEFT JOIN core.mv_account_balance_summary mbs 
    ON tl.initiator_account_id = mbs.account_id
WHERE tl.committed_at > NOW() - INTERVAL '30 days';

COMMENT ON VIEW core.v_transaction_lookup_optimized IS 
'Optimized transaction view with pre-joined account summary data';

-- Real-time system health (uses materialized view)
CREATE OR REPLACE VIEW observability.v_system_health_optimized AS
SELECT 
    m.metric_name,
    m.metric_category,
    m.avg_value as current_avg,
    m.max_value as current_max,
    m.p95_value,
    -- Trend calculation (compare to previous hour)
    CASE 
        WHEN prev.avg_value IS NOT NULL AND prev.avg_value > 0
        THEN ROUND(((m.avg_value - prev.avg_value) / prev.avg_value * 100)::NUMERIC, 2)
        ELSE 0
    END as hour_over_hour_change_pct,
    -- Status determination
    CASE m.metric_name
        WHEN 'cpu_usage_percent' THEN
            CASE 
                WHEN m.avg_value > 90 THEN 'CRITICAL'
                WHEN m.avg_value > 75 THEN 'WARNING'
                ELSE 'HEALTHY'
            END
        WHEN 'memory_usage_percent' THEN
            CASE 
                WHEN m.avg_value > 90 THEN 'CRITICAL'
                WHEN m.avg_value > 80 THEN 'WARNING'
                ELSE 'HEALTHY'
            END
        WHEN 'database_connections_active' THEN
            CASE 
                WHEN m.avg_value > 900 THEN 'CRITICAL'
                WHEN m.avg_value > 700 THEN 'WARNING'
                ELSE 'HEALTHY'
            END
        ELSE 'UNKNOWN'
    END as health_status,
    m.metric_hour as last_updated
FROM observability.mv_hourly_system_metrics m
LEFT JOIN observability.mv_hourly_system_metrics prev
    ON m.metric_name = prev.metric_name
    AND prev.metric_hour = m.metric_hour - INTERVAL '1 hour'
WHERE m.metric_hour = (SELECT MAX(metric_hour) FROM observability.mv_hourly_system_metrics)
ORDER BY m.metric_category, m.metric_name;

COMMENT ON VIEW observability.v_system_health_optimized IS 
'Optimized system health view using materialized aggregates';

-- =============================================================================
-- SECTION 4: CACHE WARMING FUNCTION
-- =============================================================================

CREATE OR REPLACE FUNCTION observability.warm_query_cache(
    p_table_name VARCHAR(100),
    p_lookback_days INTEGER DEFAULT 7
)
RETURNS INTEGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = observability, pg_temp
AS $$
DECLARE
    v_rows_warmed INTEGER := 0;
BEGIN
    CASE p_table_name
        WHEN 'transaction_log' THEN
            -- Warm recent transaction data
            PERFORM COUNT(*) FROM core.transaction_log 
            WHERE committed_at > NOW() - (p_lookback_days || ' days')::INTERVAL;
            v_rows_warmed := 1;
            
        WHEN 'account_registry' THEN
            -- Warm active accounts
            PERFORM COUNT(*) FROM core.account_registry 
            WHERE status = 'ACTIVE';
            v_rows_warmed := 1;
            
        WHEN 'system_metrics' THEN
            -- Warm recent metrics
            PERFORM COUNT(*) FROM observability.system_metrics 
            WHERE recorded_at > NOW() - INTERVAL '1 hour';
            v_rows_warmed := 1;
            
        ELSE
            RAISE NOTICE 'Unknown table: %', p_table_name;
    END CASE;
    
    -- Log cache warming
    PERFORM observability.record_metric(
        'cache_warm_' || p_table_name,
        v_rows_warmed,
        'MAINTENANCE',
        'COUNT'
    );
    
    RETURN v_rows_warmed;
END;
$$;

COMMENT ON FUNCTION observability.warm_query_cache IS 
'Warms PostgreSQL buffer cache for frequently accessed tables';

-- =============================================================================
-- SECTION 5: PARTITION OPTIMIZATION VIEW
-- =============================================================================

CREATE OR REPLACE VIEW observability.v_partition_health AS
SELECT 
    schemaname,
    tablename,
    partitionname,
    partitionrangemin,
    partitionrangemax,
    pg_relation_size(schemaname || '.' || partitionname) as partition_size_bytes,
    pg_size_pretty(pg_relation_size(schemaname || '.' || partitionname)) as partition_size,
    -- Compression status
    CASE 
        WHEN EXISTS (
            SELECT 1 FROM timescaledb_information.compressed_chunk_stats ccs
            WHERE ccs.chunk_name = partitionname
        ) THEN 'COMPRESSED'
        ELSE 'UNCOMPRESSED'
    END as compression_status,
    -- Row estimate
    (SELECT reltuples::BIGINT FROM pg_class WHERE relname = partitionname) as estimated_rows,
    -- Age
    CURRENT_DATE - (partitionrangemax::DATE) as days_since_last_data
FROM pg_partitions
WHERE tablename IN ('transaction_log', 'audit_trail', 'system_metrics')
ORDER BY partitionrangemin DESC;

COMMENT ON VIEW observability.v_partition_health IS 
'Partition health and size monitoring for time-series tables';

-- =============================================================================
-- SECTION 6: QUERY PERFORMANCE MONITORING
-- =============================================================================

CREATE OR REPLACE VIEW observability.v_slow_query_analysis AS
SELECT 
    queryid,
    LEFT(query, 100) as query_preview,
    calls,
    ROUND((total_exec_time / 1000)::NUMERIC, 2) as total_exec_seconds,
    ROUND((mean_exec_time)::NUMERIC, 2) as avg_exec_ms,
    ROUND((stddev_exec_time)::NUMERIC, 2) as stddev_exec_ms,
    rows as total_rows,
    ROUND((rows / NULLIF(calls, 0))::NUMERIC, 2) as avg_rows_per_call,
    shared_blks_hit,
    shared_blks_read,
    CASE 
        WHEN shared_blks_read > shared_blks_hit THEN 'HIGH_DISK_READ'
        WHEN mean_exec_time > 1000 THEN 'SLOW_QUERY'
        WHEN calls > 10000 AND mean_exec_time > 100 THEN 'FREQUENT_SLOW'
        ELSE 'OK'
    END as query_health,
    ROUND((100.0 * shared_blks_hit / NULLIF(shared_blks_hit + shared_blks_read, 0))::NUMERIC, 2) as cache_hit_ratio
FROM pg_stat_statements
WHERE query NOT LIKE '%pg_stat_statements%'
ORDER BY mean_exec_time DESC
LIMIT 50;

COMMENT ON VIEW observability.v_slow_query_analysis IS 
'Top 50 slowest queries with performance metrics (requires pg_stat_statements)';

-- =============================================================================
-- SECTION 7: INDEX USAGE ANALYSIS
-- =============================================================================

CREATE OR REPLACE VIEW observability.v_index_usage_analysis AS
SELECT 
    schemaname,
    relname as table_name,
    indexrelname as index_name,
    idx_scan as index_scans,
    idx_tup_read as tuples_read,
    idx_tup_fetch as tuples_fetched,
    pg_size_pretty(pg_relation_size(indexrelid)) as index_size,
    -- Usage efficiency
    CASE 
        WHEN idx_scan = 0 THEN 'UNUSED'
        WHEN idx_scan < 100 THEN 'LOW_USAGE'
        WHEN idx_tup_read = 0 THEN 'INEFFICIENT'
        ELSE 'ACTIVE'
    END as index_status,
    -- Size efficiency
    CASE 
        WHEN pg_relation_size(indexrelid) > 104857600 AND idx_scan < 1000 THEN 'LARGE_UNUSED'
        ELSE 'SIZE_OK'
    END as size_status
FROM pg_stat_user_indexes
WHERE schemaname NOT IN ('pg_catalog', 'information_schema')
ORDER BY idx_scan ASC, pg_relation_size(indexrelid) DESC;

COMMENT ON VIEW observability.v_index_usage_analysis IS 
'Index usage analysis for optimization recommendations';

-- =============================================================================
-- SECTION 8: TABLE BLOAT ANALYSIS
-- =============================================================================

CREATE OR REPLACE VIEW observability.v_table_bloat_analysis AS
SELECT
    schemaname,
    relname as table_name,
    n_live_tup as live_tuples,
    n_dead_tup as dead_tuples,
    CASE 
        WHEN n_live_tup > 0 
        THEN ROUND((100.0 * n_dead_tup / n_live_tup)::NUMERIC, 2)
        ELSE 0
    END as dead_tuple_ratio_pct,
    last_vacuum,
    last_autovacuum,
    last_analyze,
    last_autoanalyze,
    vacuum_count + autovacuum_count as total_vacuums,
    analyze_count + autoanalyze_count as total_analyzes,
    CASE 
        WHEN n_dead_tup > n_live_tup * 0.1 THEN 'NEEDS_VACUUM'
        WHEN last_vacuum < NOW() - INTERVAL '7 days' 
             AND last_autovacuum < NOW() - INTERVAL '7 days' THEN 'VACUUM_STALE'
        WHEN last_analyze < NOW() - INTERVAL '1 day' 
             AND last_autoanalyze < NOW() - INTERVAL '1 day' THEN 'ANALYZE_STALE'
        ELSE 'HEALTHY'
    END as table_health
FROM pg_stat_user_tables
WHERE schemaname NOT IN ('pg_catalog', 'information_schema')
ORDER BY n_dead_tup DESC
LIMIT 100;

COMMENT ON VIEW observability.v_table_bloat_analysis IS 
'Table bloat and maintenance status analysis';

-- =============================================================================
-- SECTION 9: PERFORMANCE RECOMMENDATIONS FUNCTION
-- =============================================================================

CREATE OR REPLACE FUNCTION observability.get_performance_recommendations()
RETURNS TABLE (
    category TEXT,
    severity TEXT,
    recommendation TEXT,
    details JSONB,
    estimated_impact TEXT
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = observability, pg_temp
AS $$
BEGIN
    -- Missing indexes recommendation
    RETURN QUERY
    SELECT 
        'INDEX'::TEXT,
        'HIGH'::TEXT,
        'Create index on ' || relname || '.' || attname::TEXT,
        jsonb_build_object(
            'table', relname,
            'column', attname,
            'sequential_scans', seq_scan,
            'seq_tup_read', seq_tup_read
        ),
        'Reduce query time by 50-90%'
    FROM pg_stats s
    JOIN pg_stat_user_tables t ON s.tablename = t.relname
    WHERE seq_scan > 1000
    AND seq_tup_read > 10000
    AND schemaname = 'core'
    AND NOT EXISTS (
        SELECT 1 FROM pg_indexes 
        WHERE tablename = s.tablename 
        AND indexdef LIKE '%' || s.attname || '%'
    )
    LIMIT 10;
    
    -- Unused indexes recommendation
    RETURN QUERY
    SELECT 
        'INDEX_CLEANUP'::TEXT,
        'MEDIUM'::TEXT,
        'Consider dropping unused index: ' || indexrelname::TEXT,
        jsonb_build_object(
            'table', relname,
            'index', indexrelname,
            'size', pg_size_pretty(pg_relation_size(indexrelid)),
            'scans', idx_scan
        ),
        'Free up ' || pg_size_pretty(pg_relation_size(indexrelid)) || ' disk space'
    FROM pg_stat_user_indexes
    WHERE idx_scan = 0
    AND pg_relation_size(indexrelid) > 10485760  -- > 10MB
    AND schemaname NOT IN ('pg_catalog', 'information_schema')
    LIMIT 10;
    
    -- Vacuum recommendations
    RETURN QUERY
    SELECT 
        'MAINTENANCE'::TEXT,
        'HIGH'::TEXT,
        'Run VACUUM ANALYZE on ' || relname::TEXT,
        jsonb_build_object(
            'table', relname,
            'dead_tuples', n_dead_tup,
            'live_tuples', n_live_tup,
            'dead_ratio', CASE WHEN n_live_tup > 0 THEN ROUND((100.0 * n_dead_tup / n_live_tup)::NUMERIC, 2) ELSE 0 END
        ),
        'Improve query performance by 10-30%'
    FROM pg_stat_user_tables
    WHERE n_dead_tup > n_live_tup * 0.1
    AND schemaname NOT IN ('pg_catalog', 'information_schema')
    LIMIT 10;
    
    -- Materialized view refresh recommendations
    RETURN QUERY
    SELECT 
        'MATERIALIZED_VIEW'::TEXT,
        'MEDIUM'::TEXT,
        'Refresh materialized view: ' || matviewname::TEXT,
        jsonb_build_object(
            'view', matviewname,
            'schema', schemaname
        ),
        'Ensure report data is current'
    FROM pg_matviews
    WHERE schemaname IN ('observability', 'core')
    LIMIT 5;
    
    RETURN;
END;
$$;

COMMENT ON FUNCTION observability.get_performance_recommendations IS 
'Generates performance optimization recommendations based on system statistics';

-- =============================================================================
-- SECTION 10: GRANTS
-- =============================================================================

GRANT SELECT ON observability.mv_daily_transaction_stats TO ussd_readonly;
GRANT SELECT ON observability.mv_hourly_system_metrics TO ussd_readonly;
GRANT SELECT ON core.mv_account_balance_summary TO ussd_readonly;
GRANT SELECT ON core.v_transaction_lookup_optimized TO ussd_readonly;
GRANT SELECT ON observability.v_system_health_optimized TO ussd_readonly;
GRANT SELECT ON observability.v_partition_health TO ussd_audit;
GRANT SELECT ON observability.v_slow_query_analysis TO ussd_audit;
GRANT SELECT ON observability.v_index_usage_analysis TO ussd_audit;
GRANT SELECT ON observability.v_table_bloat_analysis TO ussd_audit;
GRANT EXECUTE ON FUNCTION observability.refresh_daily_stats_mv TO ussd_app_user;
GRANT EXECUTE ON FUNCTION observability.refresh_hourly_metrics_mv TO ussd_app_user;
GRANT EXECUTE ON FUNCTION core.refresh_account_balance_mv TO ussd_app_user;
GRANT EXECUTE ON FUNCTION observability.refresh_all_materialized_views TO ussd_app_user;
GRANT EXECUTE ON FUNCTION observability.warm_query_cache TO ussd_app_user;
GRANT EXECUTE ON FUNCTION observability.get_performance_recommendations TO ussd_audit;

COMMIT;

-- Verification
DO $$
BEGIN
    RAISE NOTICE '============================================';
    RAISE NOTICE 'Performance Optimization Views Complete';
    RAISE NOTICE '============================================';
    RAISE NOTICE 'Materialized Views created:';
    RAISE NOTICE '  - mv_daily_transaction_stats';
    RAISE NOTICE '  - mv_hourly_system_metrics';
    RAISE NOTICE '  - mv_account_balance_summary';
    RAISE NOTICE 'Views created:';
    RAISE NOTICE '  - v_system_health_optimized';
    RAISE NOTICE '  - v_transaction_lookup_optimized';
    RAISE NOTICE '  - v_partition_health';
    RAISE NOTICE '  - v_slow_query_analysis';
    RAISE NOTICE '  - v_index_usage_analysis';
    RAISE NOTICE '  - v_table_bloat_analysis';
    RAISE NOTICE 'Functions created:';
    RAISE NOTICE '  - refresh_* (concurrent MV refresh)';
    RAISE NOTICE '  - warm_query_cache';
    RAISE NOTICE '  - get_performance_recommendations';
    RAISE NOTICE '============================================';
    RAISE NOTICE 'Schedule refresh jobs:';
    RAISE NOTICE '  Hourly: SELECT observability.refresh_hourly_metrics_mv();';
    RAISE NOTICE '  Daily:  SELECT observability.refresh_daily_stats_mv();';
    RAISE NOTICE '============================================';
END;
$$;
