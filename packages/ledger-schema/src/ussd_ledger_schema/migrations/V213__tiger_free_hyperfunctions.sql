-- =============================================================================
-- Migration: V214__tiger_free_hyperfunctions
-- Description: tiger_free: hyperfunctions
-- Dependencies: V213
-- Generated: 2026-04-02 16:56:48 UTC
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- ============================================================================
-- TIMESCALEDB FREE EDITION - HYPERFUNCTIONS
-- USSD Immutable Ledger v1.0 - Enterprise Grade
-- ============================================================================
-- License: Apache 2.0 (TimescaleDB Community Edition - FREE)
-- Purpose: Time-series analytics using FREE built-in functions only
-- Version: TimescaleDB 2.11+
-- ============================================================================
-- NOTE: Uses only FREE built-in functions:
--   - time_bucket()
--   - time_bucket_gapfill()
--   - first()
--   - last()
-- Does NOT use TimescaleDB Toolkit (separate extension)
-- ============================================================================

-- =============================================================================
-- TIME BUCKETING FUNCTIONS (FREE)
-- =============================================================================

-- Standard time bucketing for transaction aggregation
CREATE OR REPLACE FUNCTION core.get_transaction_volume_by_bucket(
    p_start_time TIMESTAMPTZ,
    p_end_time TIMESTAMPTZ,
    p_bucket_size INTERVAL DEFAULT '1 hour'
) RETURNS TABLE (
    bucket TIMESTAMPTZ,
    tx_count BIGINT,
    total_volume NUMERIC,
    avg_amount NUMERIC,
    min_amount NUMERIC,
    max_amount NUMERIC
) AS $$
BEGIN
    RETURN QUERY
    SELECT 
        time_bucket(p_bucket_size, committed_at) AS bucket,
        COUNT(*) AS tx_count,
        SUM(amount) AS total_volume,
        AVG(amount)::NUMERIC(19,4) AS avg_amount,
        MIN(amount) AS min_amount,
        MAX(amount) AS max_amount
    FROM core.transaction_log
    WHERE committed_at BETWEEN p_start_time AND p_end_time
      AND status = 'committed'
    GROUP BY bucket
    ORDER BY bucket;
END;
$$ LANGUAGE plpgsql STABLE;

COMMENT ON FUNCTION core.get_transaction_volume_by_bucket() IS 
    'Aggregate transaction volume using FREE time_bucket function';

-- =============================================================================
-- GAPFILLING FUNCTIONS (FREE)
-- =============================================================================

-- Detect gaps in transaction flow using FREE time_bucket_gapfill
CREATE OR REPLACE FUNCTION core.detect_transaction_gaps_free(
    p_start_time TIMESTAMPTZ,
    p_end_time TIMESTAMPTZ,
    p_bucket_interval INTERVAL DEFAULT '1 hour',
    p_expected_count BIGINT DEFAULT 1000
) RETURNS TABLE (
    bucket TIMESTAMPTZ,
    expected_count BIGINT,
    actual_count BIGINT,
    gap_severity TEXT
) AS $$
BEGIN
    RETURN QUERY
    SELECT 
        time_bucket_gapfill(p_bucket_interval, committed_at, p_start_time, p_end_time) AS bucket,
        p_expected_count AS expected_count,
        COUNT(*) AS actual_count,
        CASE 
            WHEN COUNT(*) = 0 THEN 'CRITICAL: No transactions'
            WHEN COUNT(*) < p_expected_count * 0.1 THEN 'HIGH: <10% of expected'
            WHEN COUNT(*) < p_expected_count * 0.5 THEN 'MEDIUM: <50% of expected'
            ELSE 'NORMAL'
        END AS gap_severity
    FROM core.transaction_log
    WHERE committed_at BETWEEN p_start_time AND p_end_time
    GROUP BY bucket
    HAVING COUNT(*) < p_expected_count
    ORDER BY bucket;
END;
$$ LANGUAGE plpgsql STABLE;

COMMENT ON FUNCTION core.detect_transaction_gaps_free() IS 
    'Detect gaps in transaction flow using FREE time_bucket_gapfill';

-- Account balance history with gap filling (LOCF pattern)
CREATE OR REPLACE FUNCTION core.get_account_balance_history(
    p_account_id BIGINT,
    p_start_time TIMESTAMPTZ,
    p_end_time TIMESTAMPTZ,
    p_bucket_interval INTERVAL DEFAULT '1 hour'
) RETURNS TABLE (
    bucket TIMESTAMPTZ,
    opening_balance NUMERIC,
    closing_balance NUMERIC,
    total_debits NUMERIC,
    total_credits NUMERIC,
    transaction_count BIGINT
) AS $$
BEGIN
    RETURN QUERY
    WITH bucketed AS (
        SELECT 
            time_bucket(p_bucket_interval, committed_at) AS bucket,
            balance_after,
            CASE WHEN direction = 'debit' THEN amount ELSE 0 END AS debit,
            CASE WHEN direction = 'credit' THEN amount ELSE 0 END AS credit
        FROM core.transaction_log
        WHERE initiator_account_id = p_account_id
          AND committed_at BETWEEN p_start_time AND p_end_time
          AND status = 'committed'
    ),
    aggregated AS (
        SELECT 
            bucket,
            -- FREE function: first() gets opening balance
            first(balance_after, bucket) AS opening_balance,
            -- FREE function: last() gets closing balance
            last(balance_after, bucket) AS closing_balance,
            SUM(debit) AS total_debits,
            SUM(credit) AS total_credits,
            COUNT(*) AS transaction_count
        FROM bucketed
        GROUP BY bucket
    )
    SELECT * FROM aggregated ORDER BY bucket;
END;
$$ LANGUAGE plpgsql STABLE;

COMMENT ON FUNCTION core.get_account_balance_history() IS 
    'Account balance history using FREE first() and last() functions';

-- =============================================================================
-- FIRST/LAST FUNCTIONS (FREE)
-- =============================================================================

-- Get first transaction for each account in a time period
CREATE OR REPLACE FUNCTION core.get_first_transactions(
    p_start_time TIMESTAMPTZ,
    p_end_time TIMESTAMPTZ,
    p_limit INTEGER DEFAULT 100
) RETURNS TABLE (
    account_id BIGINT,
    first_transaction_id BIGINT,
    first_transaction_time TIMESTAMPTZ,
    first_amount NUMERIC
) AS $$
BEGIN
    RETURN QUERY
    SELECT 
        initiator_account_id AS account_id,
        -- FREE function: first() with ordering
        first(transaction_id, committed_at) AS first_transaction_id,
        first(committed_at, committed_at) AS first_transaction_time,
        first(amount, committed_at) AS first_amount
    FROM core.transaction_log
    WHERE committed_at BETWEEN p_start_time AND p_end_time
      AND status = 'committed'
    GROUP BY initiator_account_id
    ORDER BY first_transaction_time
    LIMIT p_limit;
END;
$$ LANGUAGE plpgsql STABLE;

COMMENT ON FUNCTION core.get_first_transactions() IS 
    'Get first transaction per account using FREE first() function';

-- Get latest transaction state for each account
CREATE OR REPLACE FUNCTION core.get_latest_account_state(
    p_account_ids BIGINT[] DEFAULT NULL
) RETURNS TABLE (
    account_id BIGINT,
    latest_transaction_id BIGINT,
    latest_transaction_time TIMESTAMPTZ,
    current_balance NUMERIC,
    total_transactions BIGINT
) AS $$
BEGIN
    RETURN QUERY
    SELECT 
        initiator_account_id AS account_id,
        -- FREE function: last() gets most recent values
        last(transaction_id, committed_at) AS latest_transaction_id,
        last(committed_at, committed_at) AS latest_transaction_time,
        last(balance_after, committed_at) AS current_balance,
        COUNT(*) AS total_transactions
    FROM core.transaction_log
    WHERE status = 'committed'
      AND (p_account_ids IS NULL OR initiator_account_id = ANY(p_account_ids))
    GROUP BY initiator_account_id
    ORDER BY latest_transaction_time DESC;
END;
$$ LANGUAGE plpgsql STABLE;

COMMENT ON FUNCTION core.get_latest_account_state() IS 
    'Get latest account state using FREE last() function';

-- =============================================================================
-- SESSION ANALYTICS (FREE FUNCTIONS)
-- =============================================================================

-- USSD session duration analysis
CREATE OR REPLACE FUNCTION ussd.analyze_session_durations(
    p_start_time TIMESTAMPTZ,
    p_end_time TIMESTAMPTZ,
    p_bucket_interval INTERVAL DEFAULT '1 hour'
) RETURNS TABLE (
    bucket TIMESTAMPTZ,
    session_count BIGINT,
    avg_duration_seconds NUMERIC,
    min_duration_seconds INTEGER,
    max_duration_seconds INTEGER,
    first_session_start TIMESTAMPTZ,
    last_session_end TIMESTAMPTZ
) AS $$
BEGIN
    RETURN QUERY
    SELECT 
        time_bucket(p_bucket_interval, created_at) AS bucket,
        COUNT(*) AS session_count,
        AVG(EXTRACT(EPOCH FROM (ended_at - created_at)))::NUMERIC(10,2) AS avg_duration_seconds,
        MIN(EXTRACT(EPOCH FROM (ended_at - created_at)))::INTEGER AS min_duration_seconds,
        MAX(EXTRACT(EPOCH FROM (ended_at - created_at)))::INTEGER AS max_duration_seconds,
        -- FREE function: first()
        first(created_at, created_at) AS first_session_start,
        -- FREE function: last()
        last(ended_at, created_at) AS last_session_end
    FROM ussd.session_history
    WHERE created_at BETWEEN p_start_time AND p_end_time
      AND session_status IN ('completed', 'expired')
      AND ended_at IS NOT NULL
    GROUP BY bucket
    ORDER BY bucket;
END;
$$ LANGUAGE plpgsql STABLE;

COMMENT ON FUNCTION ussd.analyze_session_durations() IS 
    'Analyze USSD session durations using FREE time_bucket and first/last functions';

-- =============================================================================
-- HOURLY ROLLUP FUNCTION (FREE)
-- =============================================================================

-- Roll up transaction metrics by hour (foundation for continuous aggregates)
CREATE OR REPLACE FUNCTION core.calculate_hourly_metrics(
    p_date DATE
) RETURNS TABLE (
    hour TIMESTAMPTZ,
    application_id INTEGER,
    transaction_type_id INTEGER,
    tx_count BIGINT,
    total_volume NUMERIC,
    total_fees NUMERIC,
    unique_accounts BIGINT,
    first_tx_time TIMESTAMPTZ,
    last_tx_time TIMESTAMPTZ
) AS $$
DECLARE
    v_start TIMESTAMPTZ := p_date::TIMESTAMPTZ;
    v_end TIMESTAMPTZ := (p_date + 1)::TIMESTAMPTZ;
BEGIN
    RETURN QUERY
    SELECT 
        time_bucket('1 hour', committed_at) AS hour,
        t.application_id,
        t.transaction_type_id,
        COUNT(*) AS tx_count,
        SUM(t.amount) AS total_volume,
        SUM(t.fee_amount) AS total_fees,
        COUNT(DISTINCT t.initiator_account_id) AS unique_accounts,
        -- FREE functions
        first(t.committed_at, t.committed_at) AS first_tx_time,
        last(t.committed_at, t.committed_at) AS last_tx_time
    FROM core.transaction_log t
    WHERE t.committed_at >= v_start
      AND t.committed_at < v_end
      AND t.status = 'committed'
    GROUP BY hour, t.application_id, t.transaction_type_id
    ORDER BY hour, t.application_id, t.transaction_type_id;
END;
$$ LANGUAGE plpgsql STABLE;

COMMENT ON FUNCTION core.calculate_hourly_metrics() IS 
    'Calculate hourly metrics using FREE TimescaleDB functions';

-- =============================================================================
-- PATTERN DETECTION (PURE SQL - FREE)
-- =============================================================================

-- Detect velocity anomalies (transaction rate spikes)
CREATE OR REPLACE FUNCTION core.detect_velocity_anomalies(
    p_account_id BIGINT,
    p_lookback_hours INTEGER DEFAULT 24,
    p_threshold_multiplier NUMERIC DEFAULT 3.0
) RETURNS TABLE (
    hour TIMESTAMPTZ,
    tx_count BIGINT,
    hourly_avg NUMERIC,
    z_score NUMERIC,
    is_anomaly BOOLEAN
) AS $$
DECLARE
    v_mean NUMERIC;
    v_stddev NUMERIC;
BEGIN
    -- Calculate mean and standard deviation
    SELECT 
        AVG(hourly_count),
        STDDEV(hourly_count)
    INTO v_mean, v_stddev
    FROM (
        SELECT 
            time_bucket('1 hour', committed_at) AS hour,
            COUNT(*) AS hourly_count
        FROM core.transaction_log
        WHERE initiator_account_id = p_account_id
          AND committed_at >= NOW() - (p_lookback_hours || ' hours')::INTERVAL
          AND status = 'committed'
        GROUP BY hour
    ) hourly_stats;
    
    -- Return hours with anomalous activity
    RETURN QUERY
    SELECT 
        time_bucket('1 hour', committed_at) AS hour,
        COUNT(*) AS tx_count,
        v_mean AS hourly_avg,
        CASE 
            WHEN v_stddev > 0 THEN (COUNT(*) - v_mean) / v_stddev
            ELSE 0
        END AS z_score,
        CASE 
            WHEN v_stddev > 0 AND ABS((COUNT(*) - v_mean) / v_stddev) > p_threshold_multiplier 
            THEN true 
            ELSE false 
        END AS is_anomaly
    FROM core.transaction_log
    WHERE initiator_account_id = p_account_id
      AND committed_at >= NOW() - (p_lookback_hours || ' hours')::INTERVAL
      AND status = 'committed'
    GROUP BY hour
    HAVING CASE 
        WHEN v_stddev > 0 AND ABS((COUNT(*) - v_mean) / v_stddev) > p_threshold_multiplier 
        THEN true 
        ELSE false 
    END = true
    ORDER BY hour DESC;
END;
$$ LANGUAGE plpgsql STABLE;

COMMENT ON FUNCTION core.detect_velocity_anomalies() IS 
    'Detect transaction velocity anomalies using standard SQL statistics (FREE)';

-- =============================================================================
-- RETENTION ANALYSIS (FREE)
-- =============================================================================

-- Analyze data retention and chunk status
CREATE OR REPLACE FUNCTION core.analyze_retention_status()
RETURNS TABLE (
    hypertable_name TEXT,
    oldest_chunk TIMESTAMPTZ,
    newest_chunk TIMESTAMPTZ,
    total_chunks BIGINT,
    compressed_chunks BIGINT,
    uncompressed_chunks BIGINT,
    uncompressed_size TEXT,
    compressed_size TEXT,
    compression_ratio NUMERIC
) AS $$
BEGIN
    RETURN QUERY
    SELECT 
        h.hypertable_name::TEXT,
        MIN(c.range_start) AS oldest_chunk,
        MAX(c.range_end) AS newest_chunk,
        COUNT(*)::BIGINT AS total_chunks,
        COUNT(CASE WHEN c.is_compressed THEN 1 END)::BIGINT AS compressed_chunks,
        COUNT(CASE WHEN NOT c.is_compressed THEN 1 END)::BIGINT AS uncompressed_chunks,
        pg_size_pretty(SUM(CASE WHEN NOT c.is_compressed THEN c.before_compression_total_bytes ELSE 0 END)) AS uncompressed_size,
        pg_size_pretty(SUM(CASE WHEN c.is_compressed THEN c.after_compression_total_bytes ELSE 0 END)) AS compressed_size,
        ROUND(
            SUM(c.before_compression_total_bytes)::NUMERIC / 
            NULLIF(SUM(c.after_compression_total_bytes), 0), 
            2
        ) AS compression_ratio
    FROM timescaledb_information.hypertables h
    JOIN timescaledb_information.chunks c ON c.hypertable_name = h.hypertable_name
    GROUP BY h.hypertable_name
    ORDER BY h.hypertable_name;
END;
$$ LANGUAGE plpgsql;

COMMENT ON FUNCTION core.analyze_retention_status() IS 
    'Analyze data retention and compression status using FREE system views';

-- =============================================================================
-- SYSTEM HEALTH METRICS (FREE)
-- =============================================================================

-- Calculate system health metrics using FREE functions
CREATE OR REPLACE FUNCTION core.get_system_health_metrics_free(
    p_start_time TIMESTAMPTZ,
    p_end_time TIMESTAMPTZ,
    p_bucket_interval INTERVAL DEFAULT '5 minutes'
) RETURNS TABLE (
    bucket TIMESTAMPTZ,
    total_events BIGINT,
    error_events BIGINT,
    success_rate NUMERIC,
    first_event TIMESTAMPTZ,
    last_event TIMESTAMPTZ
) AS $$
BEGIN
    RETURN QUERY
    SELECT 
        time_bucket_gapfill(p_bucket_interval, occurred_at, p_start_time, p_end_time) AS bucket,
        COUNT(*) AS total_events,
        COUNT(CASE WHEN status = 'failed' OR status = 'error' THEN 1 END) AS error_events,
        ROUND(
            100.0 * COUNT(CASE WHEN status = 'success' OR status = 'completed' THEN 1 END) / 
            NULLIF(COUNT(*), 0), 
            2
        ) AS success_rate,
        first(occurred_at, occurred_at) AS first_event,
        last(occurred_at, occurred_at) AS last_event
    FROM ussd.transaction_events
    WHERE occurred_at BETWEEN p_start_time AND p_end_time
    GROUP BY bucket
    ORDER BY bucket;
END;
$$ LANGUAGE plpgsql STABLE;

COMMENT ON FUNCTION core.get_system_health_metrics_free() IS 
    'Calculate system health metrics using FREE TimescaleDB functions';

-- =============================================================================
-- DAILY SUMMARY FUNCTION (FREE)
-- =============================================================================

-- Generate daily summary report
CREATE OR REPLACE FUNCTION core.generate_daily_summary(p_date DATE)
RETURNS TABLE (
    metric_name TEXT,
    metric_value NUMERIC,
    details TEXT
) AS $$
DECLARE
    v_start TIMESTAMPTZ := p_date::TIMESTAMPTZ;
    v_end TIMESTAMPTZ := (p_date + 1)::TIMESTAMPTZ;
BEGIN
    -- Total transactions
    RETURN QUERY
    SELECT 
        'Total Transactions'::TEXT,
        COUNT(*)::NUMERIC,
        'All committed transactions'::TEXT
    FROM core.transaction_log
    WHERE committed_at >= v_start AND committed_at < v_end AND status = 'committed';
    
    -- Total volume
    RETURN QUERY
    SELECT 
        'Total Volume'::TEXT,
        SUM(amount)::NUMERIC,
        'Sum of all transaction amounts'::TEXT
    FROM core.transaction_log
    WHERE committed_at >= v_start AND committed_at < v_end AND status = 'committed';
    
    -- Average transaction amount
    RETURN QUERY
    SELECT 
        'Average Transaction Amount'::TEXT,
        AVG(amount)::NUMERIC,
        'Mean transaction size'::TEXT
    FROM core.transaction_log
    WHERE committed_at >= v_start AND committed_at < v_end AND status = 'committed';
    
    -- Unique accounts
    RETURN QUERY
    SELECT 
        'Unique Active Accounts'::TEXT,
        COUNT(DISTINCT initiator_account_id)::NUMERIC,
        'Distinct accounts with transactions'::TEXT
    FROM core.transaction_log
    WHERE committed_at >= v_start AND committed_at < v_end AND status = 'committed';
    
    -- Peak hour transactions
    RETURN QUERY
    SELECT 
        'Peak Hour Transactions'::TEXT,
        MAX(hourly_count)::NUMERIC,
        'Maximum transactions in a single hour'::TEXT
    FROM (
        SELECT COUNT(*) AS hourly_count
        FROM core.transaction_log
        WHERE committed_at >= v_start AND committed_at < v_end AND status = 'committed'
        GROUP BY time_bucket('1 hour', committed_at)
    ) hourly;
END;
$$ LANGUAGE plpgsql STABLE;

COMMENT ON FUNCTION core.generate_daily_summary() IS 
    'Generate daily summary report using FREE functions';

COMMIT;
