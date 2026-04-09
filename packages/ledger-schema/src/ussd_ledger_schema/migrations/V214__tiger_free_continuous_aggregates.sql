-- =============================================================================
-- Migration: V215__tiger_free_continuous_aggregates
-- Description: tiger_free: continuous_aggregates
-- Dependencies: V214
-- Generated: 2026-04-02 16:56:48 UTC
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- ============================================================================
-- TIMESCALEDB FREE EDITION - CONTINUOUS AGGREGATES
-- USSD Immutable Ledger v1.0 - Enterprise Grade
-- ============================================================================
-- License: Apache 2.0 (TimescaleDB Community Edition - FREE)
-- Purpose: Real-time materialized views using FREE continuous aggregates
-- Version: TimescaleDB 2.11+
-- ============================================================================
-- NOTE: Continuous aggregates are FREE in Apache 2.0 TimescaleDB
-- ============================================================================

-- =============================================================================
-- LEVEL 1: 1-MINUTE GRANULARITY (RAW → 1MIN)
-- =============================================================================

CREATE MATERIALIZED VIEW core.transaction_metrics_1min
WITH (timescaledb.continuous) AS
SELECT
    time_bucket('1 minute', committed_at) AS bucket,
    application_id,
    transaction_type_id,
    currency,
    COUNT(*) AS tx_count,
    SUM(amount) AS total_volume,
    SUM(fee_amount) AS total_fees,
    AVG(amount) AS avg_amount,
    MIN(amount) AS min_amount,
    MAX(amount) AS max_amount,
    COUNT(DISTINCT initiator_account_id) AS unique_users,
    SUM(CASE WHEN status = 'committed' THEN 1 ELSE 0 END) AS committed_count,
    SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END) AS failed_count,
    -- FREE functions: first/last
    first(committed_at, committed_at) AS first_tx_time,
    last(committed_at, committed_at) AS last_tx_time
FROM core.transaction_log
GROUP BY bucket, application_id, transaction_type_id, currency
WITH NO DATA;

-- Enable real-time aggregation (FREE feature)
ALTER MATERIALIZED VIEW core.transaction_metrics_1min 
SET (timescaledb.materialized_only = false);

-- Add refresh policy (FREE)
SELECT add_continuous_aggregate_policy('core.transaction_metrics_1min',
    start_offset => INTERVAL '3 hours',
    end_offset => INTERVAL '1 minute',
    schedule_interval => INTERVAL '1 minute'
);

COMMENT ON MATERIALIZED VIEW core.transaction_metrics_1min IS 
    '1-minute granularity transaction metrics (FREE continuous aggregate)';

-- =============================================================================
-- LEVEL 2: 1-HOUR FROM 1-MINUTE (1MIN → 1HOUR)
-- =============================================================================

CREATE MATERIALIZED VIEW core.transaction_metrics_1hour
WITH (timescaledb.continuous) AS
SELECT
    time_bucket('1 hour', bucket) AS bucket,
    application_id,
    transaction_type_id,
    currency,
    SUM(tx_count) AS tx_count,
    SUM(total_volume) AS total_volume,
    SUM(total_fees) AS total_fees,
    AVG(avg_amount) AS avg_amount,
    MIN(min_amount) AS min_amount,
    MAX(max_amount) AS max_amount,
    SUM(unique_users) AS unique_users,
    SUM(committed_count) AS committed_count,
    SUM(failed_count) AS failed_count
FROM core.transaction_metrics_1min
GROUP BY bucket, application_id, transaction_type_id, currency
WITH NO DATA;

ALTER MATERIALIZED VIEW core.transaction_metrics_1hour 
SET (timescaledb.materialized_only = false);

SELECT add_continuous_aggregate_policy('core.transaction_metrics_1hour',
    start_offset => INTERVAL '7 days',
    end_offset => INTERVAL '1 hour',
    schedule_interval => INTERVAL '1 hour'
);

COMMENT ON MATERIALIZED VIEW core.transaction_metrics_1hour IS 
    '1-hour granularity transaction metrics rolled up from 1-minute (FREE)';

-- =============================================================================
-- LEVEL 3: 1-DAY FROM 1-HOUR (1HOUR → 1DAY)
-- =============================================================================

CREATE MATERIALIZED VIEW core.transaction_metrics_1day
WITH (timescaledb.continuous) AS
SELECT
    time_bucket('1 day', bucket) AS bucket,
    application_id,
    transaction_type_id,
    currency,
    SUM(tx_count) AS tx_count,
    SUM(total_volume) AS total_volume,
    SUM(total_fees) AS total_fees,
    AVG(avg_amount) AS avg_amount,
    SUM(unique_users) AS unique_users,
    SUM(committed_count) AS committed_count,
    SUM(failed_count) AS failed_count
FROM core.transaction_metrics_1hour
GROUP BY bucket, application_id, transaction_type_id, currency
WITH NO DATA;

ALTER MATERIALIZED VIEW core.transaction_metrics_1day 
SET (timescaledb.materialized_only = false);

SELECT add_continuous_aggregate_policy('core.transaction_metrics_1day',
    start_offset => INTERVAL '90 days',
    end_offset => INTERVAL '1 day',
    schedule_interval => INTERVAL '1 day'
);

COMMENT ON MATERIALIZED VIEW core.transaction_metrics_1day IS 
    'Daily transaction metrics rolled up from hourly data (FREE)';

-- =============================================================================
-- ACCOUNT-LEVEL AGGREGATES (FREE)
-- =============================================================================

CREATE MATERIALIZED VIEW core.account_activity_hourly
WITH (timescaledb.continuous) AS
SELECT
    time_bucket('1 hour', committed_at) AS bucket,
    initiator_account_id,
    COUNT(*) AS tx_count,
    SUM(CASE WHEN direction = 'debit' THEN amount ELSE 0 END) AS total_debits,
    SUM(CASE WHEN direction = 'credit' THEN amount ELSE 0 END) AS total_credits,
    SUM(fee_amount) AS total_fees,
    COUNT(DISTINCT recipient_account_id) AS unique_counterparties,
    COUNT(DISTINCT currency) AS currencies_used,
    MIN(balance_after) AS min_balance,
    MAX(balance_after) AS max_balance,
    -- FREE function: last
    last(balance_after, committed_at) AS ending_balance
FROM core.transaction_log
WHERE status = 'committed'
GROUP BY bucket, initiator_account_id
WITH NO DATA;

ALTER MATERIALIZED VIEW core.account_activity_hourly 
SET (timescaledb.materialized_only = false);

SELECT add_continuous_aggregate_policy('core.account_activity_hourly',
    start_offset => INTERVAL '7 days',
    end_offset => INTERVAL '1 hour',
    schedule_interval => INTERVAL '1 hour'
);

COMMENT ON MATERIALIZED VIEW core.account_activity_hourly IS 
    'Hourly account activity summary using FREE continuous aggregates';

-- =============================================================================
-- FRAUD DETECTION AGGREGATES (FREE)
-- =============================================================================

CREATE MATERIALIZED VIEW core.fraud_pattern_detection
WITH (timescaledb.continuous) AS
SELECT
    time_bucket('15 minutes', committed_at) AS bucket,
    initiator_account_id,
    COUNT(*) AS tx_count,
    COUNT(DISTINCT recipient_account_id) AS unique_recipients,
    SUM(amount) AS total_amount,
    AVG(amount) AS avg_amount,
    STDDEV(amount) AS stddev_amount,
    MAX(amount) - MIN(amount) AS amount_range,
    COUNT(DISTINCT ip_address_hash) AS unique_ips,
    COUNT(DISTINCT device_fingerprint) AS unique_devices,
    COUNT(*)::FLOAT / NULLIF(EXTRACT(EPOCH FROM (MAX(committed_at) - MIN(committed_at))) / 60, 0) AS tx_per_minute
FROM core.transaction_log
GROUP BY bucket, initiator_account_id
WITH NO DATA;

ALTER MATERIALIZED VIEW core.fraud_pattern_detection 
SET (timescaledb.materialized_only = false);

SELECT add_continuous_aggregate_policy('core.fraud_pattern_detection',
    start_offset => INTERVAL '3 days',
    end_offset => INTERVAL '15 minutes',
    schedule_interval => INTERVAL '15 minutes'
);

COMMENT ON MATERIALIZED VIEW core.fraud_pattern_detection IS 
    'Real-time fraud pattern detection metrics (FREE continuous aggregate)';

-- =============================================================================
-- COMPLIANCE AUDIT AGGREGATES (FREE)
-- =============================================================================

CREATE MATERIALIZED VIEW compliance.audit_summary_hourly
WITH (timescaledb.continuous) AS
SELECT
    time_bucket('1 hour', event_timestamp) AS bucket,
    event_type,
    severity,
    COUNT(*) AS event_count,
    COUNT(DISTINCT user_id) AS unique_users,
    COUNT(DISTINCT session_id) AS unique_sessions
FROM compliance.pci_audit_events
GROUP BY bucket, event_type, severity
WITH NO DATA;

ALTER MATERIALIZED VIEW compliance.audit_summary_hourly 
SET (timescaledb.materialized_only = false);

SELECT add_continuous_aggregate_policy('compliance.audit_summary_hourly',
    start_offset => INTERVAL '7 days',
    end_offset => INTERVAL '1 hour',
    schedule_interval => INTERVAL '1 hour'
);

COMMENT ON MATERIALIZED VIEW compliance.audit_summary_hourly IS 
    'Hourly audit event summary for compliance reporting (FREE)';

-- =============================================================================
-- USSD SESSION ANALYTICS (FREE)
-- =============================================================================

CREATE MATERIALIZED VIEW ussd.session_analytics_hourly
WITH (timescaledb.continuous) AS
SELECT
    time_bucket('1 hour', created_at) AS bucket,
    application_id,
    shortcode,
    COUNT(*) AS sessions_created,
    COUNT(CASE WHEN session_status = 'completed' THEN 1 END) AS sessions_completed,
    COUNT(CASE WHEN session_status = 'abandoned' THEN 1 END) AS sessions_abandoned,
    AVG(EXTRACT(EPOCH FROM (ended_at - created_at))) AS avg_session_duration_sec,
    -- FREE functions
    first(created_at, created_at) AS first_session,
    last(ended_at, created_at) AS last_session
FROM ussd.session_history
GROUP BY bucket, application_id, shortcode
WITH NO DATA;

ALTER MATERIALIZED VIEW ussd.session_analytics_hourly 
SET (timescaledb.materialized_only = false);

SELECT add_continuous_aggregate_policy('ussd.session_analytics_hourly',
    start_offset => INTERVAL '3 days',
    end_offset => INTERVAL '1 hour',
    schedule_interval => INTERVAL '1 hour'
);

COMMENT ON MATERIALIZED VIEW ussd.session_analytics_hourly IS 
    'Hourly USSD session analytics using FREE continuous aggregates';

-- =============================================================================
-- VERIFICATION METRICS AGGREGATE (FREE)
-- =============================================================================

CREATE MATERIALIZED VIEW core.verification_metrics_hourly
WITH (timescaledb.continuous) AS
SELECT
    time_bucket('1 hour', performed_at) AS bucket,
    verification_type,
    COUNT(*) AS total_checks,
    COUNT(CASE WHEN passed THEN 1 END) AS passed_count,
    COUNT(CASE WHEN NOT passed THEN 1 END) AS failed_count,
    AVG(EXTRACT(EPOCH FROM (completed_at - started_at)) * 1000) AS avg_execution_ms,
    MIN(EXTRACT(EPOCH FROM (completed_at - started_at)) * 1000) AS min_execution_ms,
    MAX(EXTRACT(EPOCH FROM (completed_at - started_at)) * 1000) AS max_execution_ms
FROM core.verification_results
GROUP BY bucket, verification_type
WITH NO DATA;

ALTER MATERIALIZED VIEW core.verification_metrics_hourly 
SET (timescaledb.materialized_only = false);

SELECT add_continuous_aggregate_policy('core.verification_metrics_hourly',
    start_offset => INTERVAL '7 days',
    end_offset => INTERVAL '1 hour',
    schedule_interval => INTERVAL '1 hour'
);

COMMENT ON MATERIALIZED VIEW core.verification_metrics_hourly IS 
    'Hourly verification performance metrics (FREE continuous aggregate)';

-- =============================================================================
-- COMPRESSION ON CONTINUOUS AGGREGATES (FREE)
-- =============================================================================

-- Enable compression on continuous aggregates (FREE feature)
ALTER MATERIALIZED VIEW core.transaction_metrics_1hour 
SET (timescaledb.compress = true);

-- Add compression policy to continuous aggregate (FREE)
SELECT add_compression_policy('core.transaction_metrics_1hour', INTERVAL '30 days');

ALTER MATERIALIZED VIEW core.transaction_metrics_1day 
SET (timescaledb.compress = true);

SELECT add_compression_policy('core.transaction_metrics_1day', INTERVAL '90 days');

ALTER MATERIALIZED VIEW core.account_activity_hourly 
SET (timescaledb.compress = true);

SELECT add_compression_policy('core.account_activity_hourly', INTERVAL '30 days');

-- =============================================================================
-- JOIN-ENABLED CONTINUOUS AGGREGATE (FREE - TimescaleDB 2.10+)
-- =============================================================================

CREATE MATERIALIZED VIEW core.enriched_transaction_summary
WITH (timescaledb.continuous) AS
SELECT
    time_bucket('1 hour', t.committed_at) AS bucket,
    tt.transaction_type_code,
    tt.category AS transaction_category,
    c.country_code,
    COUNT(*) AS tx_count,
    SUM(t.amount) AS total_volume,
    AVG(t.amount) AS avg_amount,
    COUNT(DISTINCT t.initiator_account_id) AS unique_users
FROM core.transaction_log t
INNER JOIN core.transaction_types tt ON t.transaction_type_id = tt.type_id
INNER JOIN core.account_registry ar ON t.initiator_account_id = ar.account_id
INNER JOIN core.customers c ON ar.customer_id = c.customer_id
WHERE t.status = 'committed'
GROUP BY bucket, tt.transaction_type_code, tt.category, c.country_code
WITH NO DATA;

ALTER MATERIALIZED VIEW core.enriched_transaction_summary 
SET (timescaledb.materialized_only = false);

SELECT add_continuous_aggregate_policy('core.enriched_transaction_summary',
    start_offset => INTERVAL '7 days',
    end_offset => INTERVAL '1 hour',
    schedule_interval => INTERVAL '1 hour'
);

COMMENT ON MATERIALIZED VIEW core.enriched_transaction_summary IS 
    'Enriched transaction summary with JOIN support (FREE, TimescaleDB 2.10+)';

-- =============================================================================
-- MANAGEMENT PROCEDURES (FREE)
-- =============================================================================

-- Refresh all continuous aggregates manually
CREATE OR REPLACE PROCEDURE refresh_all_aggregates()
AS $$
BEGIN
    CALL refresh_continuous_aggregate('core.transaction_metrics_1min', NULL, NULL);
    CALL refresh_continuous_aggregate('core.transaction_metrics_1hour', NULL, NULL);
    CALL refresh_continuous_aggregate('core.transaction_metrics_1day', NULL, NULL);
    CALL refresh_continuous_aggregate('core.account_activity_hourly', NULL, NULL);
    CALL refresh_continuous_aggregate('core.fraud_pattern_detection', NULL, NULL);
    CALL refresh_continuous_aggregate('compliance.audit_summary_hourly', NULL, NULL);
    CALL refresh_continuous_aggregate('ussd.session_analytics_hourly', NULL, NULL);
    CALL refresh_continuous_aggregate('core.verification_metrics_hourly', NULL, NULL);
    CALL refresh_continuous_aggregate('core.enriched_transaction_summary', NULL, NULL);
END;
$$ LANGUAGE plpgsql;

COMMENT ON PROCEDURE refresh_all_aggregates() IS 
    'Manually refresh all continuous aggregates (FREE)';

-- =============================================================================
-- MONITORING VIEW (FREE)
-- =============================================================================

CREATE OR REPLACE VIEW monitoring.continuous_aggregate_stats_free AS
SELECT 
    cagg.view_schema || '.' || cagg.view_name AS view_name,
    cagg.materialization_hypertable_name,
    CASE WHEN cagg.materialized_only THEN 'Materialized Only' ELSE 'Real-time' END AS mode,
    h.compression_enabled AS has_compression,
    j.schedule_interval AS refresh_interval,
    j.config->>'start_offset' AS retention_start,
    j.config->>'end_offset' AS retention_end
FROM timescaledb_information.continuous_aggregates cagg
LEFT JOIN timescaledb_information.hypertables h ON h.hypertable_name = cagg.materialization_hypertable_name
LEFT JOIN timescaledb_information.jobs j ON j.hypertable_name = cagg.materialization_hypertable_name
    AND j.proc_name = 'policy_refresh_continuous_aggregate'
ORDER BY cagg.view_schema, cagg.view_name;

COMMENT ON VIEW monitoring.continuous_aggregate_stats_free IS 
    'Overview of all FREE continuous aggregate configurations';

-- =============================================================================
-- RETENTION POLICIES FOR CAGGS (FREE)
-- =============================================================================

-- Add retention policies to continuous aggregate materialization tables
SELECT add_retention_policy('core.transaction_metrics_1min', drop_after => INTERVAL '7 days');
SELECT add_retention_policy('core.transaction_metrics_1hour', drop_after => INTERVAL '90 days');
SELECT add_retention_policy('core.transaction_metrics_1day', drop_after => INTERVAL '2 years');
SELECT add_retention_policy('core.account_activity_hourly', drop_after => INTERVAL '90 days');
SELECT add_retention_policy('core.fraud_pattern_detection', drop_after => INTERVAL '30 days');
SELECT add_retention_policy('compliance.audit_summary_hourly', drop_after => INTERVAL '1 year');
SELECT add_retention_policy('ussd.session_analytics_hourly', drop_after => INTERVAL '90 days');
SELECT add_retention_policy('core.verification_metrics_hourly', drop_after => INTERVAL '90 days');

COMMIT;
