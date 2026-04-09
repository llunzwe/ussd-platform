-- =============================================================================
-- Migration: V219__timescale_aggregates
-- Description: timescale: aggregates
-- Dependencies: V218
-- Generated: 2026-04-02 16:56:49 UTC
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- =============================================================================
-- USSD KERNEL TIMESCALEDB OPTIMIZATION
-- Enterprise-Grade Immutable Ledger System
-- =============================================================================
-- FILENAME:    000_aggregates.sql
-- SCHEMA:      core
-- DESCRIPTION: TimescaleDB continuous aggregates for transaction patterns
--              and performance optimization
-- 
-- COMPLIANCE:  ISO 27001:2022
-- =============================================================================

-- =============================================================================
-- CONTINUOUS AGGREGATE: Hourly Transaction Summary
-- =============================================================================

CREATE MATERIALIZED VIEW core.hourly_transaction_summary
WITH (timescaledb.continuous) AS
SELECT
    time_bucket('1 hour', committed_at) AS bucket,
    application_id,
    transaction_type_id,
    currency,
    COUNT(*) AS transaction_count,
    SUM(CASE WHEN initiator_account_id IS NOT NULL THEN amount ELSE 0 END) AS total_debits,
    SUM(CASE WHEN beneficiary_account_id IS NOT NULL THEN amount ELSE 0 END) AS total_credits,
    SUM(amount) AS total_volume,
    AVG(amount) AS avg_transaction_amount,
    COUNT(DISTINCT initiator_account_id) AS unique_initiators,
    COUNT(DISTINCT beneficiary_account_id) AS unique_beneficiaries
FROM core.transaction_log
GROUP BY bucket, application_id, transaction_type_id, currency WITH NO DATA;

CREATE INDEX IF NOT EXISTS idx_hourly_summary_bucket ON core.hourly_transaction_summary(bucket DESC);

-- =============================================================================
-- CONTINUOUS AGGREGATE: Daily Account Activity
-- =============================================================================

CREATE MATERIALIZED VIEW core.daily_account_activity
WITH (timescaledb.continuous) AS
SELECT
    time_bucket('1 day', committed_at) AS activity_date,
    application_id,
    initiator_account_id AS account_id,
    currency,
    COUNT(*) AS transaction_count,
    SUM(CASE WHEN initiator_account_id IS NOT NULL THEN -amount ELSE amount END) AS net_flow,
    0::NUMERIC AS total_fees,  -- Fees tracked separately
    MIN(amount) AS min_amount,
    MAX(amount) AS max_amount
FROM core.transaction_log
GROUP BY activity_date, application_id, account_id, currency WITH NO DATA;

CREATE INDEX IF NOT EXISTS idx_daily_activity_account ON core.daily_account_activity(account_id, activity_date DESC);

-- =============================================================================
-- CONTINUOUS AGGREGATE: Failed Transaction Patterns
-- =============================================================================

CREATE MATERIALIZED VIEW core.failed_transaction_patterns
WITH (timescaledb.continuous) AS
SELECT
    time_bucket('1 hour', committed_at) AS bucket,
    application_id,
    rejection_code AS error_code,
    COUNT(*) AS failure_count,
    COUNT(DISTINCT initiator_account_id) AS affected_accounts
FROM core.transaction_log
WHERE status = 'failed'
GROUP BY bucket, application_id, rejection_code WITH NO DATA;

-- =============================================================================
-- POLICY: Refresh Aggregates
-- =============================================================================

SELECT add_continuous_aggregate_policy('core.hourly_transaction_summary',
    start_offset => INTERVAL '3 days',
    end_offset => INTERVAL '1 hour',
    schedule_interval => INTERVAL '1 hour');

SELECT add_continuous_aggregate_policy('core.daily_account_activity',
    start_offset => INTERVAL '30 days',
    end_offset => INTERVAL '1 day',
    schedule_interval => INTERVAL '1 day');

SELECT add_continuous_aggregate_policy('core.failed_transaction_patterns',
    start_offset => INTERVAL '7 days',
    end_offset => INTERVAL '1 hour',
    schedule_interval => INTERVAL '30 minutes');

-- =============================================================================
-- COMPRESSION POLICY: Transaction Log
-- =============================================================================

ALTER TABLE core.transaction_log SET (
    timescaledb.compress,
    timescaledb.compress_segmentby = 'application_id, initiator_account_id'
);

SELECT add_compression_policy('core.transaction_log', INTERVAL '7 days');

-- =============================================================================
-- RETENTION POLICY
-- =============================================================================

-- SELECT add_retention_policy('core.transaction_log', INTERVAL '7 years');
-- Note: Uncomment after confirming retention requirements

-- =============================================================================
-- END OF FILE
-- =============================================================================

COMMIT;
