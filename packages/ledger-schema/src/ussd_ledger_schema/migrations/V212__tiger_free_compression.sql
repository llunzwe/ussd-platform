-- =============================================================================
-- Migration: V213__tiger_free_compression
-- Description: tiger_free: compression
-- Dependencies: V212
-- Generated: 2026-04-02 16:56:48 UTC
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- ============================================================================
-- TIMESCALEDB FREE EDITION - COMPRESSION IMPLEMENTATION
-- USSD Immutable Ledger v1.0 - Enterprise Grade
-- ============================================================================
-- License: Apache 2.0 (TimescaleDB Community Edition - FREE)
-- Purpose: Optimize storage using FREE compression features only
-- Version: TimescaleDB 2.11+
-- ============================================================================
-- NOTE: This uses the LEGACY (FREE) compression API, NOT Hypercore (Enterprise)
-- ============================================================================

-- =============================================================================
-- COMPRESSION POLICY CONFIGURATION
-- =============================================================================

-- Core transaction log - FREE compression
-- Compress after 30 days, segment by frequently filtered columns
ALTER TABLE core.transaction_log SET (
    timescaledb.compress,
    timescaledb.compress_segmentby = 'application_id, initiator_account_id, transaction_type_id',
    timescaledb.compress_orderby = 'committed_at DESC, chain_sequence ASC'
);

-- Add compression policy (FREE feature)
SELECT add_compression_policy('core.transaction_log', INTERVAL '30 days');

COMMENT ON TABLE core.transaction_log IS 
    'Transaction ledger with FREE TimescaleDB compression (Apache 2.0)';

-- =============================================================================
-- AUDIT TRAIL - LONG-TERM RETENTION WITH COMPRESSION
-- =============================================================================

ALTER TABLE core.audit_trail SET (
    timescaledb.compress,
    timescaledb.compress_segmentby = 'table_name, action_type, performed_by',
    timescaledb.compress_orderby = 'created_at DESC'
);

SELECT add_compression_policy('core.audit_trail', INTERVAL '90 days');

-- =============================================================================
-- MOVEMENT POSTINGS - FINANCIAL DATA
-- =============================================================================

ALTER TABLE core.movement_postings SET (
    timescaledb.compress,
    timescaledb.compress_segmentby = 'account_id, posting_type, currency',
    timescaledb.compress_orderby = 'accounting_date DESC, movement_id DESC'
);

SELECT add_compression_policy('core.movement_postings', INTERVAL '90 days');

-- =============================================================================
-- VERIFICATION RESULTS
-- =============================================================================

ALTER TABLE core.verification_results SET (
    timescaledb.compress,
    timescaledb.compress_segmentby = 'verification_type, passed',
    timescaledb.compress_orderby = 'performed_at DESC'
);

SELECT add_compression_policy('core.verification_results', INTERVAL '7 days');

-- =============================================================================
-- COMPLIANCE TABLES
-- =============================================================================

-- PCI Audit Events
ALTER TABLE compliance.pci_audit_events SET (
    timescaledb.compress,
    timescaledb.compress_segmentby = 'event_type, severity',
    timescaledb.compress_orderby = 'event_timestamp DESC'
);

SELECT add_compression_policy('compliance.pci_audit_events', INTERVAL '90 days');

-- AML Alerts
ALTER TABLE compliance.aml_alerts SET (
    timescaledb.compress,
    timescaledb.compress_segmentby = 'alert_status, risk_level',
    timescaledb.compress_orderby = 'detected_at DESC'
);

SELECT add_compression_policy('compliance.aml_alerts', INTERVAL '30 days');

-- =============================================================================
-- SECURITY TABLES
-- =============================================================================

ALTER TABLE security.key_access_log SET (
    timescaledb.compress,
    timescaledb.compress_segmentby = 'key_id, access_type, success',
    timescaledb.compress_orderby = 'accessed_at DESC'
);

SELECT add_compression_policy('security.key_access_log', INTERVAL '30 days');

-- =============================================================================
-- USSD GATEWAY TABLES
-- =============================================================================

-- Session history
ALTER TABLE ussd.session_history SET (
    timescaledb.compress,
    timescaledb.compress_segmentby = 'msisdn, session_status, application_id',
    timescaledb.compress_orderby = 'created_at DESC'
);

SELECT add_compression_policy('ussd.session_history', INTERVAL '7 days');

-- Session events
ALTER TABLE ussd.session_events SET (
    timescaledb.compress,
    timescaledb.compress_segmentby = 'event_type',
    timescaledb.compress_orderby = 'created_at DESC'
);

SELECT add_compression_policy('ussd.session_events', INTERVAL '7 days');

-- Transaction events
ALTER TABLE ussd.transaction_events SET (
    timescaledb.compress,
    timescaledb.compress_segmentby = 'event_type, status',
    timescaledb.compress_orderby = 'occurred_at DESC'
);

SELECT add_compression_policy('ussd.transaction_events', INTERVAL '7 days');

-- Fingerprint events
ALTER TABLE ussd.fingerprint_events SET (
    timescaledb.compress,
    timescaledb.compress_segmentby = 'device_id, risk_level',
    timescaledb.compress_orderby = 'occurred_at DESC'
);

SELECT add_compression_policy('ussd.fingerprint_events', INTERVAL '30 days');

-- Device risk events
ALTER TABLE ussd.device_risk_events SET (
    timescaledb.compress,
    timescaledb.compress_segmentby = 'device_fingerprint_id, risk_level',
    timescaledb.compress_orderby = 'created_at DESC'
);

SELECT add_compression_policy('ussd.device_risk_events', INTERVAL '30 days');

-- Route access logs
ALTER TABLE ussd.route_access_logs SET (
    timescaledb.compress,
    timescaledb.compress_segmentby = 'shortcode, response_status',
    timescaledb.compress_orderby = 'routed_at DESC'
);

SELECT add_compression_policy('ussd.route_access_logs', INTERVAL '7 days');

-- =============================================================================
-- APP TABLES
-- =============================================================================

-- Inference log
ALTER TABLE app.inference_log SET (
    timescaledb.compress,
    timescaledb.compress_segmentby = 'model_id, prediction_type',
    timescaledb.compress_orderby = 'requested_at DESC'
);

SELECT add_compression_policy('app.inference_log', INTERVAL '30 days');

-- Feature flag evaluations
ALTER TABLE app.feature_flag_evaluations SET (
    timescaledb.compress,
    timescaledb.compress_segmentby = 'flag_name, evaluation_result',
    timescaledb.compress_orderby = 'evaluated_at DESC'
);

SELECT add_compression_policy('app.feature_flag_evaluations', INTERVAL '7 days');

-- Matching results
ALTER TABLE app.matching_results SET (
    timescaledb.compress,
    timescaledb.compress_segmentby = 'rule_id, matched',
    timescaledb.compress_orderby = 'created_at DESC'
);

SELECT add_compression_policy('app.matching_results', INTERVAL '30 days');

-- =============================================================================
-- OPERATIONAL TABLES
-- =============================================================================

-- Notification queue
ALTER TABLE operational.notification_queue SET (
    timescaledb.compress,
    timescaledb.compress_segmentby = 'notification_type, status',
    timescaledb.compress_orderby = 'created_at DESC'
);

SELECT add_compression_policy('operational.notification_queue', INTERVAL '7 days');

-- Notification delivery log
ALTER TABLE operational.notification_delivery_log SET (
    timescaledb.compress,
    timescaledb.compress_segmentby = 'delivery_status, channel',
    timescaledb.compress_orderby = 'sent_at DESC'
);

SELECT add_compression_policy('operational.notification_delivery_log', INTERVAL '30 days');

-- Rate limit violations
ALTER TABLE operational.rate_limit_violations SET (
    timescaledb.compress,
    timescaledb.compress_segmentby = 'limit_type, violation_type',
    timescaledb.compress_orderby = 'occurred_at DESC'
);

SELECT add_compression_policy('operational.rate_limit_violations', INTERVAL '90 days');

-- =============================================================================
-- FREE COMPRESSION MONITORING
-- =============================================================================

-- View compression statistics (FREE)
CREATE OR REPLACE VIEW monitoring.compression_stats_free AS
SELECT 
    h.hypertable_name,
    h.compression_enabled,
    h.compression_segmentby AS segment_by_columns,
    h.compression_orderby AS order_by_columns,
    COUNT(c.chunk_name) AS total_chunks,
    COUNT(CASE WHEN c.is_compressed THEN 1 END) AS compressed_chunks,
    COUNT(CASE WHEN c.is_compressed THEN 1 END) * 100.0 / NULLIF(COUNT(c.chunk_name), 0) AS compression_rate_pct,
    pg_size_pretty(SUM(c.before_compression_total_bytes)) AS uncompressed_size,
    pg_size_pretty(SUM(c.after_compression_total_bytes)) AS compressed_size,
    CASE 
        WHEN SUM(c.after_compression_total_bytes) > 0 
        THEN ROUND(SUM(c.before_compression_total_bytes)::NUMERIC / SUM(c.after_compression_total_bytes), 2)
        ELSE 0 
    END AS compression_ratio,
    pg_size_pretty(SUM(c.before_compression_total_bytes) - SUM(c.after_compression_total_bytes)) AS space_saved
FROM timescaledb_information.hypertables h
LEFT JOIN timescaledb_information.chunks c ON c.hypertable_name = h.hypertable_name
WHERE h.compression_enabled = true
GROUP BY h.hypertable_name, h.compression_enabled, h.compression_segmentby, h.compression_orderby
ORDER BY compression_ratio DESC;

COMMENT ON VIEW monitoring.compression_stats_free IS 
    'Monitor compression statistics using FREE TimescaleDB Community Edition';

-- =============================================================================
-- MANUAL COMPRESSION PROCEDURES (FREE)
-- =============================================================================

-- Manually compress specific chunks (FREE)
CREATE OR REPLACE PROCEDURE compress_old_chunks(
    p_hypertable_name TEXT,
    p_older_than INTERVAL
)
AS $$
DECLARE
    v_chunk RECORD;
    v_compressed_count INT := 0;
BEGIN
    FOR v_chunk IN 
        SELECT chunk_schema, chunk_name, range_end
        FROM timescaledb_information.chunks
        WHERE hypertable_name = p_hypertable_name
          AND is_compressed = false
          AND range_end < NOW() - p_older_than
        ORDER BY range_end
    LOOP
        EXECUTE format('SELECT compress_chunk(%L.%L::regclass)',
            v_chunk.chunk_schema, v_chunk.chunk_name);
        
        v_compressed_count := v_compressed_count + 1;
        
        -- Log compression
        RAISE NOTICE 'Compressed chunk: %.% (ended: %)',
            v_chunk.chunk_schema, v_chunk.chunk_name, v_chunk.range_end;
    END LOOP;
    
    RAISE NOTICE 'Compression completed: % chunks compressed', v_compressed_count;
END;
$$ LANGUAGE plpgsql;

COMMENT ON PROCEDURE compress_old_chunks IS 
    'Manually compress chunks older than specified interval (FREE feature)';

-- Decompress chunks for modification (FREE)
CREATE OR REPLACE PROCEDURE decompress_chunks_for_update(
    p_hypertable_name TEXT,
    p_start_time TIMESTAMPTZ,
    p_end_time TIMESTAMPTZ
)
AS $$
DECLARE
    v_chunk RECORD;
BEGIN
    FOR v_chunk IN 
        SELECT chunk_schema, chunk_name
        FROM timescaledb_information.chunks
        WHERE hypertable_name = p_hypertable_name
          AND is_compressed = true
          AND range_start <= p_end_time
          AND range_end >= p_start_time
    LOOP
        EXECUTE format('SELECT decompress_chunk(%L.%L::regclass)',
            v_chunk.chunk_schema, v_chunk.chunk_name);
        
        RAISE NOTICE 'Decompressed chunk: %.% for update',
            v_chunk.chunk_schema, v_chunk.chunk_name;
    END LOOP;
END;
$$ LANGUAGE plpgsql;

COMMENT ON PROCEDURE decompress_chunks_for_update IS 
    'Decompress chunks for data modification (FREE feature)';

-- =============================================================================
-- REORDERING FOR OPTIMIZATION (FREE)
-- =============================================================================

-- Reorder chunks for better compression (FREE)
CREATE OR REPLACE PROCEDURE reorder_chunks_for_compression(
    p_hypertable_name TEXT,
    p_older_than INTERVAL DEFAULT INTERVAL '7 days'
)
AS $$
DECLARE
    v_chunk RECORD;
BEGIN
    FOR v_chunk IN 
        SELECT chunk_schema, chunk_name
        FROM timescaledb_information.chunks
        WHERE hypertable_name = p_hypertable_name
          AND is_compressed = false
          AND range_end < NOW() - p_older_than
        ORDER BY range_end DESC
        LIMIT 10
    LOOP
        -- Reorder based on segmentby columns for better compression
        EXECUTE format(
            'CLUSTER %I.%I USING idx_%s_account_time',
            v_chunk.chunk_schema, v_chunk.chunk_name, p_hypertable_name
        );
        
        RAISE NOTICE 'Reordered chunk: %.%', v_chunk.chunk_schema, v_chunk.chunk_name;
    END LOOP;
END;
$$ LANGUAGE plpgsql;

COMMENT ON PROCEDURE reorder_chunks_for_compression IS 
    'Reorder chunks to improve compression ratios (FREE feature)';

-- =============================================================================
-- VERIFICATION FUNCTION
-- =============================================================================

CREATE OR REPLACE FUNCTION verify_free_compression_setup()
RETURNS TABLE (
    hypertable_name TEXT,
    compression_enabled BOOLEAN,
    segmentby_columns TEXT,
    orderby_columns TEXT,
    policy_exists BOOLEAN,
    estimated_savings TEXT
) AS $$
BEGIN
    RETURN QUERY
    SELECT 
        h.hypertable_name::TEXT,
        h.compression_enabled,
        h.compression_segmentby AS segmentby_columns,
        h.compression_orderby AS orderby_columns,
        EXISTS (
            SELECT 1 FROM timescaledb_information.jobs j 
            WHERE j.hypertable_name = h.hypertable_name 
            AND j.proc_name = 'policy_compression'
        ) AS policy_exists,
        pg_size_pretty(
            SUM(CASE WHEN c.is_compressed 
                THEN c.before_compression_total_bytes - c.after_compression_total_bytes 
                ELSE 0 END)
        ) AS estimated_savings
    FROM timescaledb_information.hypertables h
    LEFT JOIN timescaledb_information.chunks c ON c.hypertable_name = h.hypertable_name
    WHERE h.compression_enabled = true
    GROUP BY h.hypertable_name, h.compression_enabled, h.compression_segmentby, h.compression_orderby
    ORDER BY h.hypertable_name;
END;
$$ LANGUAGE plpgsql;

COMMENT ON FUNCTION verify_free_compression_setup() IS 
    'Verify FREE compression configuration (Apache 2.0 TimescaleDB)';

COMMIT;
