-- =============================================================================
-- Migration: V218__tiger_free_integration_main_schema
-- Description: tiger_free: integration_main_schema
-- Dependencies: V217
-- Generated: 2026-04-02 16:56:49 UTC
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- ============================================================================
-- TIMESCALEDB FREE EDITION - MAIN SCHEMA INTEGRATION
-- USSD Immutable Ledger v1.0
-- ============================================================================
-- Purpose: Apply FREE TimescaleDB features to main schema tables
-- License: Apache 2.0 (TimescaleDB Community Edition - FREE)
-- Prerequisites: 
--   - core.generate_hash() function must exist
--   - core.precise_now() function must exist
--   - Tables already converted to hypertables
-- ============================================================================

-- =============================================================================
-- STEP 1: Verify Prerequisites
-- =============================================================================
DO $$
BEGIN
    -- Check generate_hash function
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.routines 
        WHERE routine_schema = 'core' AND routine_name = 'generate_hash'
    ) THEN
        RAISE EXCEPTION 'Prerequisite missing: core.generate_hash() function. Run 000_core_utilities.sql first.';
    END IF;
    
    -- Check precise_now function
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.routines 
        WHERE routine_schema = 'core' AND routine_name = 'precise_now'
    ) THEN
        RAISE EXCEPTION 'Prerequisite missing: core.precise_now() function. Run 000_core_utilities.sql first.';
    END IF;
    
    RAISE NOTICE 'Prerequisites verified: core.generate_hash() and core.precise_now() exist';
END $$;

-- =============================================================================
-- STEP 2: Apply FREE Compression to Core Tables
-- =============================================================================

-- Core: transaction_log (compress after 30 days)
-- Note: Uses legacy FREE compression API
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.tables 
               WHERE table_schema = 'core' AND table_name = 'transaction_log') THEN
        
        -- Enable compression (FREE API)
        ALTER TABLE core.transaction_log SET (
            timescaledb.compress,
            timescaledb.compress_segmentby = 'application_id, initiator_account_id, transaction_type_id',
            timescaledb.compress_orderby = 'committed_at DESC, chain_sequence ASC'
        );
        
        -- Add compression policy (FREE)
        PERFORM add_compression_policy('core.transaction_log', INTERVAL '30 days');
        
        RAISE NOTICE 'Applied FREE compression to core.transaction_log';
    END IF;
END $$;

-- Core: audit_trail (compress after 90 days)
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.tables 
               WHERE table_schema = 'core' AND table_name = 'audit_trail') THEN
        
        ALTER TABLE core.audit_trail SET (
            timescaledb.compress,
            timescaledb.compress_segmentby = 'audit_category, table_name, actor_account_id',
            timescaledb.compress_orderby = 'created_at DESC'
        );
        
        PERFORM add_compression_policy('core.audit_trail', INTERVAL '90 days');
        
        RAISE NOTICE 'Applied FREE compression to core.audit_trail';
    END IF;
END $$;

-- Core: movement_postings (compress after 90 days)
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.tables 
               WHERE table_schema = 'core' AND table_name = 'movement_postings') THEN
        
        ALTER TABLE core.movement_postings SET (
            timescaledb.compress,
            timescaledb.compress_segmentby = 'account_id, currency, posting_type',
            timescaledb.compress_orderby = 'accounting_date DESC, movement_id DESC'
        );
        
        PERFORM add_compression_policy('core.movement_postings', INTERVAL '90 days');
        
        RAISE NOTICE 'Applied FREE compression to core.movement_postings';
    END IF;
END $$;

-- Core: integrity_violations (compress after 30 days)
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.tables 
               WHERE table_schema = 'core' AND table_name = 'integrity_violations') THEN
        
        ALTER TABLE core.integrity_violations SET (
            timescaledb.compress,
            timescaledb.compress_segmentby = 'violation_type, table_name',
            timescaledb.compress_orderby = 'attempted_at DESC'
        );
        
        PERFORM add_compression_policy('core.integrity_violations', INTERVAL '30 days');
        
        RAISE NOTICE 'Applied FREE compression to core.integrity_violations';
    END IF;
END $$;

-- =============================================================================
-- STEP 3: Apply FREE Compression to USSD Tables
-- =============================================================================

-- USSD: session_history (compress after 7 days)
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.tables 
               WHERE table_schema = 'ussd' AND table_name = 'session_history') THEN
        
        ALTER TABLE ussd.session_history SET (
            timescaledb.compress,
            timescaledb.compress_segmentby = 'msisdn, session_status, application_id',
            timescaledb.compress_orderby = 'created_at DESC'
        );
        
        PERFORM add_compression_policy('ussd.session_history', INTERVAL '7 days');
        
        RAISE NOTICE 'Applied FREE compression to ussd.session_history';
    END IF;
END $$;

-- USSD: session_events (compress after 7 days)
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.tables 
               WHERE table_schema = 'ussd' AND table_name = 'session_events') THEN
        
        ALTER TABLE ussd.session_events SET (
            timescaledb.compress,
            timescaledb.compress_segmentby = 'event_type',
            timescaledb.compress_orderby = 'created_at DESC'
        );
        
        PERFORM add_compression_policy('ussd.session_events', INTERVAL '7 days');
        
        RAISE NOTICE 'Applied FREE compression to ussd.session_events';
    END IF;
END $$;

-- =============================================================================
-- STEP 4: Apply FREE Compression to Compliance Tables
-- =============================================================================

-- Compliance: pci_audit_events (if exists)
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.tables 
               WHERE table_schema = 'compliance' AND table_name = 'pci_audit_events') THEN
        
        ALTER TABLE compliance.pci_audit_events SET (
            timescaledb.compress,
            timescaledb.compress_segmentby = 'event_type, severity',
            timescaledb.compress_orderby = 'event_timestamp DESC'
        );
        
        PERFORM add_compression_policy('compliance.pci_audit_events', INTERVAL '90 days');
        
        RAISE NOTICE 'Applied FREE compression to compliance.pci_audit_events';
    END IF;
END $$;

-- =============================================================================
-- STEP 5: Add FREE Retention Policies
-- =============================================================================

-- Retention for core tables
DO $$
BEGIN
    -- transaction_log: 7 years (regulatory)
    IF EXISTS (SELECT 1 FROM information_schema.tables 
               WHERE table_schema = 'core' AND table_name = 'transaction_log') THEN
        PERFORM add_retention_policy('core.transaction_log', drop_after => INTERVAL '7 years');
        RAISE NOTICE 'Added retention policy to core.transaction_log (7 years)';
    END IF;
    
    -- audit_trail: 7 years (regulatory)
    IF EXISTS (SELECT 1 FROM information_schema.tables 
               WHERE table_schema = 'core' AND table_name = 'audit_trail') THEN
        PERFORM add_retention_policy('core.audit_trail', drop_after => INTERVAL '7 years');
        RAISE NOTICE 'Added retention policy to core.audit_trail (7 years)';
    END IF;
    
    -- movement_postings: 10 years (financial)
    IF EXISTS (SELECT 1 FROM information_schema.tables 
               WHERE table_schema = 'core' AND table_name = 'movement_postings') THEN
        PERFORM add_retention_policy('core.movement_postings', drop_after => INTERVAL '10 years');
        RAISE NOTICE 'Added retention policy to core.movement_postings (10 years)';
    END IF;
    
    -- integrity_violations: 3 years (security)
    IF EXISTS (SELECT 1 FROM information_schema.tables 
               WHERE table_schema = 'core' AND table_name = 'integrity_violations') THEN
        PERFORM add_retention_policy('core.integrity_violations', drop_after => INTERVAL '3 years');
        RAISE NOTICE 'Added retention policy to core.integrity_violations (3 years)';
    END IF;
END $$;

-- Retention for USSD tables
DO $$
BEGIN
    -- session_history: 2 years
    IF EXISTS (SELECT 1 FROM information_schema.tables 
               WHERE table_schema = 'ussd' AND table_name = 'session_history') THEN
        PERFORM add_retention_policy('ussd.session_history', drop_after => INTERVAL '2 years');
        RAISE NOTICE 'Added retention policy to ussd.session_history (2 years)';
    END IF;
    
    -- session_events: 1 year
    IF EXISTS (SELECT 1 FROM information_schema.tables 
               WHERE table_schema = 'ussd' AND table_name = 'session_events') THEN
        PERFORM add_retention_policy('ussd.session_events', drop_after => INTERVAL '1 year');
        RAISE NOTICE 'Added retention policy to ussd.session_events (1 year)';
    END IF;
END $$;

-- =============================================================================
-- STEP 6: Add BRIN Indexes for Time-Series Optimization (FREE)
-- =============================================================================

-- BRIN index for transaction_log (FREE PostgreSQL feature)
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.tables 
               WHERE table_schema = 'core' AND table_name = 'transaction_log') THEN
        
        CREATE INDEX IF NOT EXISTS idx_transaction_log_brin 
        ON core.transaction_log USING BRIN (committed_at)
        WITH (pages_per_range = 128);
        
        RAISE NOTICE 'Added BRIN index to core.transaction_log';
    END IF;
END $$;

-- BRIN index for audit_trail
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.tables 
               WHERE table_schema = 'core' AND table_name = 'audit_trail') THEN
        
        CREATE INDEX IF NOT EXISTS idx_audit_trail_brin 
        ON core.audit_trail USING BRIN (created_at)
        WITH (pages_per_range = 128);
        
        RAISE NOTICE 'Added BRIN index to core.audit_trail';
    END IF;
END $$;

-- =============================================================================
-- STEP 7: Create Monitoring Views
-- =============================================================================

-- View: Compression statistics
CREATE OR REPLACE VIEW monitoring.compression_stats AS
SELECT 
    h.hypertable_name::TEXT AS table_name,
    h.compression_enabled,
    h.compression_segmentby AS segment_by,
    h.compression_orderby AS order_by,
    COUNT(c.chunk_name) AS total_chunks,
    COUNT(CASE WHEN c.is_compressed THEN 1 END) AS compressed_chunks,
    ROUND(
        COUNT(CASE WHEN c.is_compressed THEN 1 END) * 100.0 / NULLIF(COUNT(c.chunk_name), 0), 
        2
    ) AS compression_percentage,
    pg_size_pretty(SUM(c.before_compression_total_bytes)) AS uncompressed_size,
    pg_size_pretty(SUM(c.after_compression_total_bytes)) AS compressed_size,
    CASE 
        WHEN SUM(c.after_compression_total_bytes) > 0 
        THEN ROUND(SUM(c.before_compression_total_bytes)::NUMERIC / SUM(c.after_compression_total_bytes), 2)
        ELSE 0 
    END AS compression_ratio
FROM timescaledb_information.hypertables h
LEFT JOIN timescaledb_information.chunks c ON c.hypertable_name = h.hypertable_name
WHERE h.compression_enabled = true
GROUP BY h.hypertable_name, h.compression_enabled, h.compression_segmentby, h.compression_orderby
ORDER BY compression_ratio DESC;

COMMENT ON VIEW monitoring.compression_stats IS 
    'Monitor FREE TimescaleDB compression statistics across all hypertables';

-- View: Retention policy status
CREATE OR REPLACE VIEW monitoring.retention_status AS
SELECT 
    j.hypertable_name::TEXT,
    j.config->>'drop_after' AS retention_period,
    j.schedule_interval,
    j.next_start,
    j.total_runs,
    j.total_failures
FROM timescaledb_information.jobs j
WHERE j.proc_name = 'policy_retention'
ORDER BY j.hypertable_name;

COMMENT ON VIEW monitoring.retention_status IS 
    'Monitor FREE TimescaleDB retention policies';

-- =============================================================================
-- STEP 8: Verification Function
-- =============================================================================

CREATE OR REPLACE FUNCTION verify_timescaledb_integration()
RETURNS TABLE (
    check_name TEXT,
    status TEXT,
    details TEXT
) AS $$
BEGIN
    -- Check compression enabled
    RETURN QUERY
    SELECT 
        'Compression Enabled'::TEXT,
        CASE WHEN COUNT(*) > 0 THEN 'OK' ELSE 'WARNING' END,
        format('%s tables have compression enabled', COUNT(*))::TEXT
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
    
    -- Check BRIN indexes
    RETURN QUERY
    SELECT 
        'BRIN Indexes'::TEXT,
        CASE WHEN COUNT(*) > 0 THEN 'OK' ELSE 'WARNING' END,
        format('%s BRIN indexes found', COUNT(*))::TEXT
    FROM pg_indexes
    WHERE indexdef LIKE '%USING brin%';
    
    -- Check hypertables
    RETURN QUERY
    SELECT 
        'Hypertables'::TEXT,
        CASE WHEN COUNT(*) > 0 THEN 'OK' ELSE 'ERROR' END,
        format('%s hypertables configured', COUNT(*))::TEXT
    FROM timescaledb_information.hypertables;
END;
$$ LANGUAGE plpgsql;

COMMENT ON FUNCTION verify_timescaledb_integration() IS 
    'Verify FREE TimescaleDB features are properly integrated';

-- Run verification
SELECT * FROM verify_timescaledb_integration();

-- =============================================================================
-- END OF INTEGRATION
-- =============================================================================

COMMIT;
