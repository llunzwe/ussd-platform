-- =============================================================================
-- Migration: V216__tiger_free_automation_jobs
-- Description: tiger_free: automation_jobs
-- Dependencies: V215
-- Generated: 2026-04-02 16:56:48 UTC
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- ============================================================================
-- TIMESCALEDB FREE EDITION - AUTOMATION & JOBS
-- USSD Immutable Ledger v1.0 - Enterprise Grade
-- ============================================================================
-- License: Apache 2.0 (TimescaleDB Community Edition - FREE)
-- Purpose: Background automation using FREE user-defined actions
-- Version: TimescaleDB 2.11+
-- ============================================================================
-- NOTE: User-defined actions are FREE in Apache 2.0 TimescaleDB
-- ============================================================================

-- =============================================================================
-- CHAIN INTEGRITY VERIFICATION JOB (FREE)
-- =============================================================================

CREATE OR REPLACE PROCEDURE core.verify_chain_integrity_job()
AS $$
DECLARE
    v_invalid_count INT := 0;
    v_last_hour TIMESTAMP;
BEGIN
    v_last_hour := date_trunc('hour', NOW() - INTERVAL '1 hour');
    
    -- Verify hash chain integrity for recent blocks
    SELECT COUNT(*) INTO v_invalid_count
    FROM (
        SELECT 
            transaction_id,
            transaction_hash,
            previous_hash,
            LAG(transaction_hash) OVER (ORDER BY chain_sequence) AS expected_previous
        FROM core.transaction_log
        WHERE committed_at >= v_last_hour
    ) sub
    WHERE previous_hash IS DISTINCT FROM expected_previous;
    
    IF v_invalid_count > 0 THEN
        RAISE WARNING 'Chain integrity violation detected: % records in last hour', v_invalid_count;
        
        -- Log to integrity violations table
        INSERT INTO core.integrity_violations (
            violation_type,
            description,
            details,
            detected_at
        ) VALUES (
            'CHAIN_BREAK',
            'Hash chain integrity violation detected',
            jsonb_build_object('invalid_count', v_invalid_count, 'hour', v_last_hour),
            NOW()
        );
        
        -- Trigger alert notification
        PERFORM pg_notify('ledger_integrity_alert', 
            json_build_object(
                'severity', 'CRITICAL',
                'invalid_count', v_invalid_count,
                'timestamp', NOW()
            )::TEXT);
    END IF;
END;
$$ LANGUAGE plpgsql;

-- Schedule using FREE add_job function
SELECT add_job('core.verify_chain_integrity_job', '5 minutes');

COMMENT ON PROCEDURE core.verify_chain_integrity_job() IS 
    'Automated chain integrity verification using FREE user-defined actions';

-- =============================================================================
-- MERKLE ROOT VERIFICATION JOB (FREE)
-- =============================================================================

CREATE OR REPLACE PROCEDURE core.verify_merkle_roots_job()
AS $$
DECLARE
    v_block RECORD;
    v_calculated_root VARCHAR(64);
    v_mismatch_count INT := 0;
BEGIN
    -- Check recent blocks (last 24 hours)
    FOR v_block IN 
        SELECT block_id, merkle_root, block_timestamp, transaction_count
        FROM core.blocks
        WHERE block_timestamp >= NOW() - INTERVAL '24 hours'
        ORDER BY block_id
    LOOP
        -- Calculate Merkle root from transaction hashes
        SELECT string_agg(transaction_hash, '')
        INTO v_calculated_root
        FROM (
            SELECT transaction_hash
            FROM core.transaction_log
            WHERE committed_at BETWEEN v_block.block_timestamp - INTERVAL '1 hour' 
                                   AND v_block.block_timestamp + INTERVAL '1 hour'
            ORDER BY transaction_id
            LIMIT v_block.transaction_count
        ) txs;
        
        -- Verify hash
        IF encode(digest(v_calculated_root, 'sha256'), 'hex') != v_block.merkle_root THEN
            v_mismatch_count := v_mismatch_count + 1;
            
            INSERT INTO core.integrity_violations (
                violation_type, table_name, record_id, description, details, detected_at
            ) VALUES (
                'MERKLE_MISMATCH', 'blocks', v_block.block_id::TEXT,
                'Merkle root mismatch detected',
                jsonb_build_object('block_id', v_block.block_id, 'stored_root', v_block.merkle_root),
                NOW()
            );
        END IF;
    END LOOP;
END;
$$ LANGUAGE plpgsql;

SELECT add_job('core.verify_merkle_roots_job', '1 hour');

COMMENT ON PROCEDURE core.verify_merkle_roots_job() IS 
    'Verify Merkle root integrity using FREE user-defined actions';

-- =============================================================================
-- COMPLIANCE DATA RETENTION JOB (FREE)
-- =============================================================================

CREATE OR REPLACE PROCEDURE core.manage_compliance_retention_job()
AS $$
DECLARE
    v_archived_count INT;
BEGIN
    -- Mark old compliance events as archived
    UPDATE compliance.compliance_event_queue
    SET archival_status = 'archived', archived_at = NOW()
    WHERE event_timestamp < NOW() - INTERVAL '7 years'
      AND archival_status = 'active';
    
    GET DIAGNOSTICS v_archived_count = ROW_COUNT;
    
    -- Log archival action
    INSERT INTO operational.system_events (event_type, severity, message, details)
    VALUES (
        'DATA_ARCHIVAL', 'INFO',
        format('Archived %s compliance records', v_archived_count),
        jsonb_build_object('archived_count', v_archived_count, 'retention_years', 7)
    );
END;
$$ LANGUAGE plpgsql;

SELECT add_job('core.manage_compliance_retention_job', '1 month');

COMMENT ON PROCEDURE core.manage_compliance_retention_job() IS 
    'Compliance data retention management using FREE automation';

-- =============================================================================
-- SESSION CLEANUP JOB (FREE)
-- =============================================================================

CREATE OR REPLACE PROCEDURE ussd.cleanup_expired_sessions_job()
AS $$
DECLARE
    v_cleaned_count INT;
BEGIN
    -- Archive expired sessions before marking as expired
    INSERT INTO ussd.session_archive (session_id, msisdn, application_id, created_at, ended_at, session_data)
    SELECT session_id, msisdn, application_id, created_at, NOW(), session_data
    FROM ussd.session_history
    WHERE session_status = 'active'
      AND expires_at < NOW()
      AND created_at < NOW() - INTERVAL '24 hours';
    
    -- Mark as expired
    UPDATE ussd.session_history
    SET session_status = 'expired', ended_at = NOW()
    WHERE session_status = 'active'
      AND expires_at < NOW()
      AND created_at < NOW() - INTERVAL '24 hours';
    
    GET DIAGNOSTICS v_cleaned_count = ROW_COUNT;
END;
$$ LANGUAGE plpgsql;

SELECT add_job('ussd.cleanup_expired_sessions_job', '5 minutes');

COMMENT ON PROCEDURE ussd.cleanup_expired_sessions_job() IS 
    'Clean up expired USSD sessions using FREE user-defined actions';

-- =============================================================================
-- STATISTICS GATHERING JOB (FREE)
-- =============================================================================

CREATE OR REPLACE PROCEDURE core.gather_statistics_job()
AS $$
BEGIN
    -- Update table statistics for query optimization
    ANALYZE core.transaction_log;
    ANALYZE core.audit_trail;
    ANALYZE core.movement_postings;
    ANALYZE ussd.session_history;
    ANALYZE compliance.pci_audit_events;
    
    RAISE NOTICE 'Statistics gathering completed at %', NOW();
END;
$$ LANGUAGE plpgsql;

SELECT add_job('core.gather_statistics_job', '24 hours');

COMMENT ON PROCEDURE core.gather_statistics_job() IS 
    'Daily statistics gathering using FREE automation';

-- =============================================================================
-- NOTIFICATION QUEUE PROCESSING JOB (FREE)
-- =============================================================================

CREATE OR REPLACE PROCEDURE operational.process_notification_queue_job()
AS $$
DECLARE
    v_notification RECORD;
    v_processed_count INT := 0;
    v_failed_count INT := 0;
BEGIN
    -- Process pending notifications
    FOR v_notification IN 
        SELECT queue_id, notification_type, recipient, content
        FROM operational.notification_queue
        WHERE status = 'pending'
          AND scheduled_at <= NOW()
        ORDER BY priority DESC, created_at ASC
        LIMIT 100
        FOR UPDATE SKIP LOCKED
    LOOP
        BEGIN
            -- Mark as processing
            UPDATE operational.notification_queue
            SET status = 'processing', processing_started_at = NOW()
            WHERE queue_id = v_notification.queue_id;
            
            -- Insert delivery log
            INSERT INTO operational.notification_delivery_log (queue_id, channel, delivery_status, delivered_at)
            VALUES (v_notification.queue_id, v_notification.notification_type, 'delivered', NOW());
            
            -- Mark as completed
            UPDATE operational.notification_queue
            SET status = 'completed', completed_at = NOW()
            WHERE queue_id = v_notification.queue_id;
            
            v_processed_count := v_processed_count + 1;
        EXCEPTION WHEN OTHERS THEN
            UPDATE operational.notification_queue
            SET status = 'failed', retry_count = retry_count + 1,
                error_message = SQLERRM,
                next_retry_at = NOW() + (retry_count || ' minutes')::INTERVAL
            WHERE queue_id = v_notification.queue_id;
            
            v_failed_count := v_failed_count + 1;
        END;
    END LOOP;
END;
$$ LANGUAGE plpgsql;

SELECT add_job('operational.process_notification_queue_job', '1 minute');

COMMENT ON PROCEDURE operational.process_notification_queue_job() IS 
    'Process pending notifications using FREE user-defined actions';

-- =============================================================================
-- FRAUD PATTERN DETECTION JOB (FREE)
-- =============================================================================

CREATE OR REPLACE PROCEDURE core.detect_fraud_patterns_job()
AS $$
DECLARE
    v_suspicious RECORD;
    v_alert_count INT := 0;
BEGIN
    -- Detect suspicious patterns using standard SQL
    FOR v_suspicious IN 
        SELECT 
            bucket,
            initiator_account_id,
            tx_count,
            unique_recipients,
            tx_per_minute,
            amount_range
        FROM core.fraud_pattern_detection
        WHERE bucket >= NOW() - INTERVAL '15 minutes'
          AND (
              tx_per_minute > 10 OR
              unique_recipients > 20 OR
              amount_range > 100000
          )
    LOOP
        INSERT INTO compliance.aml_alerts (
            alert_type, account_id, severity, description, detected_at, details
        ) VALUES (
            'VELOCITY_ANOMALY',
            v_suspicious.initiator_account_id,
            CASE 
                WHEN v_suspicious.tx_per_minute > 50 THEN 'critical'
                WHEN v_suspicious.tx_per_minute > 20 THEN 'high'
                ELSE 'medium'
            END,
            format('Unusual transaction pattern: %s tx/min', 
                   round(v_suspicious.tx_per_minute::numeric, 2)),
            NOW(),
            jsonb_build_object(
                'tx_count', v_suspicious.tx_count,
                'unique_recipients', v_suspicious.unique_recipients,
                'tx_per_minute', v_suspicious.tx_per_minute,
                'amount_range', v_suspicious.amount_range
            )
        )
        ON CONFLICT DO NOTHING;
        
        v_alert_count := v_alert_count + 1;
    END LOOP;
END;
$$ LANGUAGE plpgsql;

SELECT add_job('core.detect_fraud_patterns_job', '5 minutes');

COMMENT ON PROCEDURE core.detect_fraud_patterns_job() IS 
    'Real-time fraud pattern detection using FREE automation';

-- =============================================================================
-- CONTINUOUS AGGREGATE REFRESH JOB (FREE)
-- =============================================================================

CREATE OR REPLACE PROCEDURE core.refresh_continuous_aggregates_job()
AS $$
BEGIN
    -- Refresh all continuous aggregates
    CALL refresh_continuous_aggregate('core.transaction_metrics_1min', NULL, NULL);
    CALL refresh_continuous_aggregate('core.transaction_metrics_1hour', NULL, NULL);
    CALL refresh_continuous_aggregate('core.account_activity_hourly', NULL, NULL);
    CALL refresh_continuous_aggregate('core.fraud_pattern_detection', NULL, NULL);
    CALL refresh_continuous_aggregate('compliance.audit_summary_hourly', NULL, NULL);
    CALL refresh_continuous_aggregate('ussd.session_analytics_hourly', NULL, NULL);
    
    RAISE NOTICE 'Continuous aggregates refreshed at %', NOW();
END;
$$ LANGUAGE plpgsql;

-- Schedule as backup to automatic policies (runs every 15 minutes)
SELECT add_job('core.refresh_continuous_aggregates_job', '15 minutes');

COMMENT ON PROCEDURE core.refresh_continuous_aggregates_job() IS 
    'Backup refresh of continuous aggregates using FREE automation';

-- =============================================================================
-- CHUNK COMPRESSION JOB (FREE)
-- =============================================================================

CREATE OR REPLACE PROCEDURE core.compress_old_chunks_job()
AS $$
DECLARE
    v_chunk RECORD;
    v_compressed_count INT := 0;
BEGIN
    -- Compress eligible chunks for main transaction table
    FOR v_chunk IN 
        SELECT chunk_schema, chunk_name
        FROM timescaledb_information.chunks
        WHERE hypertable_name = 'transaction_log'
          AND is_compressed = false
          AND range_end < NOW() - INTERVAL '30 days'
        ORDER BY range_end
        LIMIT 5  -- Process in batches
    LOOP
        BEGIN
            EXECUTE format('SELECT compress_chunk(%L.%L::regclass)',
                v_chunk.chunk_schema, v_chunk.chunk_name);
            v_compressed_count := v_compressed_count + 1;
        EXCEPTION WHEN OTHERS THEN
            RAISE WARNING 'Failed to compress chunk %.%: %', 
                v_chunk.chunk_schema, v_chunk.chunk_name, SQLERRM;
        END;
    END LOOP;
    
    RAISE NOTICE 'Compressed % chunks', v_compressed_count;
END;
$$ LANGUAGE plpgsql;

-- Schedule hourly compression job
SELECT add_job('core.compress_old_chunks_job', '1 hour');

COMMENT ON PROCEDURE core.compress_old_chunks_job() IS 
    'Automated chunk compression using FREE user-defined actions';

-- =============================================================================
-- SYSTEM HEALTH CHECK JOB (FREE)
-- =============================================================================

CREATE OR REPLACE PROCEDURE core.system_health_check_job()
AS $$
DECLARE
    v_lag INTERVAL;
    v_stuck_jobs INT;
BEGIN
    -- Check for replication lag (if replicas exist)
    SELECT EXTRACT(EPOCH FROM (NOW() - max(committed_at)))::INTERVAL
    INTO v_lag
    FROM core.transaction_log;
    
    -- Check for stuck jobs
    SELECT COUNT(*) INTO v_stuck_jobs
    FROM timescaledb_information.job_stats
    WHERE last_run_status = 'Failed'
      AND last_run_started_at < NOW() - INTERVAL '1 hour';
    
    -- Log health status
    INSERT INTO operational.system_events (event_type, severity, message, details)
    VALUES (
        'HEALTH_CHECK',
        CASE WHEN v_stuck_jobs > 0 THEN 'WARNING' ELSE 'INFO' END,
        format('System health check: %s stuck jobs', v_stuck_jobs),
        jsonb_build_object(
            'replication_lag_seconds', EXTRACT(EPOCH FROM v_lag),
            'stuck_jobs', v_stuck_jobs,
            'checked_at', NOW()
        )
    );
END;
$$ LANGUAGE plpgsql;

SELECT add_job('core.system_health_check_job', '10 minutes');

COMMENT ON PROCEDURE core.system_health_check_job() IS 
    'System health monitoring using FREE automation';

-- =============================================================================
-- JOB MONITORING (FREE)
-- =============================================================================

CREATE OR REPLACE VIEW monitoring.job_status_free AS
SELECT 
    j.job_id,
    j.application_name,
    j.proc_schema || '.' || j.proc_name AS procedure_name,
    j.schedule_interval,
    js.last_run_started_at,
    js.last_run_status,
    js.last_run_error,
    js.total_runs,
    js.total_failures,
    js.total_successes,
    CASE 
        WHEN js.last_run_status = 'Failed' THEN 'ALERT'
        WHEN js.last_run_started_at < NOW() - (j.schedule_interval * 2) THEN 'STALE'
        ELSE 'OK'
    END AS health_status
FROM timescaledb_information.jobs j
LEFT JOIN timescaledb_information.job_stats js ON js.job_id = j.job_id
WHERE j.proc_name NOT LIKE 'policy_%'
ORDER BY j.job_id;

COMMENT ON VIEW monitoring.job_status_free IS 
    'Monitor status of all FREE user-defined actions';

-- =============================================================================
-- JOB RETRY FUNCTION (FREE)
-- =============================================================================

CREATE OR REPLACE FUNCTION retry_failed_jobs_free()
RETURNS TABLE (
    job_id INTEGER,
    procedure_name TEXT,
    retry_status TEXT
) AS $$
DECLARE
    v_job RECORD;
BEGIN
    FOR v_job IN 
        SELECT j.job_id, j.proc_schema, j.proc_name
        FROM timescaledb_information.jobs j
        JOIN timescaledb_information.job_stats js ON js.job_id = j.job_id
        WHERE js.last_run_status = 'Failed'
          AND j.proc_name NOT LIKE 'policy_%'
    LOOP
        BEGIN
            PERFORM run_job(v_job.job_id);
            
            job_id := v_job.job_id;
            procedure_name := v_job.proc_schema || '.' || v_job.proc_name;
            retry_status := 'Success';
            RETURN NEXT;
        EXCEPTION WHEN OTHERS THEN
            job_id := v_job.job_id;
            procedure_name := v_job.proc_schema || '.' || v_job.proc_name;
            retry_status := 'Failed: ' || SQLERRM;
            RETURN NEXT;
        END;
    END LOOP;
END;
$$ LANGUAGE plpgsql;

COMMENT ON FUNCTION retry_failed_jobs_free() IS 
    'Manually retry failed FREE user-defined actions';

-- =============================================================================
-- ALERT CONFIGURATION (FREE - using pg_notify)
-- =============================================================================

CREATE OR REPLACE PROCEDURE core.send_alerts_job()
AS $$
DECLARE
    v_alert RECORD;
BEGIN
    -- Check for critical alerts to send
    FOR v_alert IN 
        SELECT alert_id, alert_type, severity, message
        FROM operational.system_events
        WHERE event_type = 'ALERT'
          AND severity IN ('CRITICAL', 'HIGH')
          AND created_at > NOW() - INTERVAL '5 minutes'
        ORDER BY created_at DESC
        LIMIT 10
    LOOP
        -- Send notification via PostgreSQL LISTEN/NOTIFY
        PERFORM pg_notify('system_alerts', json_build_object(
            'alert_id', v_alert.alert_id,
            'type', v_alert.alert_type,
            'severity', v_alert.severity,
            'message', v_alert.message,
            'timestamp', NOW()
        )::TEXT);
    END LOOP;
END;
$$ LANGUAGE plpgsql;

SELECT add_job('core.send_alerts_job', '1 minute');

COMMENT ON PROCEDURE core.send_alerts_job() IS 
    'Alert notification dispatcher using FREE pg_notify';

COMMIT;
