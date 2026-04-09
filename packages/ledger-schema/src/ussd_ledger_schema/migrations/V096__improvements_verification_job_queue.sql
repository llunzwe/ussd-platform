-- =============================================================================
-- Migration: V097__improvements_verification_job_queue
-- Description: Improvements: verification_job_queue
-- Dependencies: V096
-- Generated: 2026-04-02 16:56:46 UTC
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- =============================================================================
-- USSD KERNEL IMPROVEMENTS - Phase 1C: Verification Job Queue
-- Enterprise-Grade Immutable Ledger System
-- =============================================================================
-- FILENAME:    003_verification_job_queue.sql
-- SCHEMA:      core
-- DESCRIPTION: Parallel verification infrastructure for hash chain validation
--              Supports full, sampled, and incremental verification modes.
-- 
-- COMPLIANCE:  ISO 27001:2022 (A.12.4 - Logging and Monitoring)
--              ISO 27040:2024 (Storage Security Verification)
--              NIST SP 800-22 (Cryptographic Verification)
-- =============================================================================

/*
================================================================================
ARCHITECTURAL CONTEXT
================================================================================

This improvement adds PARALLEL VERIFICATION capability:

┌─────────────────────────────────────────────────────────────────┐
│                 VERIFICATION JOB ARCHITECTURE                    │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│  ┌──────────────┐   ┌──────────────┐   ┌──────────────┐        │
│  │   Worker 1   │   │   Worker 2   │   │   Worker N   │        │
│  │  (Account A) │   │  (Account B) │   │  (Account C) │        │
│  └──────┬───────┘   └──────┬───────┘   └──────┬───────┘        │
│         ↓                  ↓                  ↓                │
│  ┌──────────────────────────────────────────────────────────┐  │
│  │             VERIFICATION JOB QUEUE                        │  │
│  │  ┌─────────────────────────────────────────────────────┐ │  │
│  │  │  Job Types:                                         │ │  │
│  │  │  • FULL_CHAIN      - Complete ledger verification   │ │  │
│  │  │  • ACCOUNT_CHAIN   - Per-account verification       │ │  │
│  │  │  • BLOCK_CHAIN     - Block integrity check          │ │  │
│  │  │  • MERKLE_TREE     - Merkle proof verification      │ │  │
│  │  │  • CONFIGURATION   - Financial config verification  │ │  │
│  │  └─────────────────────────────────────────────────────┘ │  │
│  └──────────────────────────────────────────────────────────┘  │
│                                                                  │
│  VERIFICATION METHODS:                                          │
│  • FULL       - Every record verified                          │
│  • SAMPLED    - Statistical sampling (e.g., 10%)               │
│  • INCREMENTAL - Only new/changed records                       │
│                                                                  │
└─────────────────────────────────────────────────────────────────┘

================================================================================
*/

-- =============================================================================
-- STEP 1: Create verification job queue table
-- =============================================================================

CREATE TABLE IF NOT EXISTS core.verification_jobs (
    job_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    -- Job specification
    job_type VARCHAR(50) NOT NULL 
        CHECK (job_type IN ('FULL_CHAIN', 'ACCOUNT_CHAIN', 'BLOCK_CHAIN', 'MERKLE_TREE', 'CONFIGURATION', 'CROSS_REGION')),
    job_name VARCHAR(200) NOT NULL,
    job_description TEXT,
    
    -- Scope specification
    scope_type VARCHAR(50) CHECK (scope_type IN ('GLOBAL', 'ACCOUNT', 'BLOCK', 'TABLE', 'REGION', 'APPLICATION')),
    scope_id TEXT,           -- Account ID, Block ID, table name, or region code
    scope_filter JSONB,      -- Additional filter criteria
    
    -- Range specification (for chain verification)
    start_sequence BIGINT,
    end_sequence BIGINT,
    start_date DATE,
    end_date DATE,
    
    -- Verification method
    verification_method VARCHAR(50) DEFAULT 'FULL' 
        CHECK (verification_method IN ('FULL', 'SAMPLED', 'INCREMENTAL')),
    sample_percentage NUMERIC(5,2) CHECK (sample_percentage BETWEEN 0.01 AND 100),
    sample_seed INTEGER,     -- For reproducible sampling
    
    -- Job status
    status VARCHAR(20) DEFAULT 'PENDING' 
        CHECK (status IN ('PENDING', 'QUEUED', 'RUNNING', 'PAUSED', 'COMPLETED', 'FAILED', 'CANCELLED', 'TIMEOUT')),
    status_message TEXT,
    
    -- Worker assignment
    worker_id TEXT,
    worker_host TEXT,
    worker_pid INTEGER,
    claimed_at TIMESTAMPTZ,
    
    -- Timing
    queued_at TIMESTAMPTZ,
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    paused_at TIMESTAMPTZ,
    resumed_at TIMESTAMPTZ,
    
    -- Timeout configuration
    timeout_seconds INTEGER DEFAULT 3600,
    heartbeat_at TIMESTAMPTZ,
    
    -- Progress tracking
    total_records BIGINT,
    processed_records BIGINT DEFAULT 0,
    failed_records BIGINT DEFAULT 0,
    skipped_records BIGINT DEFAULT 0,
    progress_percent NUMERIC(5,2) DEFAULT 0,
    current_sequence BIGINT,
    
    -- Results
    is_valid BOOLEAN,
    first_failure_sequence BIGINT,
    first_failure_hash VARCHAR(64),
    first_failure_record_id TEXT,
    expected_hash VARCHAR(64),
    actual_hash VARCHAR(64),
    failure_reason TEXT,
    failure_context JSONB,
    
    -- Detailed results (stored in separate table for large results)
    result_summary JSONB,
    result_details_id UUID,
    
    -- Performance metrics
    execution_time_ms INTEGER,
    records_per_second NUMERIC(10,2),
    cpu_time_ms INTEGER,
    io_time_ms INTEGER,
    memory_peak_mb INTEGER,
    
    -- Retry configuration
    max_retries INTEGER DEFAULT 0,
    retry_count INTEGER DEFAULT 0,
    retry_reason TEXT,
    
    -- Dependencies
    parent_job_id UUID REFERENCES core.verification_jobs(job_id),
    dependent_jobs UUID[] DEFAULT '{}',
    
    -- Metadata
    created_at TIMESTAMPTZ DEFAULT NOW(),
    created_by UUID,
    priority INTEGER DEFAULT 5 CHECK (priority BETWEEN 1 AND 10),
    
    -- Constraints
    CONSTRAINT chk_sequences CHECK (
        (start_sequence IS NULL AND end_sequence IS NULL) OR
        (start_sequence IS NOT NULL AND end_sequence IS NOT NULL AND end_sequence >= start_sequence)
    ),
    CONSTRAINT chk_dates CHECK (
        (start_date IS NULL AND end_date IS NULL) OR
        (start_date IS NOT NULL AND end_date IS NOT NULL AND end_date >= start_date)
    ),
    CONSTRAINT chk_sample CHECK (
        verification_method != 'SAMPLED' OR 
        (sample_percentage IS NOT NULL AND sample_percentage > 0)
    )
);

-- Indexes for efficient job processing
CREATE INDEX IF NOT EXISTS idx_verification_jobs_status_priority 
    ON core.verification_jobs(status, priority, created_at) 
    WHERE status IN ('PENDING', 'QUEUED');

CREATE INDEX IF NOT EXISTS idx_verification_jobs_worker 
    ON core.verification_jobs(worker_id, status) 
    WHERE status = 'RUNNING';

CREATE INDEX IF NOT EXISTS idx_verification_jobs_type_scope 
    ON core.verification_jobs(job_type, scope_type, scope_id);

CREATE INDEX IF NOT EXISTS idx_verification_jobs_parent 
    ON core.verification_jobs(parent_job_id) 
    WHERE parent_job_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_verification_jobs_created 
    ON core.verification_jobs(created_at DESC);

COMMENT ON TABLE core.verification_jobs IS 
    'Queue for parallel hash chain verification jobs. Workers claim jobs, process them, and update progress.';

-- =============================================================================
-- STEP 2: Create verification results detail table
-- =============================================================================

CREATE TABLE IF NOT EXISTS core.verification_results (
    result_id UUID DEFAULT gen_random_uuid(),
    PRIMARY KEY (result_id, created_at),
    job_id UUID NOT NULL REFERENCES core.verification_jobs(job_id) ON DELETE CASCADE,
    
    -- Record details
    record_type VARCHAR(50) NOT NULL,  -- 'TRANSACTION', 'BLOCK', 'ACCOUNT', 'CONFIG'
    record_id TEXT NOT NULL,
    sequence_number BIGINT,
    
    -- Verification status
    is_valid BOOLEAN NOT NULL,
    verification_timestamp TIMESTAMPTZ DEFAULT NOW(),
    
    -- Hash details
    stored_hash VARCHAR(64),
    computed_hash VARCHAR(64),
    previous_hash VARCHAR(64),
    
    -- Error details (if invalid)
    error_type VARCHAR(50),
    error_message TEXT,
    error_context JSONB,
    
    -- Processing metadata
    processing_time_ms INTEGER,
    worker_id TEXT,
    
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- =============================================================================
-- CONVERT TO TIMESCALEDB HYPERTABLE
-- =============================================================================

SELECT create_hypertable(
    'core.verification_results',
    'created_at',
    chunk_time_interval => INTERVAL '1 day',
    if_not_exists => TRUE
);

-- Indexes
CREATE INDEX IF NOT EXISTS idx_verification_results_job 
    ON core.verification_results(job_id, is_valid);

CREATE INDEX IF NOT EXISTS idx_verification_results_invalid 
    ON core.verification_results(job_id, record_id) 
    WHERE is_valid = FALSE;

COMMENT ON TABLE core.verification_results IS 
    'Detailed verification results for each record. Partitioned by date for efficient cleanup.';

-- =============================================================================
-- STEP 3: Create verification job history table (archived completed jobs)
-- =============================================================================

CREATE TABLE IF NOT EXISTS core.verification_job_history (
    LIKE core.verification_jobs INCLUDING ALL,
    archived_at TIMESTAMPTZ DEFAULT NOW(),
    archive_reason VARCHAR(50) DEFAULT 'COMPLETED'
);

-- Remove constraints that don't apply to history
ALTER TABLE core.verification_job_history 
    DROP CONSTRAINT IF EXISTS verification_job_history_pkey,
    DROP CONSTRAINT IF EXISTS verification_jobs_pkey,
    DROP CONSTRAINT IF EXISTS chk_sequences,
    DROP CONSTRAINT IF EXISTS chk_dates,
    DROP CONSTRAINT IF EXISTS chk_sample;

-- Add primary key back
ALTER TABLE core.verification_job_history ADD PRIMARY KEY (job_id);

CREATE INDEX IF NOT EXISTS idx_verification_history_archived 
    ON core.verification_job_history(archived_at DESC);

COMMENT ON TABLE core.verification_job_history IS 
    'Archived verification jobs for historical analysis and compliance reporting';

-- =============================================================================
-- STEP 4: Core job management functions
-- =============================================================================

-- Function: Submit a verification job
CREATE OR REPLACE FUNCTION core.submit_verification_job(
    p_job_type VARCHAR(50),
    p_job_name VARCHAR(200),
    p_scope_type VARCHAR(50),
    p_scope_id TEXT,
    p_start_sequence BIGINT DEFAULT NULL,
    p_end_sequence BIGINT DEFAULT NULL,
    p_verification_method VARCHAR(50) DEFAULT 'FULL',
    p_sample_percentage NUMERIC DEFAULT NULL,
    p_priority INTEGER DEFAULT 5,
    p_timeout_seconds INTEGER DEFAULT 3600,
    p_parent_job_id UUID DEFAULT NULL
) RETURNS UUID AS $$
DECLARE
    v_job_id UUID;
    v_count BIGINT;
BEGIN
    -- Calculate total records for progress tracking
    IF p_job_type = 'ACCOUNT_CHAIN' AND p_scope_id IS NOT NULL THEN
        SELECT COUNT(*) INTO v_count
        FROM core.transaction_log
        WHERE initiator_account_id = p_scope_id::UUID
        AND (p_start_sequence IS NULL OR chain_sequence >= p_start_sequence)
        AND (p_end_sequence IS NULL OR chain_sequence <= p_end_sequence);
    ELSIF p_job_type = 'FULL_CHAIN' THEN
        SELECT COUNT(*) INTO v_count
        FROM core.transaction_log
        WHERE (p_start_sequence IS NULL OR chain_sequence >= p_start_sequence)
        AND (p_end_sequence IS NULL OR chain_sequence <= p_end_sequence);
    ELSIF p_job_type = 'BLOCK_CHAIN' AND p_scope_id IS NOT NULL THEN
        SELECT COUNT(*) INTO v_count
        FROM core.transaction_log
        WHERE block_id = p_scope_id::UUID;
    ELSE
        v_count := NULL;  -- Unknown, will be calculated by worker
    END IF;
    
    INSERT INTO core.verification_jobs (
        job_type, job_name, scope_type, scope_id,
        start_sequence, end_sequence,
        verification_method, sample_percentage,
        total_records, priority, timeout_seconds,
        parent_job_id, created_by, status
    ) VALUES (
        p_job_type, p_job_name, p_scope_type, p_scope_id,
        p_start_sequence, p_end_sequence,
        p_verification_method, p_sample_percentage,
        v_count, p_priority, p_timeout_seconds,
        p_parent_job_id, current_setting('app.current_user_id', true)::UUID, 'PENDING'
    )
    RETURNING job_id INTO v_job_id;
    
    RETURN v_job_id;
END;
$$ LANGUAGE plpgsql;

COMMENT ON FUNCTION core.submit_verification_job IS 
    'Submits a verification job to the queue. Returns job ID for tracking.';

-- Function: Claim a job for processing (worker)
CREATE OR REPLACE FUNCTION core.claim_verification_job(
    p_worker_id TEXT,
    p_worker_host TEXT,
    p_worker_pid INTEGER DEFAULT NULL
) RETURNS TABLE (
    job_id UUID,
    job_type VARCHAR(50),
    job_name VARCHAR(200),
    scope_type VARCHAR(50),
    scope_id TEXT,
    start_sequence BIGINT,
    end_sequence BIGINT,
    verification_method VARCHAR(50),
    sample_percentage NUMERIC,
    total_records BIGINT
) AS $$
DECLARE
    v_job_id UUID;
BEGIN
    -- Atomically claim highest priority pending job
    WITH claimable_jobs AS (
        SELECT vj.job_id
        FROM core.verification_jobs vj
        WHERE vj.status = 'PENDING'
        AND (vj.parent_job_id IS NULL OR EXISTS (
            SELECT 1 FROM core.verification_jobs parent
            WHERE parent.job_id = vj.parent_job_id
            AND parent.status = 'COMPLETED'
        ))
        ORDER BY vj.priority, vj.created_at
        FOR UPDATE SKIP LOCKED
        LIMIT 1
    )
    UPDATE core.verification_jobs
    SET status = 'RUNNING',
        worker_id = p_worker_id,
        worker_host = p_worker_host,
        worker_pid = p_worker_pid,
        claimed_at = NOW(),
        started_at = NOW(),
        heartbeat_at = NOW()
    WHERE job_id IN (SELECT job_id FROM claimable_jobs)
    RETURNING core.verification_jobs.job_id INTO v_job_id;
    
    IF v_job_id IS NULL THEN
        RETURN;  -- No jobs available
    END IF;
    
    RETURN QUERY
    SELECT 
        vj.job_id, vj.job_type, vj.job_name, vj.scope_type, vj.scope_id,
        vj.start_sequence, vj.end_sequence, vj.verification_method,
        vj.sample_percentage, vj.total_records
    FROM core.verification_jobs vj
    WHERE vj.job_id = v_job_id;
END;
$$ LANGUAGE plpgsql;

COMMENT ON FUNCTION core.claim_verification_job IS 
    'Worker calls this to atomically claim the highest priority available job.';

-- Function: Update job progress
CREATE OR REPLACE FUNCTION core.update_verification_progress(
    p_job_id UUID,
    p_processed BIGINT,
    p_current_sequence BIGINT DEFAULT NULL,
    p_heartbeat BOOLEAN DEFAULT TRUE
) RETURNS VOID AS $$
BEGIN
    UPDATE core.verification_jobs
    SET processed_records = p_processed,
        current_sequence = COALESCE(p_current_sequence, current_sequence),
        progress_percent = CASE 
            WHEN total_records > 0 THEN (p_processed::NUMERIC / total_records * 100)
            ELSE 0
        END,
        heartbeat_at = CASE WHEN p_heartbeat THEN NOW() ELSE heartbeat_at END
    WHERE job_id = p_job_id;
END;
$$ LANGUAGE plpgsql;

COMMENT ON FUNCTION core.update_verification_progress IS 
    'Updates progress counters for a running job.';

-- Function: Record verification result
CREATE OR REPLACE FUNCTION core.record_verification_result(
    p_job_id UUID,
    p_record_type VARCHAR(50),
    p_record_id TEXT,
    p_is_valid BOOLEAN,
    p_stored_hash VARCHAR(64) DEFAULT NULL,
    p_computed_hash VARCHAR(64) DEFAULT NULL,
    p_error_type VARCHAR(50) DEFAULT NULL,
    p_error_message TEXT DEFAULT NULL,
    p_error_context JSONB DEFAULT NULL
) RETURNS VOID AS $$
BEGIN
    -- Insert result detail
    INSERT INTO core.verification_results (
        job_id, record_type, record_id, is_valid,
        stored_hash, computed_hash,
        error_type, error_message, error_context
    ) VALUES (
        p_job_id, p_record_type, p_record_id, p_is_valid,
        p_stored_hash, p_computed_hash,
        p_error_type, p_error_message, p_error_context
    );
    
    -- Update job counters
    IF p_is_valid THEN
        UPDATE core.verification_jobs
        SET processed_records = processed_records + 1
        WHERE job_id = p_job_id;
    ELSE
        UPDATE core.verification_jobs
        SET failed_records = failed_records + 1,
            is_valid = FALSE,
            first_failure_sequence = COALESCE(first_failure_sequence, p_record_id::BIGINT),
            expected_hash = COALESCE(expected_hash, p_stored_hash),
            actual_hash = COALESCE(actual_hash, p_computed_hash),
            failure_reason = COALESCE(failure_reason, p_error_message)
        WHERE job_id = p_job_id;
    END IF;
END;
$$ LANGUAGE plpgsql;

COMMENT ON FUNCTION core.record_verification_result IS 
    'Records the verification result for a single record.';

-- Function: Complete a job
CREATE OR REPLACE FUNCTION core.complete_verification_job(
    p_job_id UUID,
    p_is_valid BOOLEAN,
    p_result_summary JSONB DEFAULT NULL
) RETURNS VOID AS $$
BEGIN
    UPDATE core.verification_jobs
    SET status = CASE WHEN p_is_valid THEN 'COMPLETED' ELSE 'FAILED' END,
        completed_at = NOW(),
        is_valid = p_is_valid,
        result_summary = p_result_summary,
        execution_time_ms = EXTRACT(EPOCH FROM (NOW() - started_at)) * 1000,
        records_per_second = CASE 
            WHEN EXTRACT(EPOCH FROM (NOW() - started_at)) > 0 
            THEN processed_records / EXTRACT(EPOCH FROM (NOW() - started_at))
            ELSE NULL
        END
    WHERE job_id = p_job_id;
END;
$$ LANGUAGE plpgsql;

-- Function: Fail a job
CREATE OR REPLACE FUNCTION core.fail_verification_job(
    p_job_id UUID,
    p_error_message TEXT,
    p_retry_allowed BOOLEAN DEFAULT TRUE
) RETURNS VOID AS $$
DECLARE
    v_retry_count INTEGER;
    v_max_retries INTEGER;
BEGIN
    SELECT retry_count, max_retries 
    INTO v_retry_count, v_max_retries
    FROM core.verification_jobs 
    WHERE job_id = p_job_id;
    
    IF p_retry_allowed AND v_retry_count < v_max_retries THEN
        UPDATE core.verification_jobs
        SET status = 'PENDING',
            retry_count = retry_count + 1,
            retry_reason = p_error_message,
            worker_id = NULL,
            worker_host = NULL,
            worker_pid = NULL,
            updated_at = NOW()
        WHERE job_id = p_job_id;
    ELSE
        UPDATE core.verification_jobs
        SET status = 'FAILED',
            failure_reason = p_error_message,
            completed_at = NOW()
        WHERE job_id = p_job_id;
    END IF;
END;
$$ LANGUAGE plpgsql;

-- =============================================================================
-- STEP 5: Worker health and monitoring functions
-- =============================================================================

-- Function: Report heartbeat (workers call this periodically)
CREATE OR REPLACE FUNCTION core.report_verification_heartbeat(
    p_job_id UUID,
    p_worker_id TEXT
) RETURNS VOID AS $$
BEGIN
    UPDATE core.verification_jobs
    SET heartbeat_at = NOW()
    WHERE job_id = p_job_id
    AND worker_id = p_worker_id
    AND status = 'RUNNING';
END;
$$ LANGUAGE plpgsql;

-- Function: Detect and handle stale workers
CREATE OR REPLACE FUNCTION core.check_stale_verification_jobs(
    p_stale_threshold_seconds INTEGER DEFAULT 300
) RETURNS TABLE (
    job_id UUID,
    worker_id TEXT,
    stale_seconds INTEGER
) AS $$
BEGIN
    RETURN QUERY
    SELECT 
        vj.job_id,
        vj.worker_id,
        EXTRACT(EPOCH FROM (NOW() - vj.heartbeat_at))::INTEGER as stale_seconds
    FROM core.verification_jobs vj
    WHERE vj.status = 'RUNNING'
    AND vj.heartbeat_at < NOW() - (p_stale_threshold_seconds || ' seconds')::INTERVAL;
    
    -- Reset stale jobs to pending
    UPDATE core.verification_jobs
    SET status = 'PENDING',
        worker_id = NULL,
        worker_host = NULL,
        worker_pid = NULL,
        retry_count = retry_count + 1,
        status_message = 'Worker timeout - job reset to pending'
    WHERE status = 'RUNNING'
    AND heartbeat_at < NOW() - (p_stale_threshold_seconds || ' seconds')::INTERVAL;
END;
$$ LANGUAGE plpgsql;

-- Function: Archive completed jobs
CREATE OR REPLACE FUNCTION core.archive_verification_jobs(
    p_older_than_days INTEGER DEFAULT 7
) RETURNS INTEGER AS $$
DECLARE
    v_archived INTEGER;
BEGIN
    -- Move completed/failed jobs to history
    WITH archived AS (
        DELETE FROM core.verification_jobs
        WHERE status IN ('COMPLETED', 'FAILED', 'CANCELLED')
        AND completed_at < NOW() - (p_older_than_days || ' days')::INTERVAL
        RETURNING *
    )
    INSERT INTO core.verification_job_history (
        job_id, job_type, job_name, job_description,
        scope_type, scope_id, scope_filter,
        start_sequence, end_sequence, start_date, end_date,
        verification_method, sample_percentage, sample_seed,
        status, status_message,
        worker_id, worker_host, worker_pid,
        queued_at, started_at, completed_at,
        timeout_seconds,
        total_records, processed_records, failed_records, skipped_records,
        is_valid, first_failure_sequence, failure_reason,
        result_summary, execution_time_ms, records_per_second,
        retry_count, parent_job_id,
        created_at, created_by, priority
    )
    SELECT 
        job_id, job_type, job_name, job_description,
        scope_type, scope_id, scope_filter,
        start_sequence, end_sequence, start_date, end_date,
        verification_method, sample_percentage, sample_seed,
        status, status_message,
        worker_id, worker_host, worker_pid,
        queued_at, started_at, completed_at,
        timeout_seconds,
        total_records, processed_records, failed_records, skipped_records,
        is_valid, first_failure_sequence, failure_reason,
        result_summary, execution_time_ms, records_per_second,
        retry_count, parent_job_id,
        created_at, created_by, priority
    FROM archived;
    
    GET DIAGNOSTICS v_archived = ROW_COUNT;
    RETURN v_archived;
END;
$$ LANGUAGE plpgsql;

-- =============================================================================
-- STEP 6: High-level verification orchestration functions
-- =============================================================================

-- Function: Submit full ledger verification
CREATE OR REPLACE FUNCTION core.verify_full_ledger(
    p_sample_percentage NUMERIC DEFAULT NULL,
    p_priority INTEGER DEFAULT 5
) RETURNS UUID AS $$
DECLARE
    v_job_id UUID;
    v_method VARCHAR(50);
BEGIN
    v_method := CASE WHEN p_sample_percentage IS NOT NULL THEN 'SAMPLED' ELSE 'FULL' END;
    
    SELECT core.submit_verification_job(
        'FULL_CHAIN',
        'Full Ledger Verification - ' || v_method,
        'GLOBAL',
        NULL,
        NULL,
        NULL,
        v_method,
        p_sample_percentage,
        p_priority
    ) INTO v_job_id;
    
    RETURN v_job_id;
END;
$$ LANGUAGE plpgsql;

-- Function: Verify specific account chain
CREATE OR REPLACE FUNCTION core.verify_account_chain(
    p_account_id UUID,
    p_sample_percentage NUMERIC DEFAULT NULL,
    p_priority INTEGER DEFAULT 5
) RETURNS UUID AS $$
DECLARE
    v_job_id UUID;
    v_method VARCHAR(50);
    v_account_number VARCHAR(50);
BEGIN
    SELECT account_number INTO v_account_number
    FROM core.account_registry WHERE account_id = p_account_id;
    
    v_method := CASE WHEN p_sample_percentage IS NOT NULL THEN 'SAMPLED' ELSE 'FULL' END;
    
    SELECT core.submit_verification_job(
        'ACCOUNT_CHAIN',
        'Account Chain Verification - ' || COALESCE(v_account_number, p_account_id::TEXT),
        'ACCOUNT',
        p_account_id::TEXT,
        NULL,
        NULL,
        v_method,
        p_sample_percentage,
        p_priority
    ) INTO v_job_id;
    
    RETURN v_job_id;
END;
$$ LANGUAGE plpgsql;

-- Function: Get job status
CREATE OR REPLACE FUNCTION core.get_verification_job_status(
    p_job_id UUID
) RETURNS TABLE (
    job_status VARCHAR(20),
    progress_percent NUMERIC,
    processed_records BIGINT,
    total_records BIGINT,
    is_valid BOOLEAN,
    execution_time_ms INTEGER,
    worker_id TEXT
) AS $$
BEGIN
    RETURN QUERY
    SELECT 
        vj.status,
        vj.progress_percent,
        vj.processed_records,
        vj.total_records,
        vj.is_valid,
        vj.execution_time_ms,
        vj.worker_id
    FROM core.verification_jobs vj
    WHERE vj.job_id = p_job_id;
END;
$$ LANGUAGE plpgsql STABLE;

-- =============================================================================
-- STEP 7: RLS Policies
-- =============================================================================

DO $$
BEGIN
    ALTER TABLE core.verification_jobs ENABLE ROW LEVEL SECURITY;
EXCEPTION WHEN OTHERS THEN
    RAISE NOTICE 'RLS not enabled on hypertable: %', SQLERRM;
END $$;
DO $$
BEGIN
    ALTER TABLE core.verification_results ENABLE ROW LEVEL SECURITY;
EXCEPTION WHEN OTHERS THEN
    RAISE NOTICE 'RLS not enabled on hypertable: %', SQLERRM;
END $$;
DO $$
BEGIN
    ALTER TABLE core.verification_job_history ENABLE ROW LEVEL SECURITY;
EXCEPTION WHEN OTHERS THEN
    RAISE NOTICE 'RLS not enabled on hypertable: %', SQLERRM;
END $$;

CREATE POLICY verification_jobs_kernel ON core.verification_jobs FOR ALL TO ussd_kernel_role USING (true);
CREATE POLICY verification_results_kernel ON core.verification_results FOR ALL TO ussd_kernel_role USING (true);
CREATE POLICY verification_history_kernel ON core.verification_job_history FOR ALL TO ussd_kernel_role USING (true);

CREATE POLICY verification_jobs_read ON core.verification_jobs FOR SELECT TO ussd_app_user USING (true);
CREATE POLICY verification_results_read ON core.verification_results FOR SELECT TO ussd_app_user USING (true);
CREATE POLICY verification_history_read ON core.verification_job_history FOR SELECT TO ussd_app_user USING (true);

-- =============================================================================
-- END OF PHASE 1C: Verification Job Queue
-- =============================================================================

COMMIT;
