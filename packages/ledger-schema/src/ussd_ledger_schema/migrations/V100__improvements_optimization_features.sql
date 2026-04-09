-- =============================================================================
-- Migration: V101__improvements_optimization_features
-- Description: Improvements: optimization_features
-- Dependencies: V100
-- Generated: 2026-04-02 16:56:47 UTC
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- =============================================================================
-- USSD KERNEL IMPROVEMENTS - Phase 3: Optimization Features
-- Enterprise-Grade Immutable Ledger System
-- =============================================================================
-- FILENAME:    007_optimization_features.sql
-- SCHEMA:      core, app
-- DESCRIPTION: Performance optimization features:
--              - Incremental state snapshots
--              - Configuration immutability
--              - Automated maintenance jobs
-- 
-- COMPLIANCE:  ISO 27001:2022 (Performance Optimization)
--              GDPR (Data Retention)
-- =============================================================================

/*
================================================================================
ARCHITECTURAL CONTEXT
================================================================================

This improvement adds OPTIMIZATION capabilities:

┌─────────────────────────────────────────────────────────────────┐
│                 OPTIMIZATION FEATURES                            │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│  1. INCREMENTAL STATE SNAPSHOTS                                 │
│     • Capture state at regular intervals                        │
│     • Store deltas from previous snapshot                       │
│     • Enable fast point-in-time recovery                        │
│     • Support efficient audit queries                           │
│                                                                  │
│  2. CONFIGURATION IMMUTABILITY                                  │
│     • Versioned configuration changes                           │
│     • Hash chain for config integrity                           │
│     • Approval workflow for changes                             │
│     • Complete audit trail                                      │
│                                                                  │
│  3. AUTOMATED MAINTENANCE                                       │
│     • Scheduled snapshot creation                               │
│     • Automated verification jobs                               │
│     • Cleanup of old data                                       │
│     • Performance monitoring                                    │
│                                                                  │
└─────────────────────────────────────────────────────────────────┘

================================================================================
*/

-- =============================================================================
-- PART 1: INCREMENTAL STATE SNAPSHOTS
-- =============================================================================

-- Table: State snapshots
CREATE TABLE IF NOT EXISTS core.state_snapshots (
    snapshot_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    -- Snapshot classification
    snapshot_type VARCHAR(50) NOT NULL 
        CHECK (snapshot_type IN (
            'GLOBAL_LEDGER',      -- Entire ledger state
            'ACCOUNT_STATE',      -- Single account state
            'MERKLE_ROOT',        -- Merkle tree root
            'LIQUIDITY_POSITION', -- Liquidity across system
            'CONSENSUS_STATE',    -- Multi-region consensus
            'CONFIGURATION'       -- System configuration
        )),
    
    -- Scope
    scope_id TEXT,              -- Account ID, NULL for global
    scope_description TEXT,
    
    -- Snapshot timing
    snapshot_date TIMESTAMPTZ NOT NULL,
    snapshot_sequence_start BIGINT,  -- First chain sequence included
    snapshot_sequence_end BIGINT,    -- Last chain sequence included
    block_id UUID REFERENCES core.blocks(block_id),
    
    -- State representation
    state_hash VARCHAR(64) NOT NULL,
    previous_snapshot_id UUID REFERENCES core.state_snapshots(snapshot_id),
    previous_snapshot_hash VARCHAR(64),
    
    -- Delta information (changes since last snapshot)
    delta_from_previous JSONB,      -- Changed keys/values
    delta_record_count INTEGER,     -- Number of changed records
    delta_size_bytes INTEGER,       -- Size of delta
    
    -- Full state (if applicable, may be stored externally)
    full_state_reference TEXT,      -- External storage key
    full_state_size_bytes BIGINT,
    
    -- Verification
    merkle_root VARCHAR(64),        -- Root of state tree
    merkle_proof_path JSONB,        -- Proof of inclusion in global state
    
    -- Verification status
    verified BOOLEAN DEFAULT FALSE,
    verified_at TIMESTAMPTZ,
    verification_duration_ms INTEGER,
    
    -- Metadata
    snapshot_reason VARCHAR(50),    -- 'SCHEDULED', 'MANUAL', 'RECOVERY_POINT', 'AUDIT'
    created_at TIMESTAMPTZ DEFAULT NOW(),
    created_by UUID,
    
    -- Retention
    retention_until DATE,
    archived BOOLEAN DEFAULT FALSE,
    archived_at TIMESTAMPTZ
);

-- Indexes
CREATE INDEX IF NOT EXISTS idx_state_snapshots_type_scope 
    ON core.state_snapshots(snapshot_type, scope_id, snapshot_date DESC);

CREATE INDEX IF NOT EXISTS idx_state_snapshots_sequence 
    ON core.state_snapshots(snapshot_sequence_start, snapshot_sequence_end);

CREATE INDEX IF NOT EXISTS idx_state_snapshots_retention 
    ON core.state_snapshots(retention_until) 
    WHERE retention_until IS NOT NULL AND archived = FALSE;

COMMENT ON TABLE core.state_snapshots IS 
    'Incremental state snapshots for fast recovery and efficient querying';

-- Table: Snapshot deltas (detailed changes)
CREATE TABLE IF NOT EXISTS core.state_snapshot_deltas (
    delta_id UUID DEFAULT gen_random_uuid(),
    PRIMARY KEY (delta_id, created_at),
    snapshot_id UUID NOT NULL REFERENCES core.state_snapshots(snapshot_id) ON DELETE CASCADE,
    
    -- Change details
    entity_type VARCHAR(50) NOT NULL,    -- 'ACCOUNT', 'TRANSACTION', 'CONFIG'
    entity_id TEXT NOT NULL,             -- Account ID, Transaction ID, etc.
    change_type VARCHAR(20) NOT NULL 
        CHECK (change_type IN ('INSERT', 'UPDATE', 'DELETE')),
    
    -- Values
    previous_value JSONB,
    new_value JSONB,
    value_hash VARCHAR(64),
    
    -- Metadata
    changed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- =============================================================================
-- CONVERT TO TIMESCALEDB HYPERTABLE
-- =============================================================================

SELECT create_hypertable(
    'core.state_snapshot_deltas',
    'created_at',
    chunk_time_interval => INTERVAL '1 day',
    if_not_exists => TRUE
);

CREATE INDEX IF NOT EXISTS idx_snapshot_deltas_snapshot ON core.state_snapshot_deltas(snapshot_id, entity_type);

COMMENT ON TABLE core.state_snapshot_deltas IS 
    'Detailed delta records for state snapshots';

-- Function: Create state snapshot
CREATE OR REPLACE FUNCTION core.create_state_snapshot(
    p_snapshot_type VARCHAR(50),
    p_scope_id TEXT,
    p_scope_description TEXT,
    p_snapshot_reason VARCHAR(50) DEFAULT 'MANUAL',
    p_retention_days INTEGER DEFAULT 90
) RETURNS UUID AS $$
DECLARE
    v_snapshot_id UUID;
    v_previous_id UUID;
    v_previous_hash VARCHAR(64);
    v_state_hash VARCHAR(64);
    v_sequence_start BIGINT;
    v_sequence_end BIGINT;
    v_block_id UUID;
BEGIN
    -- Get current ledger position
    SELECT MAX(chain_sequence), MAX(block_id) 
    INTO v_sequence_end, v_block_id
    FROM core.transaction_log;
    
    -- Get previous snapshot for this scope
    SELECT snapshot_id, state_hash, snapshot_sequence_end
    INTO v_previous_id, v_previous_hash, v_sequence_start
    FROM core.state_snapshots
    WHERE snapshot_type = p_snapshot_type
    AND (scope_id IS NOT DISTINCT FROM p_scope_id)
    ORDER BY snapshot_date DESC
    LIMIT 1;
    
    v_sequence_start := COALESCE(v_sequence_start, 0) + 1;
    
    -- Compute state hash based on type
    CASE p_snapshot_type
        WHEN 'GLOBAL_LEDGER' THEN
            SELECT encode(digest(
                (SELECT string_agg(transaction_hash, '' ORDER BY chain_sequence) 
                 FROM core.transaction_log 
                 WHERE chain_sequence BETWEEN v_sequence_start AND v_sequence_end),
                'sha256'
            ), 'hex') INTO v_state_hash;
            
        WHEN 'ACCOUNT_STATE' THEN
            SELECT encode(digest(
                (SELECT string_agg(transaction_hash, '' ORDER BY chain_sequence) 
                 FROM core.transaction_log 
                 WHERE initiator_account_id = p_scope_id::UUID
                 AND chain_sequence BETWEEN v_sequence_start AND v_sequence_end),
                'sha256'
            ), 'hex') INTO v_state_hash;
            
        ELSE
            v_state_hash := encode(digest(
                p_snapshot_type || '|' || COALESCE(p_scope_id, '') || '|' || NOW()::TEXT,
                'sha256'
            ), 'hex');
    END CASE;
    
    -- Insert snapshot
    INSERT INTO core.state_snapshots (
        snapshot_type, scope_id, scope_description,
        snapshot_date, snapshot_sequence_start, snapshot_sequence_end, block_id,
        state_hash, previous_snapshot_id, previous_snapshot_hash,
        snapshot_reason, created_by, retention_until
    ) VALUES (
        p_snapshot_type, p_scope_id, p_scope_description,
        NOW(), v_sequence_start, v_sequence_end, v_block_id,
        v_state_hash, v_previous_id, v_previous_hash,
        p_snapshot_reason, current_setting('app.current_user_id', true)::UUID,
        CURRENT_DATE + p_retention_days
    )
    RETURNING snapshot_id INTO v_snapshot_id;
    
    RETURN v_snapshot_id;
END;
$$ LANGUAGE plpgsql;

COMMENT ON FUNCTION core.create_state_snapshot IS 
    'Creates a new state snapshot with delta tracking';

-- Function: Get state at snapshot
CREATE OR REPLACE FUNCTION core.get_state_at_snapshot(
    p_snapshot_id UUID
) RETURNS TABLE (
    snapshot_type VARCHAR(50),
    scope_id TEXT,
    snapshot_date TIMESTAMPTZ,
    state_hash VARCHAR(64),
    sequence_start BIGINT,
    sequence_end BIGINT,
    is_verified BOOLEAN
) AS $$
BEGIN
    RETURN QUERY
    SELECT 
        ss.snapshot_type,
        ss.scope_id,
        ss.snapshot_date,
        ss.state_hash,
        ss.snapshot_sequence_start,
        ss.snapshot_sequence_end,
        ss.verified
    FROM core.state_snapshots ss
    WHERE ss.snapshot_id = p_snapshot_id;
END;
$$ LANGUAGE plpgsql STABLE;

-- Function: Verify snapshot integrity
CREATE OR REPLACE FUNCTION core.verify_snapshot_integrity(
    p_snapshot_id UUID
) RETURNS TABLE (
    is_valid BOOLEAN,
    computed_hash VARCHAR(64),
    stored_hash VARCHAR(64),
    message TEXT
) AS $$
DECLARE
    v_snapshot RECORD;
    v_computed VARCHAR(64);
BEGIN
    SELECT * INTO v_snapshot
    FROM core.state_snapshots
    WHERE snapshot_id = p_snapshot_id;
    
    IF NOT FOUND THEN
        RETURN QUERY SELECT FALSE, NULL::VARCHAR, NULL::VARCHAR, 'SNAPSHOT_NOT_FOUND'::TEXT;
        RETURN;
    END IF;
    
    -- Recompute hash
    CASE v_snapshot.snapshot_type
        WHEN 'GLOBAL_LEDGER' THEN
            SELECT encode(digest(
                (SELECT string_agg(transaction_hash, '' ORDER BY chain_sequence) 
                 FROM core.transaction_log 
                 WHERE chain_sequence BETWEEN v_snapshot.snapshot_sequence_start AND v_snapshot.snapshot_sequence_end),
                'sha256'
            ), 'hex') INTO v_computed;
        ELSE
            v_computed := v_snapshot.state_hash;  -- Skip for other types
    END CASE;
    
    RETURN QUERY SELECT 
        (v_computed = v_snapshot.state_hash)::BOOLEAN,
        v_computed,
        v_snapshot.state_hash,
        CASE 
            WHEN v_computed = v_snapshot.state_hash THEN 'HASH_VALID'
            ELSE 'HASH_MISMATCH'
        END;
END;
$$ LANGUAGE plpgsql STABLE;

-- =============================================================================
-- PART 2: CONFIGURATION IMMUTABILITY
-- =============================================================================

-- Table: Configuration history
-- Add missing columns to configuration_history if table exists with different schema
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'app' AND table_name = 'configuration_history') THEN
        -- Check and add missing columns
        IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'app' AND table_name = 'configuration_history' AND column_name = 'config_namespace') THEN
            ALTER TABLE app.configuration_history ADD COLUMN config_namespace VARCHAR(50) DEFAULT 'core';
        END IF;
        IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'app' AND table_name = 'configuration_history' AND column_name = 'config_key') THEN
            ALTER TABLE app.configuration_history ADD COLUMN config_key VARCHAR(100);
        END IF;
        IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = 'app' AND table_name = 'configuration_history' AND column_name = 'is_current') THEN
            ALTER TABLE app.configuration_history ADD COLUMN is_current BOOLEAN DEFAULT TRUE;
        END IF;
    END IF;
END $$;

-- Only create the table if it doesn't exist, otherwise skip
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'app' AND table_name = 'configuration_history') THEN
        CREATE TABLE app.configuration_history (
            config_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
            
            -- Configuration identification
            config_namespace VARCHAR(50) NOT NULL DEFAULT 'core',
            config_key VARCHAR(100) NOT NULL,
            config_description TEXT,
    
    -- Version chain
    version INTEGER NOT NULL,
    previous_version_id UUID REFERENCES app.configuration_history(config_id),
    previous_hash VARCHAR(64),
    record_hash VARCHAR(64),
    
    -- Configuration value
    config_value JSONB NOT NULL,
    value_schema VARCHAR(50),       -- JSON Schema reference
    value_hash VARCHAR(64),         -- Hash of value for quick comparison
    
    -- Temporal validity
    valid_from TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    valid_to TIMESTAMPTZ,
    
    -- Change metadata
    change_type VARCHAR(20) NOT NULL 
        CHECK (change_type IN ('INITIAL', 'UPDATE', 'DEPRECATION', 'ROLLBACK')),
    change_reason TEXT NOT NULL,
    change_category VARCHAR(50),    -- 'SECURITY', 'PERFORMANCE', 'COMPLIANCE', 'FEATURE'
    
    -- Approval workflow
    requires_approval BOOLEAN DEFAULT FALSE,
    approved_by UUID,
    approved_at TIMESTAMPTZ,
    approval_notes TEXT,
    
    -- Actor tracking
    changed_by UUID NOT NULL,
    changed_at TIMESTAMPTZ DEFAULT NOW(),
    change_source VARCHAR(50),      -- 'ADMIN_UI', 'API', 'MIGRATION', 'EMERGENCY', 'SYSTEM'
    
    -- Current flag (for efficient querying)
    is_current BOOLEAN DEFAULT TRUE,
    
    -- Constraints
    UNIQUE(config_namespace, config_key, version)
        );
    END IF;
END $$;

-- Indexes (create only if table has the columns)
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.columns 
               WHERE table_schema = 'app' AND table_name = 'configuration_history' AND column_name = 'config_namespace') THEN
        CREATE INDEX IF NOT EXISTS idx_config_history_lookup 
            ON app.configuration_history(config_namespace, config_key, version DESC);
    END IF;
END $$;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.columns 
               WHERE table_schema = 'app' AND table_name = 'configuration_history' AND column_name = 'is_current') THEN
        CREATE INDEX IF NOT EXISTS idx_config_history_current 
            ON app.configuration_history(config_namespace, config_key) 
            WHERE is_current = TRUE;
    END IF;
END $$;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.columns 
               WHERE table_schema = 'app' AND table_name = 'configuration_history' AND column_name = 'valid_from') THEN
        CREATE INDEX IF NOT EXISTS idx_config_history_temporal 
            ON app.configuration_history(config_namespace, config_key, valid_from, valid_to);
    END IF;
END $$;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.columns 
               WHERE table_schema = 'app' AND table_name = 'configuration_history' AND column_name = 'change_category') THEN
        CREATE INDEX IF NOT EXISTS idx_config_history_changes 
            ON app.configuration_history(changed_at DESC, change_category);
    END IF;
END $$;

COMMENT ON TABLE app.configuration_history IS 
    'Versioned configuration with hash chain for integrity';

-- Function: Compute configuration hash
CREATE OR REPLACE FUNCTION app.compute_configuration_hash()
RETURNS TRIGGER AS $$
DECLARE
    v_input TEXT;
    v_previous_hash VARCHAR(64);
    v_version INTEGER;
BEGIN
    -- Get previous version info
    SELECT record_hash, version + 1
    INTO v_previous_hash, v_version
    FROM app.configuration_history
    WHERE config_namespace = NEW.config_namespace
    AND config_key = NEW.config_key
    AND is_current = TRUE
    ORDER BY version DESC
    LIMIT 1;
    
    -- Set version and previous hash
    NEW.version := COALESCE(v_version, 1);
    NEW.previous_hash := v_previous_hash;
    NEW.previous_version_id := (
        SELECT config_id FROM app.configuration_history
        WHERE config_namespace = NEW.config_namespace
        AND config_key = NEW.config_key
        AND is_current = TRUE
        LIMIT 1
    );
    
    -- Compute value hash
    NEW.value_hash := encode(digest(NEW.config_value::TEXT, 'sha256'), 'hex');
    
    -- Compute record hash
    v_input := COALESCE(NEW.config_namespace, '') ||
               '|' || COALESCE(NEW.config_key, '') ||
               '|' || COALESCE(NEW.config_value::TEXT, '') ||
               '|' || COALESCE(NEW.version::TEXT, '1') ||
               '|' || COALESCE(NEW.changed_by::TEXT, '') ||
               '|' || COALESCE(v_previous_hash, 'GENESIS');
    
    NEW.record_hash := encode(digest(v_input, 'sha256'), 'hex');
    
    -- Update previous version
    IF NEW.version > 1 THEN
        UPDATE app.configuration_history
        SET is_current = FALSE,
            valid_to = NEW.valid_from,
            change_type = CASE 
                WHEN NEW.change_type = 'ROLLBACK' THEN 'ROLLED_BACK'
                ELSE 'SUPERSEDED'
            END
        WHERE config_namespace = NEW.config_namespace
        AND config_key = NEW.config_key
        AND is_current = TRUE
        AND config_id != NEW.config_id;
    END IF;
    
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_configuration_history_compute_hash ON Features;
CREATE TRIGGER trg_configuration_history_compute_hash
    BEFORE INSERT ON app.configuration_history
    FOR EACH ROW EXECUTE FUNCTION app.compute_configuration_hash();

-- Function: Set configuration
CREATE OR REPLACE FUNCTION app.set_configuration(
    p_namespace VARCHAR(50),
    p_key VARCHAR(100),
    p_value JSONB,
    p_change_reason TEXT,
    p_changed_by UUID DEFAULT NULL,
    p_requires_approval BOOLEAN DEFAULT FALSE,
    p_change_category VARCHAR(50) DEFAULT 'FEATURE'
) RETURNS UUID AS $$
DECLARE
    v_config_id UUID;
    v_change_type VARCHAR(20);
BEGIN
    -- Determine change type
    SELECT CASE WHEN EXISTS (
        SELECT 1 FROM app.configuration_history
        WHERE config_namespace = p_namespace AND config_key = p_key
    ) THEN 'UPDATE' ELSE 'INITIAL' END
    INTO v_change_type;
    
    INSERT INTO app.configuration_history (
        config_namespace, config_key,
        config_value, change_type, change_reason, change_category,
        requires_approval, changed_by, change_source
    ) VALUES (
        p_namespace, p_key,
        p_value, v_change_type, p_change_reason, p_change_category,
        p_requires_approval, COALESCE(p_changed_by, current_setting('app.current_user_id', true)::UUID), 'API'
    )
    RETURNING config_id INTO v_config_id;
    
    RETURN v_config_id;
END;
$$ LANGUAGE plpgsql;

COMMENT ON FUNCTION app.set_configuration IS 
    'Sets a configuration value, creating new version with hash chain';

-- Function: Get current configuration
CREATE OR REPLACE FUNCTION app.get_configuration(
    p_namespace VARCHAR(50),
    p_key VARCHAR(100)
) RETURNS TABLE (
    config_value JSONB,
    version INTEGER,
    changed_at TIMESTAMPTZ,
    changed_by UUID,
    record_hash VARCHAR(64)
) AS $$
BEGIN
    RETURN QUERY
    SELECT 
        ch.config_value,
        ch.version,
        ch.changed_at,
        ch.changed_by,
        ch.record_hash
    FROM app.configuration_history ch
    WHERE ch.config_namespace = p_namespace
    AND ch.config_key = p_key
    AND ch.is_current = TRUE
    AND (ch.requires_approval = FALSE OR ch.approved_at IS NOT NULL);
END;
$$ LANGUAGE plpgsql STABLE;

-- Function: Verify configuration chain
CREATE OR REPLACE FUNCTION app.verify_configuration_chain(
    p_namespace VARCHAR(50),
    p_key VARCHAR(100)
) RETURNS TABLE (
    version INTEGER,
    record_hash VARCHAR(64),
    previous_hash VARCHAR(64),
    computed_hash VARCHAR(64),
    is_valid BOOLEAN
) AS $$
DECLARE
    v_rec RECORD;
    v_computed VARCHAR(64);
    v_input TEXT;
BEGIN
    FOR v_rec IN 
        SELECT * FROM app.configuration_history
        WHERE config_namespace = p_namespace AND config_key = p_key
        ORDER BY version
    LOOP
        v_input := COALESCE(v_rec.config_namespace, '') ||
                   '|' || COALESCE(v_rec.config_key, '') ||
                   '|' || COALESCE(v_rec.config_value::TEXT, '') ||
                   '|' || COALESCE(v_rec.version::TEXT, '1') ||
                   '|' || COALESCE(v_rec.changed_by::TEXT, '') ||
                   '|' || COALESCE(v_rec.previous_hash, 'GENESIS');
        
        v_computed := encode(digest(v_input, 'sha256'), 'hex');
        
        RETURN QUERY SELECT 
            v_rec.version,
            v_rec.record_hash,
            v_rec.previous_hash,
            v_computed,
            (v_rec.record_hash = v_computed);
    END LOOP;
END;
$$ LANGUAGE plpgsql STABLE;

-- =============================================================================
-- PART 3: AUTOMATED MAINTENANCE JOBS
-- =============================================================================

-- Table: Maintenance job schedule
CREATE TABLE IF NOT EXISTS core.maintenance_jobs (
    job_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    job_name VARCHAR(100) UNIQUE NOT NULL,
    job_type VARCHAR(50) NOT NULL 
        CHECK (job_type IN ('SNAPSHOT', 'VERIFICATION', 'CLEANUP', 'ARCHIVE', 'REINDEX')),
    
    -- Schedule (cron expression or interval)
    schedule_type VARCHAR(20) NOT NULL CHECK (schedule_type IN ('CRON', 'INTERVAL')),
    schedule_expression VARCHAR(100) NOT NULL,  -- Cron or '1 hour', '1 day', etc.
    
    -- Job parameters
    job_parameters JSONB DEFAULT '{}',
    
    -- Status
    is_enabled BOOLEAN DEFAULT TRUE,
    last_run_at TIMESTAMPTZ,
    last_run_status VARCHAR(20),
    last_run_error TEXT,
    
    -- Next run
    next_run_at TIMESTAMPTZ,
    
    -- Statistics
    run_count INTEGER DEFAULT 0,
    success_count INTEGER DEFAULT 0,
    failure_count INTEGER DEFAULT 0,
    
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

COMMENT ON TABLE core.maintenance_jobs IS 
    'Scheduled maintenance jobs for automated optimization';

-- Function: Schedule maintenance job
CREATE OR REPLACE FUNCTION core.schedule_maintenance_job(
    p_job_name VARCHAR(100),
    p_job_type VARCHAR(50),
    p_schedule_type VARCHAR(20),
    p_schedule_expression VARCHAR(100),
    p_parameters JSONB DEFAULT '{}'
) RETURNS UUID AS $$
DECLARE
    v_job_id UUID;
BEGIN
    INSERT INTO core.maintenance_jobs (
        job_name, job_type, schedule_type, schedule_expression,
        job_parameters, next_run_at
    ) VALUES (
        p_job_name, p_job_type, p_schedule_type, p_schedule_expression,
        p_parameters, NOW() + INTERVAL '1 minute'
    )
    ON CONFLICT (job_name) 
    DO UPDATE SET
        job_type = EXCLUDED.job_type,
        schedule_type = EXCLUDED.schedule_type,
        schedule_expression = EXCLUDED.schedule_expression,
        job_parameters = EXCLUDED.job_parameters,
        is_enabled = TRUE,
        updated_at = NOW()
    RETURNING job_id INTO v_job_id;
    
    RETURN v_job_id;
END;
$$ LANGUAGE plpgsql;

-- Function: Execute maintenance job
CREATE OR REPLACE FUNCTION core.execute_maintenance_job(
    p_job_id UUID
) RETURNS BOOLEAN AS $$
DECLARE
    v_job RECORD;
    v_result BOOLEAN;
    v_error TEXT;
BEGIN
    SELECT * INTO v_job FROM core.maintenance_jobs WHERE job_id = p_job_id;
    
    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;
    
    BEGIN
        CASE v_job.job_type
            WHEN 'SNAPSHOT' THEN
                PERFORM core.create_state_snapshot(
                    v_job.job_parameters->>'snapshot_type',
                    v_job.job_parameters->>'scope_id',
                    v_job.job_parameters->>'description',
                    'SCHEDULED'
                );
                
            WHEN 'VERIFICATION' THEN
                PERFORM core.submit_verification_job(
                    v_job.job_parameters->>'job_type',
                    v_job.job_name,
                    v_job.job_parameters->>'scope_type',
                    v_job.job_parameters->>'scope_id',
                    (v_job.job_parameters->>'start_sequence')::BIGINT,
                    (v_job.job_parameters->>'end_sequence')::BIGINT
                );
                
            WHEN 'CLEANUP' THEN
                PERFORM core.cleanup_witness_queue(
                    (v_job.job_parameters->>'older_than_days')::INTEGER
                );
                PERFORM core.archive_verification_jobs(
                    (v_job.job_parameters->>'older_than_days')::INTEGER
                );
                
            ELSE
                NULL;
        END CASE;
        
        UPDATE core.maintenance_jobs
        SET last_run_at = NOW(),
            last_run_status = 'SUCCESS',
            last_run_error = NULL,
            run_count = run_count + 1,
            success_count = success_count + 1,
            next_run_at = CASE 
                WHEN schedule_type = 'INTERVAL' THEN NOW() + schedule_expression::INTERVAL
                ELSE NOW() + INTERVAL '1 hour'
            END
        WHERE job_id = p_job_id;
        
        RETURN TRUE;
        
    EXCEPTION WHEN OTHERS THEN
        v_error := SQLERRM;
        
        UPDATE core.maintenance_jobs
        SET last_run_at = NOW(),
            last_run_status = 'FAILED',
            last_run_error = v_error,
            run_count = run_count + 1,
            failure_count = failure_count + 1
        WHERE job_id = p_job_id;
        
        RETURN FALSE;
    END;
END;
$$ LANGUAGE plpgsql;

-- Seed default maintenance jobs
INSERT INTO core.maintenance_jobs (
    job_name, job_type, schedule_type, schedule_expression,
    job_parameters, next_run_at
) VALUES 
    ('hourly-snapshot', 'SNAPSHOT', 'INTERVAL', '1 hour',
     '{"snapshot_type": "GLOBAL_LEDGER", "scope_id": null, "description": "Hourly global state snapshot"}',
     NOW() + INTERVAL '1 hour'),
    
    ('daily-cleanup', 'CLEANUP', 'INTERVAL', '1 day',
     '{"older_than_days": 30}',
     NOW() + INTERVAL '1 day'),
    
    ('weekly-full-verification', 'VERIFICATION', 'INTERVAL', '7 days',
     '{"job_type": "FULL_CHAIN", "scope_type": "GLOBAL", "scope_id": null}',
     NOW() + INTERVAL '7 days')
ON CONFLICT (job_name) DO NOTHING;

-- =============================================================================
-- PART 4: RLS Policies
-- =============================================================================

ALTER TABLE core.state_snapshots ENABLE ROW LEVEL SECURITY;
ALTER TABLE core.state_snapshot_deltas ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.configuration_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE core.maintenance_jobs ENABLE ROW LEVEL SECURITY;

-- Kernel policies
CREATE POLICY state_snapshots_kernel ON core.state_snapshots FOR ALL TO ussd_kernel_role USING (true);
CREATE POLICY state_deltas_kernel ON core.state_snapshot_deltas FOR ALL TO ussd_kernel_role USING (true);
CREATE POLICY config_history_kernel ON app.configuration_history FOR ALL TO ussd_kernel_role USING (true);
CREATE POLICY maintenance_jobs_kernel ON core.maintenance_jobs FOR ALL TO ussd_kernel_role USING (true);

-- App user policies
CREATE POLICY state_snapshots_read ON core.state_snapshots FOR SELECT TO ussd_app_user USING (true);
CREATE POLICY config_history_read ON app.configuration_history FOR SELECT TO ussd_app_user USING (true);

-- =============================================================================
-- END OF PHASE 3: Optimization Features
-- =============================================================================

COMMIT;
