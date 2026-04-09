-- =============================================================================
-- Migration: V102__improvements_master_deployment
-- Description: Improvements: master_deployment
-- Dependencies: V101
-- Generated: 2026-04-02 16:56:47 UTC
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- =============================================================================
-- USSD KERNEL IMPROVEMENTS - Master Deployment Script
-- Enterprise-Grade Immutable Ledger System
-- =============================================================================
-- FILENAME:    999_master_deployment.sql
-- DESCRIPTION: Master deployment script for all architectural improvements
--              Run this script to deploy all improvements in correct order
-- 
-- DEPLOYMENT ORDER:
--   1. Phase 1A: Witness Hash Integration
--   2. Phase 1B: Financial Table Hash Chaining
--   3. Phase 1C: Verification Job Queue
--   4. Phase 2A: Zero-Knowledge Proof Support
--   5. Phase 2B: Sparse Merkle Tree Infrastructure
--   6. Phase 2C: Geographic Anchors
--   7. Phase 3: Optimization Features
-- 
-- COMPLIANCE:  All improvements meet enterprise-grade standards
-- =============================================================================

-- ECHO: '================================================================================'
-- ECHO: 'USSD IMMUTABLE LEDGER - ARCHITECTURAL IMPROVEMENTS DEPLOYMENT'
-- ECHO: '================================================================================'
-- ECHO: ''
-- ECHO: 'This script deploys all Phase 1-3 improvements:'
-- ECHO: '  Phase 1: Critical Improvements (Witness, Financial Hash, Verification)'
-- ECHO: '  Phase 2: Enhanced Features (ZK Proofs, SMT, Geographic Anchors)'
-- ECHO: '  Phase 3: Optimization (Snapshots, Config Immutability, Maintenance)'
-- ECHO: ''
-- ECHO: 'Estimated deployment time: 5-10 minutes'
-- ECHO: '================================================================================'
-- ECHO: ''

-- =============================================================================
-- PRE-DEPLOYMENT CHECKS
-- =============================================================================

DO $$
BEGIN
    RAISE NOTICE 'Running pre-deployment checks...';
    
    -- Check required extensions
    IF NOT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'pgcrypto') THEN
        RAISE EXCEPTION 'Required extension pgcrypto is not installed';
    END IF;
    
    -- Check required schemas exist
    IF NOT EXISTS (SELECT 1 FROM information_schema.schemata WHERE schema_name = 'core') THEN
        RAISE EXCEPTION 'Required schema core does not exist';
    END IF;
    
    IF NOT EXISTS (SELECT 1 FROM information_schema.schemata WHERE schema_name = 'financial') THEN
        RAISE EXCEPTION 'Required schema financial does not exist';
    END IF;
    
    IF NOT EXISTS (SELECT 1 FROM information_schema.schemata WHERE schema_name = 'app') THEN
        RAISE EXCEPTION 'Required schema app does not exist';
    END IF;
    
    -- Check required tables exist
    IF NOT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_name = 'transaction_log') THEN
        RAISE EXCEPTION 'Required table core.transaction_log does not exist';
    END IF;
    
    IF NOT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_name = 'blocks') THEN
        RAISE EXCEPTION 'Required table core.blocks does not exist';
    END IF;
    
    RAISE NOTICE 'Pre-deployment checks passed';
END;
$$;

-- ECHO: 'Pre-deployment checks passed'
-- ECHO: ''

-- =============================================================================
-- DEPLOYMENT TRACKING
-- =============================================================================

CREATE TABLE IF NOT EXISTS core.improvement_deployment_log (
    deployment_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    phase VARCHAR(10) NOT NULL,
    improvement_name VARCHAR(100) NOT NULL,
    file_name VARCHAR(100) NOT NULL,
    deployment_status VARCHAR(20) NOT NULL,
    deployment_started_at TIMESTAMPTZ DEFAULT NOW(),
    deployment_completed_at TIMESTAMPTZ,
    error_message TEXT,
    deployed_by VARCHAR(100) DEFAULT CURRENT_USER
);

-- Function to log deployment
CREATE OR REPLACE FUNCTION core.log_improvement_deployment(
    p_phase VARCHAR(10),
    p_name VARCHAR(100),
    p_file VARCHAR(100),
    p_status VARCHAR(20),
    p_error TEXT DEFAULT NULL
) RETURNS VOID AS $$
BEGIN
    INSERT INTO core.improvement_deployment_log (
        phase, improvement_name, file_name, deployment_status, error_message
    ) VALUES (p_phase, p_name, p_file, p_status, p_error);
END;
$$ LANGUAGE plpgsql;

-- =============================================================================
-- PHASE 1A: WITNESS HASH INTEGRATION
-- =============================================================================

-- ECHO: 'Deploying Phase 1A: Witness Hash Integration...'

DO $$
BEGIN
    PERFORM core.log_improvement_deployment('1A', 'Witness Hash Integration', '001_witness_hash_integration.sql', 'STARTED');
    RAISE NOTICE 'Phase 1A: Adding witness hash fields to transaction_log...';
    
    -- Add witness fields to transaction_log
    ALTER TABLE core.transaction_log 
        ADD COLUMN IF NOT EXISTS witness_hash VARCHAR(64),
        ADD COLUMN IF NOT EXISTS witness_provider VARCHAR(50),
        ADD COLUMN IF NOT EXISTS witness_anchor_tx VARCHAR(100),
        ADD COLUMN IF NOT EXISTS witnessed_at TIMESTAMPTZ,
        ADD COLUMN IF NOT EXISTS witness_confirmation_count INTEGER DEFAULT 0,
        ADD COLUMN IF NOT EXISTS witness_block_number BIGINT,
        ADD COLUMN IF NOT EXISTS witness_finalized BOOLEAN DEFAULT FALSE,
        ADD COLUMN IF NOT EXISTS witness_metadata JSONB DEFAULT '{}';
    
    RAISE NOTICE 'Phase 1A: Creating witness submission queue...';
    
    -- Create witness submission queue
    CREATE TABLE IF NOT EXISTS core.witness_submission_queue (
        queue_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        transaction_id BIGINT NOT NULL, -- References core.transaction_log (composite PK prevents direct FK)
        transaction_hash VARCHAR(64) NOT NULL,
        witness_provider VARCHAR(50) NOT NULL,
        witness_priority INTEGER DEFAULT 5 CHECK (witness_priority BETWEEN 1 AND 10),
        status VARCHAR(20) DEFAULT 'PENDING',
        submission_attempts INTEGER DEFAULT 0,
        max_attempts INTEGER DEFAULT 3,
        next_attempt_at TIMESTAMPTZ,
        submitted_at TIMESTAMPTZ,
        confirmed_at TIMESTAMPTZ,
        failed_at TIMESTAMPTZ,
        provider_request_id VARCHAR(100),
        provider_response JSONB,
        provider_error_code VARCHAR(50),
        error_message TEXT,
        anchor_transaction_id VARCHAR(100),
        anchor_block_number BIGINT,
        anchor_timestamp TIMESTAMPTZ,
        anchor_merkle_path JSONB,
        created_at TIMESTAMPTZ DEFAULT NOW(),
        updated_at TIMESTAMPTZ DEFAULT NOW(),
        created_by UUID,
        UNIQUE(transaction_id, witness_provider)
    );
    
    -- Create indexes
    CREATE INDEX IF NOT EXISTS idx_witness_queue_status 
        ON core.witness_submission_queue(status, created_at) 
        WHERE status IN ('PENDING', 'RETRYING');
    
    CREATE INDEX IF NOT EXISTS idx_transaction_log_witness_pending 
        ON core.transaction_log(transaction_id) 
        WHERE witness_hash IS NULL AND status = 'completed';
    
    RAISE NOTICE 'Phase 1A: Creating witness provider config...';
    
    -- Create provider config table
    CREATE TABLE IF NOT EXISTS core.witness_provider_config (
        provider_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        provider_code VARCHAR(50) UNIQUE NOT NULL,
        provider_name VARCHAR(100) NOT NULL,
        provider_type VARCHAR(50) NOT NULL,
        network_name VARCHAR(50),
        network_id INTEGER,
        min_confirmations INTEGER DEFAULT 1,
        finality_confirmations INTEGER DEFAULT 6,
        confirmation_timeout_hours INTEGER DEFAULT 24,
        rate_limit_requests_per_minute INTEGER DEFAULT 60,
        rate_limit_burst INTEGER DEFAULT 10,
        cost_per_submission NUMERIC(20,8),
        cost_currency VARCHAR(3) DEFAULT 'USD',
        api_endpoint VARCHAR(255),
        api_timeout_seconds INTEGER DEFAULT 30,
        is_active BOOLEAN DEFAULT TRUE,
        is_default BOOLEAN DEFAULT FALSE,
        provider_metadata JSONB DEFAULT '{}',
        created_at TIMESTAMPTZ DEFAULT NOW(),
        updated_at TIMESTAMPTZ DEFAULT NOW()
    );
    
    -- Seed providers
    INSERT INTO core.witness_provider_config (
        provider_code, provider_name, provider_type, network_name, network_id,
        min_confirmations, finality_confirmations, is_active, is_default
    ) VALUES 
        ('BITCOIN', 'Bitcoin Mainnet', 'BLOCKCHAIN', 'mainnet', 1, 1, 6, TRUE, FALSE),
        ('ETHEREUM', 'Ethereum Mainnet', 'BLOCKCHAIN', 'mainnet', 1, 1, 12, TRUE, FALSE),
        ('RFC3161_TSA', 'Timestamp Authority', 'TIMESTAMP_AUTHORITY', NULL, NULL, 1, 1, TRUE, TRUE)
    ON CONFLICT (provider_code) DO NOTHING;
    
    RAISE NOTICE 'Phase 1A: Complete';
    PERFORM core.log_improvement_deployment('1A', 'Witness Hash Integration', '001_witness_hash_integration.sql', 'COMPLETED');
    
EXCEPTION WHEN OTHERS THEN
    PERFORM core.log_improvement_deployment('1A', 'Witness Hash Integration', '001_witness_hash_integration.sql', 'FAILED', SQLERRM);
    RAISE;
END;
$$;

-- ECHO: 'Phase 1A: Witness Hash Integration - COMPLETED'
-- ECHO: ''

-- =============================================================================
-- PHASE 1B: FINANCIAL TABLE HASH CHAINING
-- =============================================================================

-- ECHO: 'Deploying Phase 1B: Financial Table Hash Chaining...'

DO $$
BEGIN
    PERFORM core.log_improvement_deployment('1B', 'Financial Table Hash Chaining', '002_financial_hash_chaining.sql', 'STARTED');
    RAISE NOTICE 'Phase 1B: Adding hash fields to financial tables...';
    
    -- Fee schedules
    ALTER TABLE core.fee_schedules 
        ADD COLUMN IF NOT EXISTS version INTEGER DEFAULT 1,
        ADD COLUMN IF NOT EXISTS previous_version_id UUID REFERENCES core.fee_schedules(schedule_id),
        ADD COLUMN IF NOT EXISTS previous_hash VARCHAR(64),
        ADD COLUMN IF NOT EXISTS record_hash VARCHAR(64) NOT NULL DEFAULT 'PENDING',
        ADD COLUMN IF NOT EXISTS valid_from TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        ADD COLUMN IF NOT EXISTS valid_to TIMESTAMPTZ,
        ADD COLUMN IF NOT EXISTS superseded_by UUID REFERENCES core.fee_schedules(schedule_id),
        ADD COLUMN IF NOT EXISTS change_reason TEXT,
        ADD COLUMN IF NOT EXISTS approved_by UUID,
        ADD COLUMN IF NOT EXISTS approved_at TIMESTAMPTZ;
    
    -- Commission schedules
    ALTER TABLE financial.commission_schedules 
        ADD COLUMN IF NOT EXISTS version INTEGER DEFAULT 1,
        ADD COLUMN IF NOT EXISTS previous_version_id UUID REFERENCES financial.commission_schedules(schedule_id),
        ADD COLUMN IF NOT EXISTS previous_hash VARCHAR(64),
        ADD COLUMN IF NOT EXISTS record_hash VARCHAR(64) NOT NULL DEFAULT 'PENDING',
        ADD COLUMN IF NOT EXISTS valid_from TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        ADD COLUMN IF NOT EXISTS valid_to TIMESTAMPTZ,
        ADD COLUMN IF NOT EXISTS superseded_by UUID REFERENCES financial.commission_schedules(schedule_id),
        ADD COLUMN IF NOT EXISTS change_reason TEXT,
        ADD COLUMN IF NOT EXISTS approved_by UUID,
        ADD COLUMN IF NOT EXISTS approved_at TIMESTAMPTZ;
    
    -- Interest rates
    ALTER TABLE core.interest_rates 
        ADD COLUMN IF NOT EXISTS version INTEGER DEFAULT 1,
        ADD COLUMN IF NOT EXISTS previous_version_id UUID REFERENCES core.interest_rates(rate_id),
        ADD COLUMN IF NOT EXISTS previous_hash VARCHAR(64),
        ADD COLUMN IF NOT EXISTS record_hash VARCHAR(64) NOT NULL DEFAULT 'PENDING',
        ADD COLUMN IF NOT EXISTS valid_from TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        ADD COLUMN IF NOT EXISTS valid_to TIMESTAMPTZ,
        ADD COLUMN IF NOT EXISTS superseded_by UUID REFERENCES core.interest_rates(rate_id),
        ADD COLUMN IF NOT EXISTS change_reason TEXT,
        ADD COLUMN IF NOT EXISTS approved_by UUID,
        ADD COLUMN IF NOT EXISTS approved_at TIMESTAMPTZ;
    
    -- Create indexes
    CREATE INDEX IF NOT EXISTS idx_fee_schedules_version 
        ON core.fee_schedules(schedule_code, version DESC);
    CREATE INDEX IF NOT EXISTS idx_fee_schedules_current 
        ON core.fee_schedules(schedule_code) WHERE valid_to IS NULL;
    
    RAISE NOTICE 'Phase 1B: Complete';
    PERFORM core.log_improvement_deployment('1B', 'Financial Table Hash Chaining', '002_financial_hash_chaining.sql', 'COMPLETED');
    
EXCEPTION WHEN OTHERS THEN
    PERFORM core.log_improvement_deployment('1B', 'Financial Table Hash Chaining', '002_financial_hash_chaining.sql', 'FAILED', SQLERRM);
    RAISE;
END;
$$;

-- ECHO: 'Phase 1B: Financial Table Hash Chaining - COMPLETED'
-- ECHO: ''

-- =============================================================================
-- PHASE 1C: VERIFICATION JOB QUEUE
-- =============================================================================

-- ECHO: 'Deploying Phase 1C: Verification Job Queue...'

DO $$
BEGIN
    PERFORM core.log_improvement_deployment('1C', 'Verification Job Queue', '003_verification_job_queue.sql', 'STARTED');
    RAISE NOTICE 'Phase 1C: Creating verification job tables...';
    
    -- Create verification jobs table
    CREATE TABLE IF NOT EXISTS core.verification_jobs (
        job_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        job_type VARCHAR(50) NOT NULL,
        job_name VARCHAR(200) NOT NULL,
        job_description TEXT,
        scope_type VARCHAR(50),
        scope_id TEXT,
        scope_filter JSONB,
        start_sequence BIGINT,
        end_sequence BIGINT,
        start_date DATE,
        end_date DATE,
        verification_method VARCHAR(50) DEFAULT 'FULL',
        sample_percentage NUMERIC(5,2),
        sample_seed INTEGER,
        status VARCHAR(20) DEFAULT 'PENDING',
        status_message TEXT,
        worker_id TEXT,
        worker_host TEXT,
        worker_pid INTEGER,
        claimed_at TIMESTAMPTZ,
        queued_at TIMESTAMPTZ,
        started_at TIMESTAMPTZ,
        completed_at TIMESTAMPTZ,
        paused_at TIMESTAMPTZ,
        resumed_at TIMESTAMPTZ,
        timeout_seconds INTEGER DEFAULT 3600,
        heartbeat_at TIMESTAMPTZ,
        total_records BIGINT,
        processed_records BIGINT DEFAULT 0,
        failed_records BIGINT DEFAULT 0,
        skipped_records BIGINT DEFAULT 0,
        progress_percent NUMERIC(5,2) DEFAULT 0,
        current_sequence BIGINT,
        is_valid BOOLEAN,
        first_failure_sequence BIGINT,
        first_failure_hash VARCHAR(64),
        first_failure_record_id TEXT,
        expected_hash VARCHAR(64),
        actual_hash VARCHAR(64),
        failure_reason TEXT,
        failure_context JSONB,
        result_summary JSONB,
        result_details_id UUID,
        execution_time_ms INTEGER,
        records_per_second NUMERIC(10,2),
        max_retries INTEGER DEFAULT 0,
        retry_count INTEGER DEFAULT 0,
        retry_reason TEXT,
        parent_job_id UUID,
        dependent_jobs UUID[] DEFAULT '{}',
        created_at TIMESTAMPTZ DEFAULT NOW(),
        created_by UUID,
        priority INTEGER DEFAULT 5
    );
    
    -- Create indexes
    CREATE INDEX IF NOT EXISTS idx_verification_jobs_status_priority 
        ON core.verification_jobs(status, priority, created_at) 
        WHERE status IN ('PENDING', 'QUEUED');
    
    -- Create verification results table
    CREATE TABLE IF NOT EXISTS core.verification_results (
        result_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        job_id UUID NOT NULL REFERENCES core.verification_jobs(job_id) ON DELETE CASCADE,
        record_type VARCHAR(50) NOT NULL,
        record_id TEXT NOT NULL,
        sequence_number BIGINT,
        is_valid BOOLEAN NOT NULL,
        verification_timestamp TIMESTAMPTZ DEFAULT NOW(),
        stored_hash VARCHAR(64),
        computed_hash VARCHAR(64),
        previous_hash VARCHAR(64),
        error_type VARCHAR(50),
        error_message TEXT,
        error_context JSONB,
        processing_time_ms INTEGER,
        worker_id TEXT,
        created_at TIMESTAMPTZ DEFAULT NOW()
    );
    
    -- Convert to hypertable
    PERFORM create_hypertable(
        'core.verification_results',
        'created_at',
        chunk_time_interval => INTERVAL '1 day',
        if_not_exists => TRUE
    );
    
    RAISE NOTICE 'Phase 1C: Complete';
    PERFORM core.log_improvement_deployment('1C', 'Verification Job Queue', '003_verification_job_queue.sql', 'COMPLETED');
    
EXCEPTION WHEN OTHERS THEN
    PERFORM core.log_improvement_deployment('1C', 'Verification Job Queue', '003_verification_job_queue.sql', 'FAILED', SQLERRM);
    RAISE;
END;
$$;

-- ECHO: 'Phase 1C: Verification Job Queue - COMPLETED'
-- ECHO: ''

-- =============================================================================
-- PHASE 2A: ZERO-KNOWLEDGE PROOF SUPPORT
-- =============================================================================

-- ECHO: 'Deploying Phase 2A: Zero-Knowledge Proof Support...'

DO $$
BEGIN
    PERFORM core.log_improvement_deployment('2A', 'Zero-Knowledge Proof Support', '004_zero_knowledge_proofs.sql', 'STARTED');
    RAISE NOTICE 'Phase 2A: Creating ZK proof tables...';
    
    -- ZK proofs table
    CREATE TABLE IF NOT EXISTS core.zk_proofs (
        proof_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        proof_type VARCHAR(50) NOT NULL,
        transaction_id BIGINT, -- References core.transaction_log (composite PK prevents direct FK)
        account_id UUID REFERENCES core.account_registry(account_id),
        block_id UUID REFERENCES core.blocks(block_id),
        proof_system VARCHAR(50) NOT NULL,
        proof_version VARCHAR(20) DEFAULT '1.0',
        circuit_id VARCHAR(100) NOT NULL,
        circuit_hash VARCHAR(64),
        proof_data BYTEA,
        proof_data_hash VARCHAR(64),
        proof_data_storage_key TEXT,
        proof_size_bytes INTEGER,
        public_inputs JSONB NOT NULL,
        public_inputs_hash VARCHAR(64),
        private_inputs_commitment VARCHAR(64),
        private_inputs_schema TEXT,
        verifying_key_id UUID,
        verifying_key_hash VARCHAR(64),
        verification_status VARCHAR(20) DEFAULT 'PENDING',
        verified_at TIMESTAMPTZ,
        verified_by UUID,
        verification_time_ms INTEGER,
        verification_error TEXT,
        proof_generated_at TIMESTAMPTZ,
        proof_expires_at TIMESTAMPTZ,
        proof_revoked BOOLEAN DEFAULT FALSE,
        proof_revoked_at TIMESTAMPTZ,
        revocation_reason TEXT,
        trusted_setup_used BOOLEAN DEFAULT FALSE,
        setup_ceremony_id UUID,
        created_at TIMESTAMPTZ DEFAULT NOW(),
        created_by UUID,
        record_hash VARCHAR(64) NOT NULL DEFAULT 'PENDING'
    );
    
    CREATE INDEX IF NOT EXISTS idx_zk_proofs_type_system 
        ON core.zk_proofs(proof_type, proof_system, verification_status);
    
    -- Verifying keys table
    CREATE TABLE IF NOT EXISTS core.zk_verifying_keys (
        key_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        key_name VARCHAR(100) NOT NULL,
        key_version INTEGER DEFAULT 1,
        circuit_id VARCHAR(100) NOT NULL,
        circuit_description TEXT,
        circuit_constraints_count INTEGER,
        proof_system VARCHAR(50) NOT NULL,
        verifying_key BYTEA NOT NULL,
        verifying_key_hash VARCHAR(64) NOT NULL,
        key_size_bytes INTEGER,
        trusted_setup_id UUID,
        setup_ceremony_participants INTEGER,
        setup_ceremony_completed_at TIMESTAMPTZ,
        is_active BOOLEAN DEFAULT TRUE,
        is_deprecated BOOLEAN DEFAULT FALSE,
        deprecated_at TIMESTAMPTZ,
        deprecated_reason TEXT,
        created_at TIMESTAMPTZ DEFAULT NOW(),
        created_by UUID,
        UNIQUE(circuit_id, key_version)
    );
    
    RAISE NOTICE 'Phase 2A: Complete';
    PERFORM core.log_improvement_deployment('2A', 'Zero-Knowledge Proof Support', '004_zero_knowledge_proofs.sql', 'COMPLETED');
    
EXCEPTION WHEN OTHERS THEN
    PERFORM core.log_improvement_deployment('2A', 'Zero-Knowledge Proof Support', '004_zero_knowledge_proofs.sql', 'FAILED', SQLERRM);
    RAISE;
END;
$$;

-- ECHO: 'Phase 2A: Zero-Knowledge Proof Support - COMPLETED'
-- ECHO: ''

-- =============================================================================
-- PHASE 2B: SPARSE MERKLE TREE INFRASTRUCTURE
-- =============================================================================

-- ECHO: 'Deploying Phase 2B: Sparse Merkle Tree Infrastructure...'

DO $$
BEGIN
    PERFORM core.log_improvement_deployment('2B', 'Sparse Merkle Tree Infrastructure', '005_sparse_merkle_trees.sql', 'STARTED');
    RAISE NOTICE 'Phase 2B: Creating SMT tables...';
    
    -- SMT registry
    CREATE TABLE IF NOT EXISTS core.sparse_merkle_trees (
        tree_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        tree_name VARCHAR(100) UNIQUE NOT NULL,
        tree_type VARCHAR(50) NOT NULL,
        tree_depth INTEGER NOT NULL DEFAULT 256,
        default_leaf_value VARCHAR(64) DEFAULT '0000000000000000000000000000000000000000000000000000000000000000',
        root_hash VARCHAR(64),
        leaf_count BIGINT DEFAULT 0,
        node_count BIGINT DEFAULT 0,
        last_updated TIMESTAMPTZ,
        anchored_block_id UUID REFERENCES core.blocks(block_id),
        anchored_at TIMESTAMPTZ,
        is_active BOOLEAN DEFAULT TRUE,
        is_frozen BOOLEAN DEFAULT FALSE,
        frozen_at TIMESTAMPTZ,
        frozen_reason TEXT,
        tree_metadata JSONB DEFAULT '{}',
        created_at TIMESTAMPTZ DEFAULT NOW(),
        created_by UUID
    );
    
    -- SMT nodes
    CREATE TABLE IF NOT EXISTS core.sparse_merkle_nodes (
        node_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        tree_id UUID NOT NULL REFERENCES core.sparse_merkle_trees(tree_id) ON DELETE CASCADE,
        node_level INTEGER NOT NULL,
        node_path VARCHAR(256) NOT NULL,
        node_hash VARCHAR(64) NOT NULL,
        is_leaf BOOLEAN NOT NULL DEFAULT FALSE,
        is_default BOOLEAN DEFAULT FALSE,
        leaf_key VARCHAR(64),
        leaf_value_hash VARCHAR(64),
        leaf_value BYTEA,
        left_child_hash VARCHAR(64),
        right_child_hash VARCHAR(64),
        left_child_id UUID REFERENCES core.sparse_merkle_nodes(node_id),
        right_child_id UUID REFERENCES core.sparse_merkle_nodes(node_id),
        subtree_leaf_count BIGINT DEFAULT 0,
        subtree_hash VARCHAR(64),
        created_at TIMESTAMPTZ DEFAULT NOW(),
        updated_at TIMESTAMPTZ DEFAULT NOW(),
        UNIQUE(tree_id, node_level, node_path)
    );
    
    CREATE INDEX IF NOT EXISTS idx_smt_nodes_tree_lookup 
        ON core.sparse_merkle_nodes(tree_id, node_level, node_path);
    
    RAISE NOTICE 'Phase 2B: Complete';
    PERFORM core.log_improvement_deployment('2B', 'Sparse Merkle Tree Infrastructure', '005_sparse_merkle_trees.sql', 'COMPLETED');
    
EXCEPTION WHEN OTHERS THEN
    PERFORM core.log_improvement_deployment('2B', 'Sparse Merkle Tree Infrastructure', '005_sparse_merkle_trees.sql', 'FAILED', SQLERRM);
    RAISE;
END;
$$;

-- ECHO: 'Phase 2B: Sparse Merkle Tree Infrastructure - COMPLETED'
-- ECHO: ''

-- =============================================================================
-- PHASE 2C: GEOGRAPHIC ANCHORS
-- =============================================================================

-- ECHO: 'Deploying Phase 2C: Geographic Anchors...'

DO $$
BEGIN
    PERFORM core.log_improvement_deployment('2C', 'Geographic Anchors', '006_geographic_anchors.sql', 'STARTED');
    RAISE NOTICE 'Phase 2C: Creating geographic anchor tables...';
    
    -- Regions table
    CREATE TABLE IF NOT EXISTS core.regions (
        region_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        region_code VARCHAR(20) UNIQUE NOT NULL,
        region_name VARCHAR(100) NOT NULL,
        cloud_provider VARCHAR(50),
        country_code VARCHAR(2),
        timezone VARCHAR(50),
        replication_role VARCHAR(20) NOT NULL DEFAULT 'REPLICA',
        connection_endpoint VARCHAR(255),
        replication_slot_name VARCHAR(100),
        is_active BOOLEAN DEFAULT TRUE,
        is_writable BOOLEAN DEFAULT FALSE,
        last_heartbeat TIMESTAMPTZ,
        replication_lag_seconds INTEGER,
        replication_lag_bytes BIGINT,
        region_metadata JSONB DEFAULT '{}',
        created_at TIMESTAMPTZ DEFAULT NOW(),
        updated_at TIMESTAMPTZ DEFAULT NOW()
    );
    
    -- Seed default regions
    INSERT INTO core.regions (region_code, region_name, cloud_provider, replication_role, is_writable) VALUES
        ('us-east-1', 'US East (N. Virginia)', 'aws', 'PRIMARY', TRUE),
        ('eu-west-1', 'EU (Ireland)', 'aws', 'REPLICA', FALSE),
        ('ap-south-1', 'Asia Pacific (Mumbai)', 'aws', 'REPLICA', FALSE)
    ON CONFLICT (region_code) DO NOTHING;
    
    -- Geographic anchors
    CREATE TABLE IF NOT EXISTS core.geographic_anchors (
        anchor_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        block_id UUID NOT NULL REFERENCES core.blocks(block_id),
        chain_sequence BIGINT NOT NULL,
        region_code VARCHAR(20) NOT NULL REFERENCES core.regions(region_code),
        anchor_type VARCHAR(20) NOT NULL,
        local_block_hash VARCHAR(64) NOT NULL,
        local_merkle_root VARCHAR(64),
        local_transaction_count INTEGER,
        consensus_reached BOOLEAN DEFAULT FALSE,
        consensus_reached_at TIMESTAMPTZ,
        replication_status VARCHAR(20) DEFAULT 'PENDING',
        replication_lag_ms INTEGER,
        committed_at TIMESTAMPTZ,
        replicated_at TIMESTAMPTZ,
        verified BOOLEAN DEFAULT FALSE,
        verified_at TIMESTAMPTZ,
        verification_result JSONB,
        anchor_metadata JSONB DEFAULT '{}',
        created_at TIMESTAMPTZ DEFAULT NOW(),
        UNIQUE(block_id, region_code)
    );
    
    CREATE INDEX IF NOT EXISTS idx_geo_anchors_block 
        ON core.geographic_anchors(block_id, consensus_reached);
    
    -- Consensus state
    CREATE TABLE IF NOT EXISTS core.consensus_state (
        state_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        chain_sequence BIGINT NOT NULL UNIQUE,
        block_id UUID REFERENCES core.blocks(block_id),
        global_block_hash VARCHAR(64) NOT NULL,
        global_merkle_root VARCHAR(64),
        total_regions INTEGER NOT NULL,
        confirming_regions INTEGER NOT NULL,
        confirming_region_codes VARCHAR(20)[],
        consensus_status VARCHAR(20) DEFAULT 'FORMING',
        required_confirmations INTEGER DEFAULT 2,
        first_anchor_at TIMESTAMPTZ,
        consensus_at TIMESTAMPTZ,
        created_at TIMESTAMPTZ DEFAULT NOW(),
        updated_at TIMESTAMPTZ DEFAULT NOW()
    );
    
    RAISE NOTICE 'Phase 2C: Complete';
    PERFORM core.log_improvement_deployment('2C', 'Geographic Anchors', '006_geographic_anchors.sql', 'COMPLETED');
    
EXCEPTION WHEN OTHERS THEN
    PERFORM core.log_improvement_deployment('2C', 'Geographic Anchors', '006_geographic_anchors.sql', 'FAILED', SQLERRM);
    RAISE;
END;
$$;

-- ECHO: 'Phase 2C: Geographic Anchors - COMPLETED'
-- ECHO: ''

-- =============================================================================
-- PHASE 3: OPTIMIZATION FEATURES
-- =============================================================================

-- ECHO: 'Deploying Phase 3: Optimization Features...'

DO $$
BEGIN
    PERFORM core.log_improvement_deployment('3', 'Optimization Features', '007_optimization_features.sql', 'STARTED');
    RAISE NOTICE 'Phase 3: Creating state snapshots table...';
    
    -- State snapshots
    CREATE TABLE IF NOT EXISTS core.state_snapshots (
        snapshot_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        snapshot_type VARCHAR(50) NOT NULL,
        scope_id TEXT,
        scope_description TEXT,
        snapshot_date TIMESTAMPTZ NOT NULL,
        snapshot_sequence_start BIGINT,
        snapshot_sequence_end BIGINT,
        block_id UUID REFERENCES core.blocks(block_id),
        state_hash VARCHAR(64) NOT NULL,
        previous_snapshot_id UUID REFERENCES core.state_snapshots(snapshot_id),
        previous_snapshot_hash VARCHAR(64),
        delta_from_previous JSONB,
        delta_record_count INTEGER,
        delta_size_bytes INTEGER,
        full_state_reference TEXT,
        full_state_size_bytes BIGINT,
        merkle_root VARCHAR(64),
        merkle_proof_path JSONB,
        verified BOOLEAN DEFAULT FALSE,
        verified_at TIMESTAMPTZ,
        verification_duration_ms INTEGER,
        snapshot_reason VARCHAR(50),
        created_at TIMESTAMPTZ DEFAULT NOW(),
        created_by UUID,
        retention_until DATE,
        archived BOOLEAN DEFAULT FALSE,
        archived_at TIMESTAMPTZ
    );
    
    CREATE INDEX IF NOT EXISTS idx_state_snapshots_type_scope 
        ON core.state_snapshots(snapshot_type, scope_id, snapshot_date DESC);
    
    -- Configuration history
    CREATE TABLE IF NOT EXISTS app.configuration_history (
        config_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        config_namespace VARCHAR(50) NOT NULL DEFAULT 'core',
        config_key VARCHAR(100) NOT NULL,
        config_description TEXT,
        version INTEGER NOT NULL,
        previous_version_id UUID REFERENCES app.configuration_history(config_id),
        previous_hash VARCHAR(64),
        record_hash VARCHAR(64),
        config_value JSONB NOT NULL,
        value_schema VARCHAR(50),
        value_hash VARCHAR(64),
        valid_from TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        valid_to TIMESTAMPTZ,
        change_type VARCHAR(20) NOT NULL,
        change_reason TEXT NOT NULL,
        change_category VARCHAR(50),
        requires_approval BOOLEAN DEFAULT FALSE,
        approved_by UUID,
        approved_at TIMESTAMPTZ,
        approval_notes TEXT,
        changed_by UUID NOT NULL,
        changed_at TIMESTAMPTZ DEFAULT NOW(),
        change_source VARCHAR(50),
        is_current BOOLEAN DEFAULT TRUE,
        UNIQUE(config_namespace, config_key, version)
    );
    
    CREATE INDEX IF NOT EXISTS idx_config_history_lookup 
        ON app.configuration_history(config_namespace, config_key, version DESC);
    
    -- Maintenance jobs
    CREATE TABLE IF NOT EXISTS core.maintenance_jobs (
        job_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        job_name VARCHAR(100) UNIQUE NOT NULL,
        job_type VARCHAR(50) NOT NULL,
        schedule_type VARCHAR(20) NOT NULL,
        schedule_expression VARCHAR(100) NOT NULL,
        job_parameters JSONB DEFAULT '{}',
        is_enabled BOOLEAN DEFAULT TRUE,
        last_run_at TIMESTAMPTZ,
        last_run_status VARCHAR(20),
        last_run_error TEXT,
        next_run_at TIMESTAMPTZ,
        run_count INTEGER DEFAULT 0,
        success_count INTEGER DEFAULT 0,
        failure_count INTEGER DEFAULT 0,
        created_at TIMESTAMPTZ DEFAULT NOW(),
        updated_at TIMESTAMPTZ DEFAULT NOW()
    );
    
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
         NOW() + INTERVAL '1 day')
    ON CONFLICT (job_name) DO NOTHING;
    
    RAISE NOTICE 'Phase 3: Complete';
    PERFORM core.log_improvement_deployment('3', 'Optimization Features', '007_optimization_features.sql', 'COMPLETED');
    
EXCEPTION WHEN OTHERS THEN
    PERFORM core.log_improvement_deployment('3', 'Optimization Features', '007_optimization_features.sql', 'FAILED', SQLERRM);
    RAISE;
END;
$$;

-- ECHO: 'Phase 3: Optimization Features - COMPLETED'
-- ECHO: ''

-- =============================================================================
-- DEPLOYMENT SUMMARY
-- =============================================================================

-- ECHO: '================================================================================'
-- ECHO: 'DEPLOYMENT SUMMARY'
-- ECHO: '================================================================================'

SELECT 
    phase,
    improvement_name,
    deployment_status,
    CASE 
        WHEN deployment_completed_at IS NOT NULL 
        THEN EXTRACT(EPOCH FROM (deployment_completed_at - deployment_started_at))::INTEGER || 's'
        ELSE 'N/A'
    END as duration
FROM core.improvement_deployment_log
ORDER BY deployment_started_at;

-- ECHO: ''
-- ECHO: '================================================================================'
-- ECHO: 'ALL IMPROVEMENTS DEPLOYED SUCCESSFULLY'
-- ECHO: '================================================================================'
-- ECHO: ''
-- ECHO: 'New Tables Created:'
-- ECHO: '  - core.witness_submission_queue'
-- ECHO: '  - core.witness_provider_config'
-- ECHO: '  - core.verification_jobs'
-- ECHO: '  - core.verification_results'
-- ECHO: '  - core.zk_proofs'
-- ECHO: '  - core.zk_verifying_keys'
-- ECHO: '  - core.sparse_merkle_trees'
-- ECHO: '  - core.sparse_merkle_nodes'
-- ECHO: '  - core.regions'
-- ECHO: '  - core.geographic_anchors'
-- ECHO: '  - core.consensus_state'
-- ECHO: '  - core.state_snapshots'
-- ECHO: '  - core.maintenance_jobs'
-- ECHO: '  - app.configuration_history'
-- ECHO: ''
-- ECHO: 'Enhanced Tables:'
-- ECHO: '  - core.transaction_log (witness fields)'
-- ECHO: '  - core.fee_schedules (versioning)'
-- ECHO: '  - financial.commission_schedules (versioning)'
-- ECHO: '  - core.interest_rates (versioning)'
-- ECHO: ''
-- ECHO: 'Next Steps:'
-- ECHO: '  1. Review individual improvement SQL files for full details'
-- ECHO: '  2. Configure witness providers in core.witness_provider_config'
-- ECHO: '  3. Set up regions in core.regions'
-- ECHO: '  4. Create initial state snapshot: SELECT core.create_state_snapshot(...)'
-- ECHO: '  5. Schedule verification jobs as needed'
-- ECHO: '================================================================================'

COMMIT;
