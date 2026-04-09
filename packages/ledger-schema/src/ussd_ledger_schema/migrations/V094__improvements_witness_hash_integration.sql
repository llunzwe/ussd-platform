-- =============================================================================
-- Migration: V095__improvements_witness_hash_integration
-- Description: Improvements: witness_hash_integration
-- Dependencies: V094
-- Generated: 2026-04-02 16:56:46 UTC
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- =============================================================================
-- USSD KERNEL IMPROVEMENTS - Phase 1A: Witness Hash Integration
-- Enterprise-Grade Immutable Ledger System
-- =============================================================================
-- FILENAME:    001_witness_hash_integration.sql
-- SCHEMA:      core
-- DESCRIPTION: External notarization support for third-party verification
--              Implements blockchain anchoring and timestamping authority
-- 
-- COMPLIANCE:  ISO 27040:2024 (Storage Security)
--              NIST SP 800-22 (Cryptographic Hash)
--              RFC 3161 (Time-Stamp Protocol)
-- =============================================================================

/*
================================================================================
ARCHITECTURAL CONTEXT
================================================================================

This improvement adds WITNESS HASH capability to the immutable ledger:

┌─────────────────────────────────────────────────────────────────┐
│                    WITNESS HASH ARCHITECTURE                     │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│  Transaction Hash (SHA-256)                                      │
│         ↓                                                        │
│  ┌─────────────────────────────────────────────────────────┐   │
│  │  External Witness Systems                               │   │
│  │  • Bitcoin (OP_RETURN)                                 │   │
│  │  • Ethereum (Smart Contract)                           │   │
│  │  • Certificate Transparency (CT Logs)                  │   │
│  │  • RFC 3161 Timestamp Authorities                      │   │
│  └─────────────────────────────────────────────────────────┘   │
│         ↓                                                        │
│  Witness Receipt (Anchor Transaction ID)                         │
│         ↓                                                        │
│  Confirmation Tracking (Blocks/Confirmations)                    │
│                                                                  │
└─────────────────────────────────────────────────────────────────┘

SECURITY GUARANTEES:
- Third-party verification independent of database
- Cryptographic proof of existence at specific time
- Tamper detection via external consistency checks
- Regulatory audit trail enhancement

================================================================================
*/

-- =============================================================================
-- STEP 1: Extend transaction_log with witness fields
-- =============================================================================

-- Add witness hash fields to transaction_log
ALTER TABLE core.transaction_log 
    ADD COLUMN IF NOT EXISTS witness_hash VARCHAR(64),
    ADD COLUMN IF NOT EXISTS witness_provider VARCHAR(50),
    ADD COLUMN IF NOT EXISTS witness_anchor_tx VARCHAR(100),
    ADD COLUMN IF NOT EXISTS witnessed_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS witness_confirmation_count INTEGER DEFAULT 0,
    ADD COLUMN IF NOT EXISTS witness_block_number BIGINT,
    ADD COLUMN IF NOT EXISTS witness_finalized BOOLEAN DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS witness_metadata JSONB DEFAULT '{}';

-- Add comments for documentation
COMMENT ON COLUMN core.transaction_log.witness_hash IS 
    'Hash anchored to external witness system for third-party verification (SHA-256)';
COMMENT ON COLUMN core.transaction_log.witness_provider IS 
    'Witness provider type: BITCOIN, ETHEREUM, CERTIFICATE_TRANSPARENCY, RFC3161_TSA, CHAINSIGHT';
COMMENT ON COLUMN core.transaction_log.witness_anchor_tx IS 
    'Transaction ID on external chain or log entry identifier';
COMMENT ON COLUMN core.transaction_log.witnessed_at IS 
    'Timestamp when witness anchor was confirmed';
COMMENT ON COLUMN core.transaction_log.witness_confirmation_count IS 
    'Number of confirmations on external chain (for blockchain witnesses)';
COMMENT ON COLUMN core.transaction_log.witness_block_number IS 
    'Block number on external chain';
COMMENT ON COLUMN core.transaction_log.witness_finalized IS 
    'Whether witness has reached finality threshold';
COMMENT ON COLUMN core.transaction_log.witness_metadata IS 
    'Additional witness-specific data (proof paths, signatures, etc.)';

-- Create index for witness lookups
CREATE INDEX IF NOT EXISTS idx_transaction_log_witness_provider 
    ON core.transaction_log(witness_provider, witness_finalized) 
    WHERE witness_hash IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_transaction_log_witness_pending 
    ON core.transaction_log(transaction_id) 
    WHERE witness_hash IS NULL AND status = 'completed';

-- =============================================================================
-- STEP 2: Create witness submission queue table
-- =============================================================================

CREATE TABLE IF NOT EXISTS core.witness_submission_queue (
    queue_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    -- Transaction reference
    transaction_id BIGINT NOT NULL, -- References core.transaction_log (composite PK prevents direct FK)
    transaction_hash VARCHAR(64) NOT NULL,
    
    -- Witness configuration
    witness_provider VARCHAR(50) NOT NULL 
        CHECK (witness_provider IN ('BITCOIN', 'ETHEREUM', 'CERTIFICATE_TRANSPARENCY', 'RFC3161_TSA', 'CHAINSIGHT')),
    witness_priority INTEGER DEFAULT 5 CHECK (witness_priority BETWEEN 1 AND 10),
    
    -- Submission tracking
    status VARCHAR(20) DEFAULT 'PENDING' 
        CHECK (status IN ('PENDING', 'SUBMITTING', 'SUBMITTED', 'CONFIRMED', 'FAILED', 'RETRYING', 'CANCELLED')),
    submission_attempts INTEGER DEFAULT 0,
    max_attempts INTEGER DEFAULT 3,
    
    -- Timing
    next_attempt_at TIMESTAMPTZ,
    submitted_at TIMESTAMPTZ,
    confirmed_at TIMESTAMPTZ,
    failed_at TIMESTAMPTZ,
    
    -- Provider response
    provider_request_id VARCHAR(100),
    provider_response JSONB,
    provider_error_code VARCHAR(50),
    error_message TEXT,
    
    -- Anchor details (filled after confirmation)
    anchor_transaction_id VARCHAR(100),
    anchor_block_number BIGINT,
    anchor_timestamp TIMESTAMPTZ,
    anchor_merkle_path JSONB,
    
    -- Metadata
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW(),
    created_by UUID,
    
    UNIQUE(transaction_id, witness_provider)
);

-- Indexes for efficient queue processing
CREATE INDEX IF NOT EXISTS idx_witness_queue_status_priority 
    ON core.witness_submission_queue(status, witness_priority, next_attempt_at) 
    WHERE status IN ('PENDING', 'RETRYING');

CREATE INDEX IF NOT EXISTS idx_witness_queue_transaction 
    ON core.witness_submission_queue(transaction_id, status);

CREATE INDEX IF NOT EXISTS idx_witness_queue_provider 
    ON core.witness_submission_queue(witness_provider, status, created_at);

COMMENT ON TABLE core.witness_submission_queue IS 
    'Queue for external witness anchoring. Processed by external witness service. Items transition: PENDING → SUBMITTING → SUBMITTED → CONFIRMED/FAILED';

-- =============================================================================
-- STEP 3: Create witness configuration table
-- =============================================================================

CREATE TABLE IF NOT EXISTS core.witness_provider_config (
    provider_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    -- Provider identification
    provider_code VARCHAR(50) UNIQUE NOT NULL 
        CHECK (provider_code IN ('BITCOIN', 'ETHEREUM', 'CERTIFICATE_TRANSPARENCY', 'RFC3161_TSA', 'CHAINSIGHT')),
    provider_name VARCHAR(100) NOT NULL,
    provider_type VARCHAR(50) NOT NULL CHECK (provider_type IN ('BLOCKCHAIN', 'TRANSPARENCY_LOG', 'TIMESTAMP_AUTHORITY', 'NOTARY_SERVICE')),
    
    -- Network configuration (for blockchain)
    network_name VARCHAR(50),  -- 'mainnet', 'testnet3', 'goerli', etc.
    network_id INTEGER,
    
    -- Confirmation requirements
    min_confirmations INTEGER DEFAULT 1,
    finality_confirmations INTEGER DEFAULT 6,
    confirmation_timeout_hours INTEGER DEFAULT 24,
    
    -- Rate limiting
    rate_limit_requests_per_minute INTEGER DEFAULT 60,
    rate_limit_burst INTEGER DEFAULT 10,
    
    -- Cost tracking
    cost_per_submission NUMERIC(20,8),
    cost_currency VARCHAR(3) DEFAULT 'USD',
    
    -- API configuration (encrypted at application layer)
    api_endpoint VARCHAR(255),
    api_timeout_seconds INTEGER DEFAULT 30,
    
    -- Status
    is_active BOOLEAN DEFAULT TRUE,
    is_default BOOLEAN DEFAULT FALSE,
    
    -- Metadata
    provider_metadata JSONB DEFAULT '{}',
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW(),
    
    CONSTRAINT chk_blockchain_requires_network 
        CHECK (provider_type != 'BLOCKCHAIN' OR (network_name IS NOT NULL AND network_id IS NOT NULL))
);

-- Seed default configurations
INSERT INTO core.witness_provider_config (
    provider_code, provider_name, provider_type, network_name, network_id,
    min_confirmations, finality_confirmations, confirmation_timeout_hours,
    cost_per_submission, cost_currency, is_active, is_default
) VALUES 
    ('BITCOIN', 'Bitcoin Mainnet', 'BLOCKCHAIN', 'mainnet', 1, 1, 6, 24, 0.0001, 'BTC', TRUE, FALSE),
    ('ETHEREUM', 'Ethereum Mainnet', 'BLOCKCHAIN', 'mainnet', 1, 1, 12, 6, 0.001, 'ETH', TRUE, FALSE),
    ('CERTIFICATE_TRANSPARENCY', 'Google CT Logs', 'TRANSPARENCY_LOG', NULL, NULL, 1, 1, 1, 0, 'USD', TRUE, FALSE),
    ('RFC3161_TSA', 'Timestamp Authority', 'TIMESTAMP_AUTHORITY', NULL, NULL, 1, 1, 1, 0.01, 'USD', TRUE, TRUE),
    ('CHAINSIGHT', 'ChainInsight Notary', 'NOTARY_SERVICE', NULL, NULL, 1, 1, 2, 0.001, 'USD', TRUE, FALSE)
ON CONFLICT (provider_code) DO NOTHING;

COMMENT ON TABLE core.witness_provider_config IS 
    'Configuration for external witness providers including blockchain networks and timestamp authorities';

-- =============================================================================
-- STEP 4: Create witness confirmation tracking table
-- =============================================================================

CREATE TABLE IF NOT EXISTS core.witness_confirmations (
    confirmation_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    -- References
    transaction_id BIGINT NOT NULL, -- References core.transaction_log (composite PK prevents direct FK)
    witness_provider VARCHAR(50) NOT NULL,
    queue_id UUID REFERENCES core.witness_submission_queue(queue_id),
    
    -- Confirmation details
    confirmation_number INTEGER NOT NULL,
    confirmation_timestamp TIMESTAMPTZ,
    block_number BIGINT,
    block_hash VARCHAR(64),
    
    -- Verification
    is_final BOOLEAN DEFAULT FALSE,
    finality_reached_at TIMESTAMPTZ,
    
    -- Metadata
    confirmation_metadata JSONB DEFAULT '{}',
    created_at TIMESTAMPTZ DEFAULT NOW(),
    
    UNIQUE(transaction_id, witness_provider, confirmation_number)
);

CREATE INDEX IF NOT EXISTS idx_witness_confirmations_transaction 
    ON core.witness_confirmations(transaction_id, witness_provider, confirmation_number);

COMMENT ON TABLE core.witness_confirmations IS 
    'Tracks individual confirmations for blockchain witnesses';

-- =============================================================================
-- STEP 5: Core functions for witness management
-- =============================================================================

-- Function: Queue a transaction for witness submission
CREATE OR REPLACE FUNCTION core.queue_witness_submission(
    p_transaction_id BIGINT,
    p_witness_provider VARCHAR(50) DEFAULT 'RFC3161_TSA',
    p_priority INTEGER DEFAULT 5
) RETURNS UUID AS $$
DECLARE
    v_queue_id UUID;
    v_transaction_hash VARCHAR(64);
    v_status VARCHAR(20);
BEGIN
    -- Get transaction details
    SELECT transaction_hash, status 
    INTO v_transaction_hash, v_status
    FROM core.transaction_log 
    WHERE transaction_id = p_transaction_id;
    
    IF NOT FOUND THEN
        RAISE EXCEPTION 'TRANSACTION_NOT_FOUND: Transaction % does not exist', p_transaction_id;
    END IF;
    
    IF v_status != 'completed' THEN
        RAISE EXCEPTION 'TRANSACTION_NOT_COMPLETED: Transaction % has status %, witness requires completed status',
            p_transaction_id, v_status;
    END IF;
    
    -- Check if already witnessed with this provider
    IF EXISTS (
        SELECT 1 FROM core.transaction_log 
        WHERE transaction_id = p_transaction_id 
        AND witness_provider = p_witness_provider 
        AND witness_finalized = TRUE
    ) THEN
        RAISE EXCEPTION 'ALREADY_WITNESSED: Transaction % already has finalized witness from %',
            p_transaction_id, p_witness_provider;
    END IF;
    
    -- Insert into queue
    INSERT INTO core.witness_submission_queue (
        transaction_id,
        transaction_hash,
        witness_provider,
        witness_priority,
        status,
        next_attempt_at,
        created_by
    ) VALUES (
        p_transaction_id,
        v_transaction_hash,
        p_witness_provider,
        p_priority,
        'PENDING',
        NOW(),
        current_setting('app.current_user_id', true)::UUID
    )
    ON CONFLICT (transaction_id, witness_provider) 
    DO UPDATE SET 
        witness_priority = EXCLUDED.witness_priority,
        next_attempt_at = NOW(),
        updated_at = NOW()
    WHERE core.witness_submission_queue.status IN ('PENDING', 'FAILED', 'CANCELLED')
    RETURNING queue_id INTO v_queue_id;
    
    IF v_queue_id IS NULL THEN
        RAISE EXCEPTION 'QUEUE_INSERT_FAILED: Could not queue transaction % for witness (may already be in progress)',
            p_transaction_id;
    END IF;
    
    RETURN v_queue_id;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

COMMENT ON FUNCTION core.queue_witness_submission IS 
    'Queues a completed transaction for external witness anchoring. Requires transaction status = completed.';

-- Function: Record witness confirmation (called by external service)
CREATE OR REPLACE FUNCTION core.record_witness_confirmation(
    p_queue_id UUID,
    p_anchor_tx_id VARCHAR(100),
    p_block_number BIGINT DEFAULT NULL,
    p_block_hash VARCHAR(64) DEFAULT NULL,
    p_confirmation_count INTEGER DEFAULT 1,
    p_witness_metadata JSONB DEFAULT '{}'
) RETURNS BOOLEAN AS $$
DECLARE
    v_transaction_id BIGINT;
    v_witness_provider VARCHAR(50);
    v_config RECORD;
    v_is_final BOOLEAN := FALSE;
BEGIN
    -- Get queue entry details
    SELECT transaction_id, witness_provider 
    INTO v_transaction_id, v_witness_provider
    FROM core.witness_submission_queue
    WHERE queue_id = p_queue_id
    AND status IN ('SUBMITTING', 'SUBMITTED');
    
    IF NOT FOUND THEN
        RAISE EXCEPTION 'QUEUE_ENTRY_NOT_FOUND: Queue entry % not found or not in valid state', p_queue_id;
    END IF;
    
    -- Get provider configuration
    SELECT * INTO v_config
    FROM core.witness_provider_config
    WHERE provider_code = v_witness_provider;
    
    -- Determine if finality reached
    IF p_confirmation_count >= v_config.finality_confirmations THEN
        v_is_final := TRUE;
    END IF;
    
    -- Record confirmation
    INSERT INTO core.witness_confirmations (
        transaction_id,
        witness_provider,
        queue_id,
        confirmation_number,
        block_number,
        block_hash,
        is_final,
        confirmation_metadata
    ) VALUES (
        v_transaction_id,
        v_witness_provider,
        p_queue_id,
        p_confirmation_count,
        p_block_number,
        p_block_hash,
        v_is_final,
        p_witness_metadata
    )
    ON CONFLICT (transaction_id, witness_provider, confirmation_number) 
    DO UPDATE SET
        block_number = EXCLUDED.block_number,
        block_hash = EXCLUDED.block_hash,
        is_final = EXCLUDED.is_final,
        confirmation_metadata = EXCLUDED.confirmation_metadata;
    
    -- Update queue status if final
    IF v_is_final THEN
        UPDATE core.witness_submission_queue
        SET status = 'CONFIRMED',
            confirmed_at = NOW(),
            anchor_transaction_id = p_anchor_tx_id,
            anchor_block_number = p_block_number,
            anchor_timestamp = NOW(),
            provider_response = p_witness_metadata,
            updated_at = NOW()
        WHERE queue_id = p_queue_id;
        
        -- Update transaction_log with witness details
        UPDATE core.transaction_log
        SET witness_hash = (SELECT transaction_hash FROM core.witness_submission_queue WHERE queue_id = p_queue_id),
            witness_provider = v_witness_provider,
            witness_anchor_tx = p_anchor_tx_id,
            witnessed_at = NOW(),
            witness_confirmation_count = p_confirmation_count,
            witness_block_number = p_block_number,
            witness_finalized = TRUE,
            witness_metadata = p_witness_metadata
        WHERE transaction_id = v_transaction_id;
    ELSE
        -- Update queue with progress
        UPDATE core.witness_submission_queue
        SET status = 'SUBMITTED',
            provider_response = p_witness_metadata,
            updated_at = NOW()
        WHERE queue_id = p_queue_id;
        
        -- Update transaction_log with progress
        UPDATE core.transaction_log
        SET witness_confirmation_count = p_confirmation_count,
            witness_block_number = p_block_number,
            witness_metadata = p_witness_metadata
        WHERE transaction_id = v_transaction_id;
    END IF;
    
    RETURN v_is_final;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

COMMENT ON FUNCTION core.record_witness_confirmation IS 
    'Records a witness confirmation from external service. Updates transaction when finality reached.';

-- Function: Verify witness consistency (for external audit)
CREATE OR REPLACE FUNCTION core.verify_witness_consistency(
    p_transaction_id BIGINT,
    p_witness_provider VARCHAR(50) DEFAULT NULL
) RETURNS TABLE (
    provider VARCHAR(50),
    transaction_hash VARCHAR(64),
    witness_hash VARCHAR(64),
    anchor_tx VARCHAR(100),
    confirmations INTEGER,
    is_final BOOLEAN,
    verified BOOLEAN,
    verification_message TEXT
) AS $$
DECLARE
    v_transaction_hash VARCHAR(64);
    v_witness RECORD;
BEGIN
    -- Get transaction hash
    SELECT transaction_hash INTO v_transaction_hash
    FROM core.transaction_log
    WHERE transaction_id = p_transaction_id;
    
    IF NOT FOUND THEN
        RETURN QUERY SELECT 
            NULL::VARCHAR, NULL::VARCHAR, NULL::VARCHAR, 
            NULL::VARCHAR, NULL::INTEGER, NULL::BOOLEAN, 
            FALSE, 'TRANSACTION_NOT_FOUND'::TEXT;
        RETURN;
    END IF;
    
    -- Return witness details
    RETURN QUERY
    SELECT 
        wl.witness_provider::VARCHAR(50),
        v_transaction_hash::VARCHAR(64),
        wl.witness_hash::VARCHAR(64),
        wl.witness_anchor_tx::VARCHAR(100),
        wl.witness_confirmation_count::INTEGER,
        wl.witness_finalized::BOOLEAN,
        (wl.witness_hash = v_transaction_hash)::BOOLEAN as verified,
        CASE 
            WHEN wl.witness_hash IS NULL THEN 'NO_WITNESS_RECORDED'
            WHEN wl.witness_hash = v_transaction_hash THEN 'WITNESS_VERIFIED'
            ELSE 'WITNESS_HASH_MISMATCH'
        END::TEXT as verification_message
    FROM core.transaction_log wl
    WHERE wl.transaction_id = p_transaction_id
    AND (p_witness_provider IS NULL OR wl.witness_provider = p_witness_provider)
    AND wl.witness_hash IS NOT NULL;
END;
$$ LANGUAGE plpgsql STABLE;

COMMENT ON FUNCTION core.verify_witness_consistency IS 
    'Verifies that recorded witness hash matches transaction hash. For external audit use.';

-- =============================================================================
-- STEP 6: RLS Policies
-- =============================================================================

ALTER TABLE core.witness_submission_queue ENABLE ROW LEVEL SECURITY;
ALTER TABLE core.witness_provider_config ENABLE ROW LEVEL SECURITY;
ALTER TABLE core.witness_confirmations ENABLE ROW LEVEL SECURITY;

CREATE POLICY witness_queue_kernel ON core.witness_submission_queue FOR ALL TO ussd_kernel_role USING (true);
CREATE POLICY witness_config_kernel ON core.witness_provider_config FOR ALL TO ussd_kernel_role USING (true);
CREATE POLICY witness_confirmations_kernel ON core.witness_confirmations FOR ALL TO ussd_kernel_role USING (true);

CREATE POLICY witness_queue_read ON core.witness_submission_queue FOR SELECT TO ussd_app_user USING (true);
CREATE POLICY witness_config_read ON core.witness_provider_config FOR SELECT TO ussd_app_user USING (is_active = TRUE);
CREATE POLICY witness_confirmations_read ON core.witness_confirmations FOR SELECT TO ussd_app_user USING (true);

-- =============================================================================
-- STEP 7: Maintenance function for witness queue cleanup
-- =============================================================================

CREATE OR REPLACE FUNCTION core.cleanup_witness_queue(
    p_completed_older_than_days INTEGER DEFAULT 30
) RETURNS INTEGER AS $$
DECLARE
    v_deleted INTEGER;
BEGIN
    DELETE FROM core.witness_submission_queue
    WHERE status IN ('CONFIRMED', 'FAILED', 'CANCELLED')
    AND updated_at < NOW() - (p_completed_older_than_days || ' days')::INTERVAL;
    
    GET DIAGNOSTICS v_deleted = ROW_COUNT;
    RETURN v_deleted;
END;
$$ LANGUAGE plpgsql;

COMMENT ON FUNCTION core.cleanup_witness_queue IS 
    'Removes old completed/failed entries from witness queue. Default: 30 days retention.';

-- =============================================================================
-- END OF PHASE 1A: Witness Hash Integration
-- =============================================================================

COMMIT;
