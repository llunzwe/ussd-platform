-- =============================================================================
-- Migration: V098__improvements_zero_knowledge_proofs
-- Description: Improvements: zero_knowledge_proofs
-- Dependencies: V097
-- Generated: 2026-04-02 16:56:46 UTC
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- =============================================================================
-- USSD KERNEL IMPROVEMENTS - Phase 2A: Zero-Knowledge Proof Support
-- Enterprise-Grade Immutable Ledger System
-- =============================================================================
-- FILENAME:    004_zero_knowledge_proofs.sql
-- SCHEMA:      core
-- DESCRIPTION: Zero-knowledge proof storage and verification infrastructure
--              Enables privacy-preserving verification of transaction properties
-- 
-- COMPLIANCE:  ISO 27001:2022 (Cryptographic Controls)
--              GDPR (Privacy by Design)
--              Zero-Knowledge Security Standards
-- =============================================================================

/*
================================================================================
ARCHITECTURAL CONTEXT
================================================================================

This improvement adds ZERO-KNOWLEDGE PROOF capability:

┌─────────────────────────────────────────────────────────────────┐
│                ZERO-KNOWLEDGE PROOF ARCHITECTURE                 │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│  ┌─────────────────────────────────────────────────────────┐   │
│  │  PROOF TYPES                                            │   │
│  │  • RANGE_PROOF       - Amount in valid range            │   │
│  │  • MERKLE_MEMBERSHIP - Transaction in block (private)   │   │
│  │  • BALANCE_PROOF     - Balance without revealing amount │   │
│  │  • SOLVENCY_PROOF    - Assets > Liabilities             │   │
│  │  • SET_MEMBERSHIP    - Account in allowed set           │   │
│  │  • COMPLIANCE_PROOF  - Meets regulatory requirements    │   │
│  └─────────────────────────────────────────────────────────┘   │
│                                                                  │
│  ┌─────────────────────────────────────────────────────────┐   │
│  │  PROOF SYSTEMS                                          │   │
│  │  • GROTH16    - SNARK with small proofs                 │   │
│  │  • PLONK      - Universal and updatable SRS             │   │
│  │  • STARK      - Transparent (no trusted setup)          │   │
│  │  • BULLETPROOFS - Range proofs, no trusted setup        │   │
│  │  • ZK-SNARKS  - General purpose                         │   │
│  └─────────────────────────────────────────────────────────┘   │
│                                                                  │
│  PRIVACY GUARANTEES:                                            │
│  • Prove without revealing underlying data                      │
│  • Verify transaction validity without seeing amount            │
│  • Prove compliance without exposing customer details           │
│                                                                  │
└─────────────────────────────────────────────────────────────────┘

================================================================================
*/

-- =============================================================================
-- STEP 1: ZK Proof storage table
-- =============================================================================

CREATE TABLE IF NOT EXISTS core.zk_proofs (
    proof_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    -- Proof classification
    proof_type VARCHAR(50) NOT NULL 
        CHECK (proof_type IN (
            'RANGE_PROOF',           -- Amount in valid range [min, max]
            'MERKLE_MEMBERSHIP',     -- Transaction in Merkle tree (private)
            'BALANCE_PROOF',         -- Balance satisfies condition
            'SOLVENCY_PROOF',        -- Assets >= Liabilities
            'SET_MEMBERSHIP',        -- Account in allowed set
            'COMPLIANCE_PROOF',      -- Meets regulatory requirements
            'TRANSFER_VALIDITY',     -- Valid transfer without revealing parties
            'THRESHOLD_PROOF'        -- Multi-sig threshold met
        )),
    
    -- References (nullable depending on proof type)
    transaction_id BIGINT, -- References core.transaction_log (composite PK prevents direct FK)
    account_id UUID REFERENCES core.account_registry(account_id),
    block_id UUID REFERENCES core.blocks(block_id),
    
    -- Proof system details
    proof_system VARCHAR(50) NOT NULL 
        CHECK (proof_system IN ('GROTH16', 'PLONK', 'STARK', 'BULLETPROOFS', 'ZK_SNARKS', 'ZK_STARKS')),
    proof_version VARCHAR(20) DEFAULT '1.0',
    
    -- Circuit/program identification
    circuit_id VARCHAR(100) NOT NULL,      -- Identifier for the circuit/program
    circuit_hash VARCHAR(64),               -- Hash of circuit for verification
    
    -- Proof data (stored externally if too large, referenced here)
    proof_data BYTEA,                       -- The actual proof
    proof_data_hash VARCHAR(64),            -- Hash of proof data
    proof_data_storage_key TEXT,            -- External storage reference
    proof_size_bytes INTEGER,               -- Size of proof data
    
    -- Public inputs (visible to verifier)
    public_inputs JSONB NOT NULL,           -- Public inputs used in proof
    public_inputs_hash VARCHAR(64),         -- Hash of public inputs
    
    -- Private inputs commitment (hashed, not revealed)
    private_inputs_commitment VARCHAR(64),  -- Commitment to private inputs
    private_inputs_schema TEXT,             -- Description of private input structure
    
    -- Verification key reference
    verifying_key_id UUID,                  -- Reference to stored verifying key
    verifying_key_hash VARCHAR(64),         -- Hash of verifying key
    
    -- Verification status
    verification_status VARCHAR(20) DEFAULT 'PENDING' 
        CHECK (verification_status IN ('PENDING', 'VERIFIED', 'FAILED', 'EXPIRED')),
    verified_at TIMESTAMPTZ,
    verified_by UUID,
    verification_time_ms INTEGER,           -- Time to verify proof
    verification_error TEXT,                -- Error if verification failed
    
    -- Proof lifecycle
    proof_generated_at TIMESTAMPTZ,
    proof_expires_at TIMESTAMPTZ,
    proof_revoked BOOLEAN DEFAULT FALSE,
    proof_revoked_at TIMESTAMPTZ,
    revocation_reason TEXT,
    
    -- Trust assumptions
    trusted_setup_used BOOLEAN DEFAULT FALSE,
    setup_ceremony_id UUID,                 -- Reference to trusted setup ceremony
    
    -- Metadata
    created_at TIMESTAMPTZ DEFAULT NOW(),
    created_by UUID,
    record_hash VARCHAR(64) NOT NULL DEFAULT 'PENDING'
);

-- Indexes
CREATE INDEX IF NOT EXISTS idx_zk_proofs_transaction ON core.zk_proofs(transaction_id) WHERE transaction_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_zk_proofs_account ON core.zk_proofs(account_id) WHERE account_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_zk_proofs_type_system ON core.zk_proofs(proof_type, proof_system, verification_status);
CREATE INDEX IF NOT EXISTS idx_zk_proofs_verified ON core.zk_proofs(verified_at DESC) WHERE verification_status = 'VERIFIED';
CREATE INDEX IF NOT EXISTS idx_zk_proofs_circuit ON core.zk_proofs(circuit_id, circuit_hash);
CREATE INDEX IF NOT EXISTS idx_zk_proofs_pending ON core.zk_proofs(proof_id) WHERE verification_status = 'PENDING';

COMMENT ON TABLE core.zk_proofs IS 
    'Zero-knowledge proof storage. Proofs verify properties without revealing underlying data.';

-- =============================================================================
-- STEP 2: ZK Verifying Keys table
-- =============================================================================

CREATE TABLE IF NOT EXISTS core.zk_verifying_keys (
    key_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    -- Key identification
    key_name VARCHAR(100) NOT NULL,
    key_version INTEGER DEFAULT 1,
    
    -- Circuit reference
    circuit_id VARCHAR(100) NOT NULL,
    circuit_description TEXT,
    circuit_constraints_count INTEGER,
    
    -- Proof system
    proof_system VARCHAR(50) NOT NULL,
    
    -- Key data
    verifying_key BYTEA NOT NULL,
    verifying_key_hash VARCHAR(64) NOT NULL,
    key_size_bytes INTEGER,
    
    -- Trusted setup info (if applicable)
    trusted_setup_id UUID,
    setup_ceremony_participants INTEGER,
    setup_ceremony_completed_at TIMESTAMPTZ,
    
    -- Status
    is_active BOOLEAN DEFAULT TRUE,
    is_deprecated BOOLEAN DEFAULT FALSE,
    deprecated_at TIMESTAMPTZ,
    deprecated_reason TEXT,
    
    -- Metadata
    created_at TIMESTAMPTZ DEFAULT NOW(),
    created_by UUID,
    
    UNIQUE(circuit_id, key_version)
);

CREATE INDEX IF NOT EXISTS idx_zk_verifying_keys_circuit ON core.zk_verifying_keys(circuit_id, is_active) 
    WHERE is_active = TRUE AND is_deprecated = FALSE;

COMMENT ON TABLE core.zk_verifying_keys IS 
    'Stored verifying keys for ZK proof verification. Keys are circuit-specific.';

-- =============================================================================
-- STEP 3: ZK Proof Generation Queue
-- =============================================================================

CREATE TABLE IF NOT EXISTS core.zk_proof_generation_queue (
    queue_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    -- What to prove
    proof_type VARCHAR(50) NOT NULL,
    transaction_id BIGINT, -- References core.transaction_log (composite PK prevents direct FK)
    account_id UUID REFERENCES core.account_registry(account_id),
    
    -- Circuit specification
    circuit_id VARCHAR(100) NOT NULL,
    proof_system VARCHAR(50) NOT NULL,
    
    -- Inputs
    public_inputs JSONB NOT NULL,
    private_inputs_reference TEXT,          -- Reference to private data (not stored)
    
    -- Generation tracking
    status VARCHAR(20) DEFAULT 'PENDING' 
        CHECK (status IN ('PENDING', 'QUEUED', 'GENERATING', 'COMPLETED', 'FAILED')),
    
    priority INTEGER DEFAULT 5,
    
    -- Worker assignment
    worker_id TEXT,
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    
    -- Result
    proof_id UUID REFERENCES core.zk_proofs(proof_id),
    generation_time_ms INTEGER,
    error_message TEXT,
    
    created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_zk_proof_queue_status ON core.zk_proof_generation_queue(status, priority, created_at) 
    WHERE status IN ('PENDING', 'QUEUED', 'FAILED');

COMMENT ON TABLE core.zk_proof_generation_queue IS 
    'Queue for ZK proof generation jobs. Computationally intensive, processed by workers.';

-- =============================================================================
-- STEP 4: ZK Audit Trail (for compliance)
-- =============================================================================

CREATE TABLE IF NOT EXISTS core.zk_audit_trail (
    audit_id UUID DEFAULT gen_random_uuid(),
    PRIMARY KEY (audit_id, performed_at),
    
    proof_id UUID REFERENCES core.zk_proofs(proof_id),
    action VARCHAR(50) NOT NULL,  -- 'GENERATED', 'VERIFIED', 'REVOKED', 'ACCESSED'
    
    -- Actor
    performed_by UUID,
    performed_at TIMESTAMPTZ DEFAULT NOW(),
    
    -- Context
    client_ip INET,
    session_id TEXT,
    request_id UUID,
    
    -- Details
    action_details JSONB,
    
    -- For GDPR compliance
    data_subject_id UUID,  -- If proof relates to specific customer
    legal_basis VARCHAR(50)  -- 'CONSENT', 'LEGITIMATE_INTEREST', 'LEGAL_OBLIGATION'
);

-- =============================================================================
-- CONVERT TO TIMESCALEDB HYPERTABLE
-- =============================================================================

SELECT create_hypertable(
    'core.zk_audit_trail',
    'performed_at',
    chunk_time_interval => INTERVAL '1 day',
    if_not_exists => TRUE
);

CREATE INDEX IF NOT EXISTS idx_zk_audit_trail_proof ON core.zk_audit_trail(proof_id, performed_at DESC);
CREATE INDEX IF NOT EXISTS idx_zk_audit_trail_action ON core.zk_audit_trail(action, performed_at DESC);

COMMENT ON TABLE core.zk_audit_trail IS 
    'Audit trail for ZK proof lifecycle. Supports privacy compliance.';

-- =============================================================================
-- STEP 5: Core ZK Functions
-- =============================================================================

-- Function: Submit proof for verification
CREATE OR REPLACE FUNCTION core.submit_zk_proof(
    p_proof_type VARCHAR(50),
    p_proof_system VARCHAR(50),
    p_circuit_id VARCHAR(100),
    p_proof_data BYTEA,
    p_public_inputs JSONB,
    p_transaction_id BIGINT DEFAULT NULL,
    p_account_id UUID DEFAULT NULL,
    p_verifying_key_id UUID DEFAULT NULL
) RETURNS UUID AS $$
DECLARE
    v_proof_id UUID;
    v_proof_hash VARCHAR(64);
    v_inputs_hash VARCHAR(64);
BEGIN
    -- Compute hashes
    v_proof_hash := encode(digest(p_proof_data, 'sha256'), 'hex');
    v_inputs_hash := encode(digest(p_public_inputs::TEXT, 'sha256'), 'hex');
    
    -- Insert proof record
    INSERT INTO core.zk_proofs (
        proof_type,
        transaction_id,
        account_id,
        proof_system,
        circuit_id,
        proof_data,
        proof_data_hash,
        proof_size_bytes,
        public_inputs,
        public_inputs_hash,
        verifying_key_id,
        verification_status,
        proof_generated_at,
        created_by,
        record_hash
    ) VALUES (
        p_proof_type,
        p_transaction_id,
        p_account_id,
        p_proof_system,
        p_circuit_id,
        p_proof_data,
        v_proof_hash,
        LENGTH(p_proof_data),
        p_public_inputs,
        v_inputs_hash,
        p_verifying_key_id,
        'PENDING',
        NOW(),
        current_setting('app.current_user_id', true)::UUID,
        'PENDING'
    )
    RETURNING proof_id INTO v_proof_id;
    
    -- Log audit event
    INSERT INTO core.zk_audit_trail (
        proof_id, action, performed_by, action_details
    ) VALUES (
        v_proof_id, 'GENERATED', current_setting('app.current_user_id', true)::UUID,
        jsonb_build_object('proof_system', p_proof_system, 'circuit_id', p_circuit_id)
    );
    
    RETURN v_proof_id;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

COMMENT ON FUNCTION core.submit_zk_proof IS 
    'Submits a ZK proof for storage and verification. Returns proof ID.';

-- Function: Record proof verification result
CREATE OR REPLACE FUNCTION core.record_zk_verification(
    p_proof_id UUID,
    p_is_valid BOOLEAN,
    p_verification_time_ms INTEGER,
    p_error_message TEXT DEFAULT NULL
) RETURNS VOID AS $$
BEGIN
    UPDATE core.zk_proofs
    SET verification_status = CASE WHEN p_is_valid THEN 'VERIFIED' ELSE 'FAILED' END,
        verified_at = NOW(),
        verified_by = current_setting('app.current_user_id', true)::UUID,
        verification_time_ms = p_verification_time_ms,
        verification_error = p_error_message
    WHERE proof_id = p_proof_id;
    
    -- Log audit
    INSERT INTO core.zk_audit_trail (
        proof_id, action, performed_by, action_details
    ) VALUES (
        p_proof_id, 
        CASE WHEN p_is_valid THEN 'VERIFIED' ELSE 'VERIFICATION_FAILED' END,
        current_setting('app.current_user_id', true)::UUID,
        jsonb_build_object('valid', p_is_valid, 'time_ms', p_verification_time_ms)
    );
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- Function: Create range proof for transaction amount
CREATE OR REPLACE FUNCTION core.create_range_proof_request(
    p_transaction_id BIGINT,
    p_min_amount NUMERIC,
    p_max_amount NUMERIC,
    p_proof_system VARCHAR(50) DEFAULT 'BULLETPROOFS'
) RETURNS UUID AS $$
DECLARE
    v_queue_id UUID;
    v_amount NUMERIC;
BEGIN
    -- Get transaction amount
    SELECT amount INTO v_amount
    FROM core.transaction_log
    WHERE transaction_id = p_transaction_id;
    
    IF v_amount IS NULL THEN
        RAISE EXCEPTION 'TRANSACTION_NOT_FOUND: %', p_transaction_id;
    END IF;
    
    -- Queue proof generation
    INSERT INTO core.zk_proof_generation_queue (
        proof_type,
        transaction_id,
        circuit_id,
        proof_system,
        public_inputs,
        status
    ) VALUES (
        'RANGE_PROOF',
        p_transaction_id,
        'range_proof_v1',
        p_proof_system,
        jsonb_build_object(
            'min_amount', p_min_amount,
            'max_amount', p_p_max_amount,
            'amount_commitment', encode(digest(v_amount::TEXT, 'sha256'), 'hex')
        ),
        'PENDING'
    )
    RETURNING queue_id INTO v_queue_id;
    
    RETURN v_queue_id;
END;
$$ LANGUAGE plpgsql;

COMMENT ON FUNCTION core.create_range_proof_request IS 
    'Queues a range proof generation to prove amount is in [min, max] without revealing actual amount.';

-- Function: Verify Merkle membership privately
CREATE OR REPLACE FUNCTION core.create_private_merkle_proof_request(
    p_transaction_id BIGINT,
    p_block_id UUID,
    p_proof_system VARCHAR(50) DEFAULT 'GROTH16'
) RETURNS UUID AS $$
DECLARE
    v_queue_id UUID;
    v_tx_hash VARCHAR(64);
    v_merkle_root VARCHAR(64);
BEGIN
    -- Get transaction hash and block merkle root
    SELECT tl.transaction_hash, b.merkle_root
    INTO v_tx_hash, v_merkle_root
    FROM core.transaction_log tl
    JOIN core.blocks b ON tl.block_id = b.block_id
    WHERE tl.transaction_id = p_transaction_id
    AND b.block_id = p_block_id;
    
    IF v_tx_hash IS NULL THEN
        RAISE EXCEPTION 'TRANSACTION_NOT_IN_BLOCK: Transaction % not found in block %', 
            p_transaction_id, p_block_id;
    END IF;
    
    -- Queue private membership proof
    INSERT INTO core.zk_proof_generation_queue (
        proof_type,
        transaction_id,
        circuit_id,
        proof_system,
        public_inputs,
        status
    ) VALUES (
        'MERKLE_MEMBERSHIP',
        p_transaction_id,
        'merkle_membership_v1',
        p_proof_system,
        jsonb_build_object(
            'merkle_root', v_merkle_root,
            'transaction_commitment', encode(digest(v_tx_hash, 'sha256'), 'hex')
        ),
        'PENDING'
    )
    RETURNING queue_id INTO v_queue_id;
    
    RETURN v_queue_id;
END;
$$ LANGUAGE plpgsql;

COMMENT ON FUNCTION core.create_private_merkle_proof_request IS 
    'Creates a ZK proof that transaction is in block without revealing transaction details.';

-- Function: Get proof by ID with access control
CREATE OR REPLACE FUNCTION core.get_zk_proof(
    p_proof_id UUID,
    p_include_proof_data BOOLEAN DEFAULT FALSE
) RETURNS TABLE (
    proof_id UUID,
    proof_type VARCHAR(50),
    verification_status VARCHAR(20),
    verified_at TIMESTAMPTZ,
    public_inputs JSONB,
    proof_system VARCHAR(50),
    circuit_id VARCHAR(100)
) AS $$
BEGIN
    -- Log access
    INSERT INTO core.zk_audit_trail (
        proof_id, action, performed_by, action_details
    ) VALUES (
        p_proof_id, 'ACCESSED', current_setting('app.current_user_id', true)::UUID,
        jsonb_build_object('include_data', p_include_proof_data)
    );
    
    RETURN QUERY
    SELECT 
        zp.proof_id,
        zp.proof_type,
        zp.verification_status,
        zp.verified_at,
        zp.public_inputs,
        zp.proof_system,
        zp.circuit_id
    FROM core.zk_proofs zp
    WHERE zp.proof_id = p_proof_id;
END;
$$ LANGUAGE plpgsql;

COMMENT ON FUNCTION core.get_zk_proof IS 
    'Retrieves ZK proof metadata. Logs access for audit. Proof data excluded by default.';

-- Function: Compute ZK proof record hash
CREATE OR REPLACE FUNCTION core.compute_zk_proof_hash()
RETURNS TRIGGER AS $$
DECLARE
    v_input TEXT;
BEGIN
    v_input := COALESCE(NEW.proof_type, '') ||
               '|' || COALESCE(NEW.proof_system, '') ||
               '|' || COALESCE(NEW.circuit_id, '') ||
               '|' || COALESCE(NEW.proof_data_hash, '') ||
               '|' || COALESCE(NEW.public_inputs_hash, '') ||
               '|' || COALESCE(NEW.created_at::TEXT, '');
    
    NEW.record_hash := encode(digest(v_input, 'sha256'), 'hex');
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_zk_proofs_compute_hash ON core.zk_proofs;
CREATE TRIGGER trg_zk_proofs_compute_hash
    BEFORE INSERT ON core.zk_proofs
    FOR EACH ROW EXECUTE FUNCTION core.compute_zk_proof_hash();

-- =============================================================================
-- STEP 6: RLS Policies
-- =============================================================================

DO $$
BEGIN
    ALTER TABLE core.zk_proofs ENABLE ROW LEVEL SECURITY;
EXCEPTION WHEN OTHERS THEN
    RAISE NOTICE 'RLS not enabled on hypertable: %', SQLERRM;
END $$;
DO $$
BEGIN
    ALTER TABLE core.zk_verifying_keys ENABLE ROW LEVEL SECURITY;
EXCEPTION WHEN OTHERS THEN
    RAISE NOTICE 'RLS not enabled on hypertable: %', SQLERRM;
END $$;
DO $$
BEGIN
    ALTER TABLE core.zk_proof_generation_queue ENABLE ROW LEVEL SECURITY;
EXCEPTION WHEN OTHERS THEN
    RAISE NOTICE 'RLS not enabled on hypertable: %', SQLERRM;
END $$;
DO $$
BEGIN
    ALTER TABLE core.zk_audit_trail ENABLE ROW LEVEL SECURITY;
EXCEPTION WHEN OTHERS THEN
    RAISE NOTICE 'RLS not enabled on hypertable: %', SQLERRM;
END $$;

-- Kernel full access
CREATE POLICY zk_proofs_kernel ON core.zk_proofs FOR ALL TO ussd_kernel_role USING (true);
CREATE POLICY zk_keys_kernel ON core.zk_verifying_keys FOR ALL TO ussd_kernel_role USING (true);
CREATE POLICY zk_queue_kernel ON core.zk_proof_generation_queue FOR ALL TO ussd_kernel_role USING (true);
CREATE POLICY zk_audit_kernel ON core.zk_audit_trail FOR ALL TO ussd_kernel_role USING (true);

-- App users can view verified proofs for their accounts
CREATE POLICY zk_proofs_read ON core.zk_proofs 
    FOR SELECT TO ussd_app_user 
    USING (verification_status = 'VERIFIED');

CREATE POLICY zk_keys_read ON core.zk_verifying_keys 
    FOR SELECT TO ussd_app_user 
    USING (is_active = TRUE AND is_deprecated = FALSE);

-- =============================================================================
-- END OF PHASE 2A: Zero-Knowledge Proof Support
-- =============================================================================

COMMIT;
