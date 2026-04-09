-- =============================================================================
-- Migration: V069__cryptographic_tables
-- Description: Cryptographic Tables
-- Dependencies: V068
-- Generated: 2026-04-02 16:56:46 UTC
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- =============================================================================
-- USSD KERNEL CRYPTOGRAPHIC SCHEMA - Merkle Tree Infrastructure
-- Enterprise-Grade Immutable Ledger System
-- =============================================================================
-- FILENAME:    000_merkle_tables.sql
-- SCHEMA:      core
-- TABLES:      merkle_nodes, merkle_proofs, hash_chain_verification
-- DESCRIPTION: Complete Merkle tree storage and verification
-- 
-- COMPLIANCE:  Cryptographic integrity per ISO/IEC 27040
--              Blockchain anchoring support
-- =============================================================================

-- =============================================================================
-- TABLE: merkle_nodes - Merkle Tree Node Storage
-- =============================================================================

CREATE TABLE IF NOT EXISTS core.merkle_nodes (
    node_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    block_id UUID NOT NULL REFERENCES core.blocks(block_id),
    node_level INTEGER NOT NULL CHECK (node_level >= 0),
    node_index INTEGER NOT NULL CHECK (node_index >= 0),
    
    node_hash VARCHAR(64) NOT NULL,
    
    is_leaf BOOLEAN NOT NULL DEFAULT FALSE,
    is_root BOOLEAN NOT NULL DEFAULT FALSE,
    
    left_child_id UUID REFERENCES core.merkle_nodes(node_id),
    right_child_id UUID REFERENCES core.merkle_nodes(node_id),
    parent_id UUID REFERENCES core.merkle_nodes(node_id),
    
    transaction_id BIGINT, -- References core.transaction_log (composite PK prevents direct FK)
    transaction_hash VARCHAR(64),
    
    hash_verified BOOLEAN DEFAULT FALSE,
    verified_at TIMESTAMPTZ,
    
    created_at TIMESTAMPTZ NOT NULL DEFAULT core.precise_now(),
    record_hash VARCHAR(64) NOT NULL DEFAULT 'PENDING',
    
    UNIQUE (block_id, node_level, node_index)
);

CREATE INDEX IF NOT EXISTS idx_merkle_nodes_block ON core.merkle_nodes(block_id, node_level, node_index);
CREATE INDEX IF NOT EXISTS idx_merkle_nodes_root ON core.merkle_nodes(block_id) WHERE is_root = TRUE;
CREATE INDEX IF NOT EXISTS idx_merkle_nodes_transaction ON core.merkle_nodes(transaction_id) WHERE is_leaf = TRUE;
CREATE INDEX IF NOT EXISTS idx_merkle_nodes_parent ON core.merkle_nodes(parent_id);

-- =============================================================================
-- TABLE: merkle_proofs - Inclusion Proof Storage
-- =============================================================================

CREATE TABLE IF NOT EXISTS core.merkle_proofs (
    proof_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    transaction_id BIGINT NOT NULL, -- References core.transaction_log (composite PK prevents direct FK)
    transaction_hash VARCHAR(64) NOT NULL,
    block_id UUID NOT NULL REFERENCES core.blocks(block_id),
    
    leaf_index INTEGER NOT NULL,
    merkle_root VARCHAR(64) NOT NULL,
    
    proof_path JSONB NOT NULL,
    proof_depth INTEGER NOT NULL,
    
    verified BOOLEAN DEFAULT FALSE,
    verified_at TIMESTAMPTZ,
    verified_by UUID,
    
    generated_at TIMESTAMPTZ NOT NULL DEFAULT core.precise_now(),
    record_hash VARCHAR(64) NOT NULL DEFAULT 'PENDING',
    
    UNIQUE (transaction_id, block_id)
);

CREATE INDEX IF NOT EXISTS idx_merkle_proofs_txn ON core.merkle_proofs(transaction_id);
CREATE INDEX IF NOT EXISTS idx_merkle_proofs_block ON core.merkle_proofs(block_id);
CREATE INDEX IF NOT EXISTS idx_merkle_proofs_verified ON core.merkle_proofs(verified) WHERE verified = FALSE;

-- =============================================================================
-- TABLE: hash_chain_verification - Chain Integrity Results
-- =============================================================================

CREATE TABLE IF NOT EXISTS core.hash_chain_verification (
    verification_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    verification_type VARCHAR(50) NOT NULL 
        CHECK (verification_type IN ('GLOBAL_CHAIN', 'ACCOUNT_CHAIN', 'BLOCK_CHAIN', 'MERKLE_ROOT')),
    scope_id TEXT,
    
    start_sequence BIGINT NOT NULL,
    end_sequence BIGINT NOT NULL,
    start_timestamp TIMESTAMPTZ,
    end_timestamp TIMESTAMPTZ,
    
    is_valid BOOLEAN NOT NULL,
    records_verified INTEGER NOT NULL,
    records_failed INTEGER DEFAULT 0,
    
    first_failure_at BIGINT,
    first_failure_hash VARCHAR(64),
    expected_hash VARCHAR(64),
    actual_hash VARCHAR(64),
    failure_reason TEXT,
    
    verification_method VARCHAR(50) DEFAULT 'FULL' 
        CHECK (verification_method IN ('FULL', 'SAMPLED', 'INCREMENTAL')),
    sample_size INTEGER,
    
    started_at TIMESTAMPTZ NOT NULL DEFAULT core.precise_now(),
    completed_at TIMESTAMPTZ,
    execution_time_ms INTEGER,
    executed_by UUID,
    
    alert_generated BOOLEAN DEFAULT FALSE,
    alert_acknowledged BOOLEAN DEFAULT FALSE,
    acknowledged_by UUID,
    acknowledged_at TIMESTAMPTZ,
    
    record_hash VARCHAR(64) NOT NULL DEFAULT 'PENDING'
);

CREATE INDEX IF NOT EXISTS idx_hash_chain_type ON core.hash_chain_verification(verification_type, is_valid);
CREATE INDEX IF NOT EXISTS idx_hash_chain_valid ON core.hash_chain_verification(is_valid, completed_at DESC);
CREATE INDEX IF NOT EXISTS idx_hash_chain_failures ON core.hash_chain_verification(verification_id) WHERE is_valid = FALSE;

-- =============================================================================
-- HELPER FUNCTION: Build Merkle Tree
-- =============================================================================

CREATE OR REPLACE FUNCTION core.build_merkle_tree(p_block_id UUID)
RETURNS VARCHAR(64)
LANGUAGE plpgsql
AS $$
DECLARE
    v_transaction RECORD;
    v_leaf_nodes UUID[];
    v_current_level UUID[];
    v_next_level UUID[];
    v_node_id UUID;
    v_left_id UUID;
    v_right_id UUID;
    v_combined_hash VARCHAR(64);
    v_level INTEGER := 0;
    v_index INTEGER := 0;
    v_merkle_root VARCHAR(64);
BEGIN
    DELETE FROM core.merkle_nodes WHERE block_id = p_block_id;
    
    FOR v_transaction IN 
        SELECT transaction_id, transaction_hash 
        FROM core.transaction_log WHERE block_id = p_block_id ORDER BY transaction_id
    LOOP
        v_node_id := gen_random_uuid();
        INSERT INTO core.merkle_nodes (node_id, block_id, node_level, node_index, node_hash, is_leaf, transaction_id, transaction_hash)
        VALUES (v_node_id, p_block_id, 0, v_index, v_transaction.transaction_hash, TRUE, v_transaction.transaction_id, v_transaction.transaction_hash);
        v_leaf_nodes := array_append(v_leaf_nodes, v_node_id);
        v_index := v_index + 1;
    END LOOP;
    
    IF array_length(v_leaf_nodes, 1) % 2 = 1 THEN
        v_leaf_nodes := array_append(v_leaf_nodes, v_leaf_nodes[array_length(v_leaf_nodes, 1)]);
    END IF;
    
    v_current_level := v_leaf_nodes;
    
    WHILE array_length(v_current_level, 1) > 1 LOOP
        v_level := v_level + 1;
        v_index := 0;
        v_next_level := '{}'::UUID[];
        
        FOR i IN 1..array_length(v_current_level, 1) BY 2 LOOP
            v_left_id := v_current_level[i];
            v_right_id := COALESCE(v_current_level[i+1], v_current_level[i]);
            
            SELECT encode(digest((SELECT node_hash FROM core.merkle_nodes WHERE node_id = v_left_id) ||
                (SELECT node_hash FROM core.merkle_nodes WHERE node_id = v_right_id), 'sha256'), 'hex') INTO v_combined_hash;
            
            v_node_id := gen_random_uuid();
            INSERT INTO core.merkle_nodes (node_id, block_id, node_level, node_index, node_hash, left_child_id, right_child_id, parent_id)
            VALUES (v_node_id, p_block_id, v_level, v_index, v_combined_hash, v_left_id, v_right_id, NULL);
            
            UPDATE core.merkle_nodes SET parent_id = v_node_id WHERE node_id IN (v_left_id, v_right_id);
            v_next_level := array_append(v_next_level, v_node_id);
            v_index := v_index + 1;
        END LOOP;
        v_current_level := v_next_level;
    END LOOP;
    
    IF array_length(v_current_level, 1) = 1 THEN
        UPDATE core.merkle_nodes SET is_root = TRUE WHERE node_id = v_current_level[1];
        SELECT node_hash INTO v_merkle_root FROM core.merkle_nodes WHERE node_id = v_current_level[1];
    END IF;
    
    UPDATE core.blocks SET merkle_root = v_merkle_root, merkle_tree_depth = v_level, status = 'SEALED'
    WHERE block_id = p_block_id;
    
    RETURN v_merkle_root;
END;
$$;

-- =============================================================================
-- HELPER FUNCTION: Generate Merkle Proof
-- =============================================================================

CREATE OR REPLACE FUNCTION core.generate_merkle_proof(p_transaction_id BIGINT)
RETURNS TABLE (proof_valid BOOLEAN, merkle_root VARCHAR(64), proof_path JSONB)
LANGUAGE plpgsql
AS $$
DECLARE
    v_leaf_node RECORD;
    v_current_node RECORD;
    v_sibling_node RECORD;
    v_proof_elements JSONB := '[]'::JSONB;
    v_proof_element JSONB;
BEGIN
    SELECT * INTO v_leaf_node FROM core.merkle_nodes 
    WHERE transaction_id = p_transaction_id AND is_leaf = TRUE;
    
    IF v_leaf_node IS NULL THEN
        RETURN QUERY SELECT FALSE, NULL::VARCHAR, NULL::JSONB;
        RETURN;
    END IF;
    
    v_current_node := v_leaf_node;
    
    WHILE v_current_node.parent_id IS NOT NULL LOOP
        SELECT * INTO v_sibling_node FROM core.merkle_nodes
        WHERE parent_id = v_current_node.parent_id AND node_id != v_current_node.node_id;
        
        IF v_sibling_node IS NULL THEN
            SELECT * INTO v_sibling_node FROM core.merkle_nodes WHERE node_id = v_current_node.node_id;
        END IF;
        
        v_proof_element := jsonb_build_object('level', v_current_node.node_level, 'hash', v_sibling_node.node_hash, 
            'is_right', v_sibling_node.node_index > v_current_node.node_index);
        v_proof_elements := v_proof_elements || v_proof_element;
        
        SELECT * INTO v_current_node FROM core.merkle_nodes WHERE node_id = v_current_node.parent_id;
    END LOOP;
    
    INSERT INTO core.merkle_proofs (transaction_id, transaction_hash, block_id, leaf_index, merkle_root, proof_path, proof_depth)
    VALUES (p_transaction_id, v_leaf_node.transaction_hash, v_leaf_node.block_id, v_leaf_node.node_index, 
        v_current_node.node_hash, v_proof_elements, jsonb_array_length(v_proof_elements))
    ON CONFLICT (transaction_id, block_id) DO UPDATE SET proof_path = EXCLUDED.proof_path, generated_at = core.precise_now();
    
    RETURN QUERY SELECT TRUE, v_current_node.node_hash, v_proof_elements;
END;
$$;

-- =============================================================================
-- RLS
-- =============================================================================

ALTER TABLE core.merkle_nodes ENABLE ROW LEVEL SECURITY;
ALTER TABLE core.merkle_proofs ENABLE ROW LEVEL SECURITY;
ALTER TABLE core.hash_chain_verification ENABLE ROW LEVEL SECURITY;

CREATE POLICY merkle_kernel ON core.merkle_nodes FOR ALL TO ussd_kernel_role USING (true);
CREATE POLICY proofs_kernel ON core.merkle_proofs FOR ALL TO ussd_kernel_role USING (true);
CREATE POLICY hash_chain_kernel ON core.hash_chain_verification FOR ALL TO ussd_kernel_role USING (true);

-- =============================================================================
-- END OF FILE
-- =============================================================================


COMMIT;
