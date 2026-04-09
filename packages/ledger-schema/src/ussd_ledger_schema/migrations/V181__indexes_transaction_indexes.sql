-- =============================================================================
-- Migration: V182__indexes_transaction_indexes
-- Description: indexes: transaction_indexes
-- Dependencies: V181
-- Generated: 2026-04-02 16:56:48 UTC
-- FIXED: 2026-04-04 - Corrected column names to match actual table schema
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- ============================================================================
-- Transaction Indexes
-- FIXED: Column names now match actual transaction_log table schema
-- ============================================================================

-- Time-series queries (hypertable already optimized)
-- FIXED: transaction_type -> transaction_type_id (UUID column)
CREATE INDEX IF NOT EXISTS idx_transactions_type ON core.transaction_log(transaction_type_id, committed_at DESC);

CREATE INDEX IF NOT EXISTS idx_transactions_app ON core.transaction_log(application_id, committed_at DESC);

-- Idempotency lookups (composite with committed_at for partition key compliance)
-- NOTE: V005 already creates unique index on (idempotency_key, committed_at)
-- This index provides faster lookups on idempotency_key alone
CREATE INDEX IF NOT EXISTS idx_transactions_idempotency ON core.transaction_log(idempotency_key, committed_at);

-- Hash chain verification
-- FIXED: current_hash -> transaction_hash (actual column name in V005)
CREATE INDEX IF NOT EXISTS idx_transactions_hash ON core.transaction_log(transaction_hash);

-- Previous hash lookup for chain verification
CREATE INDEX IF NOT EXISTS idx_transactions_prev_hash ON core.transaction_log(previous_hash);

-- Chain sequence lookups
CREATE INDEX IF NOT EXISTS idx_transactions_chain_seq ON core.transaction_log(chain_sequence);

-- Account sequence for account-specific chain verification
CREATE INDEX IF NOT EXISTS idx_transactions_account_seq ON core.transaction_log(initiator_account_id, account_sequence);

-- Status-based queries with committed_at for partition pruning
CREATE INDEX IF NOT EXISTS idx_transactions_status ON core.transaction_log(status, committed_at DESC) WHERE status != 'completed';

-- Block assignment queries
CREATE INDEX IF NOT EXISTS idx_transactions_block ON core.transaction_log(block_id) WHERE block_id IS NOT NULL;

-- JSON payload queries
CREATE INDEX IF NOT EXISTS idx_transactions_payload ON core.transaction_log USING GIN(payload jsonb_path_ops);

-- Block linkage indexes
-- REMOVED: block_transactions table doesn't exist
-- CREATE INDEX IF NOT EXISTS idx_block_tx_block ON core.block_transactions(block_id);
-- CREATE INDEX IF NOT EXISTS idx_block_tx_transaction ON core.block_transactions(transaction_id);

-- Index for entry_date reporting queries
CREATE INDEX IF NOT EXISTS idx_transactions_entry_date ON core.transaction_log(entry_date DESC, transaction_type_id);

-- Index for initiator account queries
CREATE INDEX IF NOT EXISTS idx_transactions_initiator ON core.transaction_log(initiator_account_id, committed_at DESC);

COMMIT;
