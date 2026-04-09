-- =============================================================================
-- Migration: V183__indexes_balance_indexes
-- Description: indexes: balance_indexes
-- Dependencies: V182
-- Generated: 2026-04-02 16:56:48 UTC
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- ============================================================================
-- Balance and Posting Indexes
-- ============================================================================

-- Posting lookups
CREATE INDEX IF NOT EXISTS idx_postings_account ON core.movement_postings(account_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_postings_movement ON core.movement_postings(movement_id);

CREATE INDEX IF NOT EXISTS idx_postings_transaction ON core.movement_postings(transaction_id);

CREATE INDEX IF NOT EXISTS idx_postings_value_date ON core.movement_postings(value_date);

-- Movement lookups
CREATE INDEX IF NOT EXISTS idx_movements_debit ON core.movement_postings(debit_account_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_movements_credit ON core.movement_postings(credit_account_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_movements_transaction ON core.movement_postings(transaction_id);

CREATE INDEX IF NOT EXISTS idx_movements_date ON core.movement_postings(value_date);

CREATE INDEX IF NOT EXISTS idx_movements_reversal ON core.movement_postings(is_reversed) WHERE is_reversed = TRUE;

-- Period balances
CREATE UNIQUE INDEX IF NOT EXISTS idx_period_balances_unique ON core.period_end_balances(account_id, fiscal_period_id);

CREATE INDEX IF NOT EXISTS idx_period_balances_period ON core.period_end_balances(fiscal_period_id, reconciliation_status);

COMMIT;
