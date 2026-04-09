-- =============================================================================
-- Migration: V179__indexes_account_indexes
-- Description: indexes: account_indexes
-- Dependencies: V178
-- Generated: 2026-04-02 16:56:48 UTC
-- FIXED: Removed indexes on non-existent columns
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- ============================================================================
-- Account Indexes
-- ============================================================================

-- Primary lookups
-- FIXED: Using primary_identifier instead of account_number, removed is_current check
CREATE INDEX IF NOT EXISTS idx_accounts_number ON core.account_registry(primary_identifier);

-- FIXED: Removed is_current from index
CREATE INDEX IF NOT EXISTS idx_accounts_type ON core.account_registry(account_type);

-- FIXED: Removed currency_code index (column doesn't exist)
-- CREATE INDEX IF NOT EXISTS idx_accounts_currency ON core.account_registry(currency_code);

-- Hierarchy search
-- FIXED: Using account_path instead of path
CREATE INDEX IF NOT EXISTS idx_accounts_path ON core.account_registry USING GIST(account_path);

CREATE INDEX IF NOT EXISTS idx_accounts_parent ON core.account_registry(parent_account_id);

COMMIT;
