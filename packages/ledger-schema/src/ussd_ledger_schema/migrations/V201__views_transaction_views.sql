-- =============================================================================
-- Migration: V202__views_transaction_views
-- Description: views: transaction_views
-- Dependencies: V201
-- Generated: 2026-04-02 16:56:49 UTC
-- FIXED: 2026-04-04 - Corrected column names to match actual table schema
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- ============================================================================
-- Transaction Views
-- FIXED: All column names now match actual table schemas
-- ============================================================================

-- View: Recent transactions with details
-- FIXED: transaction_type -> transaction_type_id, current_hash -> transaction_hash
-- FIXED: Join condition uses type_id (UUID) instead of type_code (VARCHAR)
-- FIXED: Column references for movement_postings table
CREATE OR REPLACE VIEW core.v_recent_transactions AS
SELECT 
    t.transaction_id,
    t.transaction_type_id,
    t.transaction_hash,
    t.committed_at,
    t.application_id,
    tt.type_name AS type_description,
    COUNT(mp.posting_id) AS movement_count,
    SUM(mp.amount) AS total_amount
FROM core.transaction_log t
JOIN core.transaction_types tt ON t.transaction_type_id = tt.type_id
LEFT JOIN core.movement_postings mp ON t.transaction_id = mp.transaction_id
GROUP BY t.transaction_id, t.transaction_type_id, t.transaction_hash, t.committed_at, 
         t.application_id, tt.type_name
ORDER BY t.committed_at DESC;

COMMENT ON VIEW core.v_recent_transactions IS 'Recent transactions with movement summaries';

-- View: Transaction with full movement details
-- FIXED: Column names to match actual table schemas
-- NOTE: movement_postings uses direction (DEBIT/CREDIT), not separate debit/credit columns
CREATE OR REPLACE VIEW core.v_transaction_details AS
SELECT 
    t.transaction_id,
    t.transaction_type_id,
    t.payload,
    t.idempotency_key,
    t.committed_at,
    t.status,
    mp.posting_id,
    mp.amount,
    mp.currency AS currency_code,
    mp.description,
    mp.direction,
    ar.primary_identifier AS account_number,
    ar.display_name AS account_name,
    0::NUMERIC AS running_balance
FROM core.transaction_log t
LEFT JOIN core.movement_postings mp ON t.transaction_id = mp.transaction_id
LEFT JOIN core.account_registry ar ON mp.account_id = ar.account_id AND ar.valid_to IS NULL;

COMMENT ON VIEW core.v_transaction_details IS 'Full transaction details with account names';

-- View: Pending transactions (for monitoring)
-- FIXED: Removed saga join as there's no direct FK from transaction_sagas to transaction_log
-- Uses status field to determine pending state instead
CREATE OR REPLACE VIEW core.v_pending_transactions AS
SELECT 
    t.*,
    NULL::VARCHAR AS saga_status,
    NULL::TIMESTAMPTZ AS timeout_at,
    NULL::UUID AS saga_id
FROM core.transaction_log t
WHERE t.status IN ('pending', 'validated', 'posted')
   OR t.transaction_id NOT IN (SELECT DISTINCT transaction_id FROM core.movement_postings WHERE transaction_id IS NOT NULL);

COMMENT ON VIEW core.v_pending_transactions IS 'Transactions not yet fully processed';

-- View: Completed transactions summary (new view for reporting)
CREATE OR REPLACE VIEW core.v_completed_transactions AS
SELECT 
    t.transaction_id,
    t.transaction_uuid,
    t.idempotency_key AS transaction_reference,
    t.transaction_type_id,
    tt.type_name AS transaction_type_name,
    t.initiator_account_id,
    iar.primary_identifier AS initiator_account_number,
    t.beneficiary_account_id,
    bar.primary_identifier AS beneficiary_account_number,
    t.amount,
    t.currency,
    t.status,
    t.committed_at,
    t.entry_date,
    t.transaction_hash
FROM core.transaction_log t
JOIN core.transaction_types tt ON t.transaction_type_id = tt.type_id
LEFT JOIN core.account_registry iar ON t.initiator_account_id = iar.account_id AND iar.valid_to IS NULL
LEFT JOIN core.account_registry bar ON t.beneficiary_account_id = bar.account_id AND bar.valid_to IS NULL
WHERE t.status = 'completed'
ORDER BY t.committed_at DESC;

COMMENT ON VIEW core.v_completed_transactions IS 'Completed transactions with account details for reporting';

COMMIT;
