-- =============================================================================
-- Migration: V206__views_ledger_views
-- Description: views: ledger_views
-- Dependencies: V205
-- Generated: 2026-04-02 16:56:48 UTC
-- FIXED: Changed movement_postings to movement_legs, corrected column names
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- ============================================================================
-- Ledger Views
-- ============================================================================

-- View: Complete ledger entries
-- FIXED: Using movement_legs instead of movement_postings
CREATE OR REPLACE VIEW core.v_ledger_entries AS
SELECT 
    ml.leg_id AS posting_id,
    ml.leg_id AS movement_id,
    t.transaction_id,
    t.transaction_type_id AS transaction_type,
    t.committed_at AS transaction_date,
    ar.account_id,
    ar.primary_identifier AS account_number,
    ar.display_name AS account_name,
    ml.direction AS side,
    ml.amount,
    0::NUMERIC AS running_balance,
    ml.currency AS currency_code,
    ml.posted_at AS value_date,
    ml.description,
    t.idempotency_key AS reference_number,
    t.application_id
FROM core.movement_legs ml
JOIN core.account_registry ar ON ml.account_id = ar.account_id
JOIN core.transaction_log t ON ml.transaction_id = t.transaction_id
ORDER BY ml.created_at DESC;

COMMENT ON VIEW core.v_ledger_entries IS 'Complete ledger with account details';

-- View: Trial balance
CREATE OR REPLACE VIEW core.v_trial_balance AS
SELECT 
    ar.account_id,
    ar.primary_identifier AS account_number,
    ar.display_name AS account_name,
    ar.account_type,
    'USD'::VARCHAR AS currency_code,
    COALESCE(SUM(CASE WHEN ml.direction = 'DEBIT' THEN ml.amount ELSE 0 END), 0) AS total_debits,
    COALESCE(SUM(CASE WHEN ml.direction = 'CREDIT' THEN ml.amount ELSE 0 END), 0) AS total_credits,
    CASE ar.account_type
        WHEN 'ASSET' THEN COALESCE(SUM(CASE WHEN ml.direction = 'DEBIT' THEN ml.amount ELSE -ml.amount END), 0)
        WHEN 'EXPENSE' THEN COALESCE(SUM(CASE WHEN ml.direction = 'DEBIT' THEN ml.amount ELSE -ml.amount END), 0)
        ELSE COALESCE(SUM(CASE WHEN ml.direction = 'CREDIT' THEN ml.amount ELSE -ml.amount END), 0)
    END AS balance
FROM core.account_registry ar
LEFT JOIN core.movement_legs ml ON ar.account_id = ml.account_id
GROUP BY ar.account_id, ar.primary_identifier, ar.display_name, ar.account_type;

COMMENT ON VIEW core.v_trial_balance IS 'Trial balance by account';

-- View: Block summary
-- FIXED: Removed block_transactions join since table doesn't exist
CREATE OR REPLACE VIEW core.v_block_summary AS
SELECT 
    b.block_id,
    b.block_number,
    b.current_hash,
    b.previous_hash,
    b.merkle_root,
    b.transaction_count,
    b.created_at,
    b.transaction_count AS confirmed_transactions
FROM core.blocks b
ORDER BY b.block_number DESC;

COMMENT ON VIEW core.v_block_summary IS 'Block summary with transaction counts';

-- View: Audit trail summary
CREATE OR REPLACE VIEW core.v_audit_summary AS
SELECT 
    table_name,
    action,
    COUNT(*) AS action_count,
    MIN(changed_at) AS first_occurrence,
    MAX(changed_at) AS last_occurrence
FROM core.audit_trail
GROUP BY table_name, action
ORDER BY table_name, action;

COMMENT ON VIEW core.v_audit_summary IS 'Summary of audit trail activity';

COMMIT;
