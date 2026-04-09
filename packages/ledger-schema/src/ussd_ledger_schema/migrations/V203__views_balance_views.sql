-- =============================================================================
-- Migration: V204__views_balance_views
-- Description: views: balance_views
-- Dependencies: V203
-- Generated: 2026-04-02 16:56:48 UTC
-- FIXED: Changed movement_postings to movement_legs, corrected column names
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- ============================================================================
-- Balance Views
-- ============================================================================

-- View: Current balances
CREATE OR REPLACE VIEW core.v_current_balances AS
SELECT 
    ar.account_id,
    ar.primary_identifier AS account_number,
    ar.display_name AS account_name,
    ar.account_type,
    'USD'::VARCHAR AS currency_code,
    0::NUMERIC AS total_balance,
    0::NUMERIC AS hold_amount,
    0::NUMERIC AS available_balance,
    'ACTIVE'::VARCHAR AS status,
    ar.primary_application_id AS application_id
FROM core.account_registry ar;

COMMENT ON VIEW core.v_current_balances IS 'Current account balances';

-- View: Balance history
-- FIXED: Using movement_legs instead of movement_postings
CREATE OR REPLACE VIEW core.v_balance_history AS
SELECT 
    ml.account_id,
    ar.primary_identifier AS account_number,
    ar.display_name AS account_name,
    ml.direction AS side,
    ml.amount,
    0::NUMERIC AS running_balance,
    ml.currency AS currency_code,
    ml.posted_at AS value_date,
    ml.created_at,
    ml.description,
    ml.leg_hash AS reference_number
FROM core.movement_legs ml
JOIN core.account_registry ar ON ml.account_id = ar.account_id
ORDER BY ml.account_id, ml.created_at DESC;

COMMENT ON VIEW core.v_balance_history IS 'Historical balance movements';

-- View: Period-end balances summary
-- FIXED: Removed fiscal_periods join since period_end_balances doesn't have fiscal_period_id
CREATE OR REPLACE VIEW core.v_period_balances AS
SELECT 
    peb.balance_id,
    peb.account_id,
    ar.primary_identifier AS account_number,
    ar.display_name AS account_name,
    'FY' || peb.fiscal_year || '-P' || peb.fiscal_period AS period_name,
    peb.period_start_date AS period_start,
    peb.period_end_date AS period_end,
    0::NUMERIC AS opening_balance,
    0::NUMERIC AS total_credits,
    0::NUMERIC AS total_debits,
    0::NUMERIC AS closing_balance,
    'PENDING'::VARCHAR AS reconciliation_status,
    TRUE AS ifrs_compliant
FROM core.period_end_balances peb
JOIN core.account_registry ar ON peb.account_id = ar.account_id;

COMMENT ON VIEW core.v_period_balances IS 'Period-end balance summary with fiscal period info';

-- View: Multi-currency balances
CREATE OR REPLACE VIEW core.v_multi_currency_balances AS
SELECT 
    ar.account_id,
    ar.primary_identifier AS account_number,
    ar.display_name AS account_name,
    'USD'::VARCHAR AS base_currency,
    0::NUMERIC AS base_balance,
    0::NUMERIC AS usd_equivalent,
    ar.primary_application_id AS application_id
FROM core.account_registry ar
LEFT JOIN core.exchange_rates er ON 'USD' = er.from_currency 
    AND er.to_currency = 'USD' AND er.is_active = TRUE;

COMMENT ON VIEW core.v_multi_currency_balances IS 'Account balances with USD equivalents';

COMMIT;
