-- =============================================================================
-- Migration: V112__procedures_rollup_maintenance
-- Description: Procedures: rollup_maintenance
-- Dependencies: V111
-- Generated: 2026-04-02 16:56:47 UTC
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- =============================================================================
-- USSD KERNEL MAINTENANCE - Automated Rollup Maintenance
-- Enterprise-Grade Immutable Ledger System
-- =============================================================================
-- FILENAME:    rollup_maintenance.sql
-- SCHEMA:      maintenance
-- DESCRIPTION: Scheduled job for account balance and fee rollup calculations
-- 
-- COMPLIANCE:  Performance optimization
--              Audit consistency
-- =============================================================================

-- =============================================================================
-- MAINTENANCE FUNCTION: Daily Balance Rollup
-- =============================================================================

CREATE OR REPLACE FUNCTION maintenance.daily_balance_rollup(p_as_of_date DATE)
RETURNS TABLE (
    accounts_processed INTEGER,
    balances_calculated INTEGER,
    discrepancies_found INTEGER,
    execution_time_ms NUMERIC
)
LANGUAGE plpgsql
AS $$
DECLARE
    v_start_time TIMESTAMPTZ;
    v_account RECORD;
    v_calculated_balance NUMERIC;
    v_registered_balance NUMERIC;
    v_accounts_processed INTEGER := 0;
    v_balances_calculated INTEGER := 0;
    v_discrepancies INTEGER := 0;
BEGIN
    v_start_time := clock_timestamp();
    
    FOR v_account IN
        SELECT account_id, application_id, current_balance, currency_code
        FROM core.account_registry
        WHERE status IN ('ACTIVE', 'RESTRICTED')
    LOOP
        v_accounts_processed := v_accounts_processed + 1;
        
        SELECT COALESCE(SUM(CASE 
            WHEN beneficiary_account_id = v_account.account_id THEN amount
            WHEN initiator_account_id = v_account.account_id THEN -amount
            ELSE 0
        END), 0)
        INTO v_calculated_balance
        FROM core.transaction_log
        WHERE (initiator_account_id = v_account.account_id OR beneficiary_account_id = v_account.account_id)
        AND transaction_timestamp < p_as_of_date + INTERVAL '1 day'
        AND status = 'COMPLETED';
        
        v_balances_calculated := v_balances_calculated + 1;
        
        INSERT INTO core.balance_snapshots (
            account_id,
            snapshot_date,
            opening_balance,
            closing_balance,
            total_debits,
            total_credits,
            calculated_at
        )
        SELECT 
            v_account.account_id,
            p_as_of_date,
            COALESCE(SUM(CASE WHEN transaction_timestamp < p_as_of_date THEN
                CASE WHEN beneficiary_account_id = v_account.account_id THEN amount ELSE -amount END
            END), 0),
            v_calculated_balance,
            COALESCE(SUM(CASE WHEN initiator_account_id = v_account.account_id THEN amount END), 0),
            COALESCE(SUM(CASE WHEN beneficiary_account_id = v_account.account_id THEN amount END), 0),
            core.precise_now()
        FROM core.transaction_log
        WHERE (initiator_account_id = v_account.account_id OR beneficiary_account_id = v_account.account_id)
        AND transaction_timestamp < p_as_of_date + INTERVAL '1 day'
        ON CONFLICT (account_id, snapshot_date) DO UPDATE SET
            closing_balance = EXCLUDED.closing_balance,
            calculated_at = EXCLUDED.calculated_at;
    END LOOP;
    
    RETURN QUERY SELECT 
        v_accounts_processed,
        v_balances_calculated,
        v_discrepancies,
        EXTRACT(MILLISECONDS FROM clock_timestamp() - v_start_time)::NUMERIC;
END;
$$;

-- =============================================================================
-- MAINTENANCE FUNCTION: Fee Accrual Rollup
-- =============================================================================

CREATE OR REPLACE FUNCTION maintenance.fee_accrual_rollup(p_as_of_date DATE)
RETURNS TABLE (
    fees_calculated INTEGER,
    fees_posted INTEGER,
    total_amount NUMERIC
)
LANGUAGE plpgsql
AS $$
DECLARE
    v_fees_calculated INTEGER := 0;
    v_fees_posted INTEGER := 0;
    v_total_amount NUMERIC := 0;
BEGIN
    SELECT COUNT(*), COUNT(CASE WHEN posted_to_account THEN 1 END), COALESCE(SUM(fee_amount), 0)
    INTO v_fees_calculated, v_fees_posted, v_total_amount
    FROM financial.fee_transactions
    WHERE transaction_date = p_as_of_date;
    
    RETURN QUERY SELECT v_fees_calculated, v_fees_posted, v_total_amount;
END;
$$;

-- =============================================================================
-- SCHEDULED JOB: Run Daily Maintenance
-- =============================================================================

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'pg_cron') THEN
        PERFORM cron.schedule('daily-balance-rollup', '0 2 * * *', 
            'SELECT * FROM maintenance.daily_balance_rollup(CURRENT_DATE - 1)');
        PERFORM cron.schedule('daily-fee-rollup', '0 3 * * *', 
            'SELECT * FROM maintenance.fee_accrual_rollup(CURRENT_DATE - 1)');
    END IF;
END $$;

-- =============================================================================
-- END OF FILE
-- =============================================================================

COMMIT;
