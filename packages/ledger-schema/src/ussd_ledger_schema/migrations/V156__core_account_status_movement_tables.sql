-- =============================================================================
-- Migration: V157__core_account_status_movement_tables
-- Description: core: account_status_movement_tables
-- Dependencies: V156
-- Generated: 2026-04-02 16:56:48 UTC
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- =============================================================================
-- USSD KERNEL CORE SCHEMA - Account Status & Movement Type Extensions
-- Enterprise-Grade Immutable Ledger System
-- =============================================================================
-- FILENAME:    003_account_status_movement_tables.sql
-- SCHEMA:      core
-- TABLES:      account_status_history, movement_types
-- DESCRIPTION: Historical tracking of account status changes and transaction categorization
-- 
-- COMPLIANCE:  Audit trail requirements
--              Categorization for reporting
-- =============================================================================

-- =============================================================================
-- TABLE: account_status_history - Immutable Account Status Change Log
-- =============================================================================

CREATE TABLE IF NOT EXISTS core.account_status_history (
    status_history_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    account_id UUID NOT NULL REFERENCES core.account_registry(account_id),
    status VARCHAR(50) NOT NULL CHECK (status IN ('ACTIVE', 'INACTIVE', 'BLOCKED', 'FROZEN', 'CLOSED', 'RESTRICTED', 'PENDING', 'SUSPENDED')),
    previous_status VARCHAR(50),
    
    status_reason VARCHAR(100) NOT NULL,
    status_description TEXT,
    
    changed_by UUID NOT NULL,
    change_source VARCHAR(50) DEFAULT 'SYSTEM' CHECK (change_source IN ('SYSTEM', 'ADMIN', 'API', 'USSD', 'AUTOMATED', 'COMPLIANCE', 'AUDIT')),
    
    reference_id UUID,
    reference_type VARCHAR(50),
    
    effective_from TIMESTAMPTZ NOT NULL DEFAULT core.precise_now(),
    effective_until TIMESTAMPTZ,
    
    is_current BOOLEAN DEFAULT TRUE,
    
    record_hash VARCHAR(64) NOT NULL DEFAULT 'PENDING',
    created_at TIMESTAMPTZ NOT NULL DEFAULT core.precise_now()
);

CREATE INDEX IF NOT EXISTS idx_account_status_history_account ON core.account_status_history(account_id, effective_from DESC);
CREATE INDEX IF NOT EXISTS idx_account_status_current ON core.account_status_history(account_id) WHERE is_current = TRUE;

-- =============================================================================
-- TRIGGER: Update is_current flag on previous status records
-- =============================================================================

CREATE OR REPLACE FUNCTION core.account_status_update_current()
RETURNS TRIGGER AS $$
BEGIN
    UPDATE core.account_status_history
    SET is_current = FALSE, effective_until = NEW.effective_from
    WHERE account_id = NEW.account_id AND is_current = TRUE AND status_history_id != NEW.status_history_id;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS account_status_update_current ON core.movement_types;
CREATE TRIGGER account_status_update_current
AFTER INSERT ON core.account_status_history
FOR EACH ROW EXECUTE FUNCTION core.account_status_update_current();

-- =============================================================================
-- TABLE: movement_types - Transaction Categorization
-- =============================================================================

CREATE TABLE IF NOT EXISTS core.movement_types (
    movement_type_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    movement_code VARCHAR(20) UNIQUE NOT NULL,
    movement_name VARCHAR(100) NOT NULL,
    
    category VARCHAR(50) NOT NULL CHECK (category IN (
        'DEPOSIT', 'WITHDRAWAL', 'TRANSFER', 'PAYMENT', 'FEE', 'COMMISSION', 
        'INTEREST', 'CHARGEBACK', 'REFUND', 'ADJUSTMENT', 'ACCRUAL', 'RECONCILIATION',
        'LOAN_DISBURSEMENT', 'LOAN_REPAYMENT', 'EXCHANGE', 'SYSTEM'
    )),
    
    impact_type VARCHAR(20) NOT NULL CHECK (impact_type IN ('DEBIT', 'CREDIT', 'NEUTRAL')),
    
    description TEXT,
    detailed_description JSONB,
    
    applicable_transaction_types UUID[],
    excluded_transaction_types UUID[],
    
    gl_account_code_debit VARCHAR(50) REFERENCES core.chart_of_accounts(coa_code),
    gl_account_code_credit VARCHAR(50) REFERENCES core.chart_of_accounts(coa_code),
    
    is_reversible BOOLEAN DEFAULT FALSE,
    reversal_movement_code VARCHAR(20) REFERENCES core.movement_types(movement_code),
    
    is_system_generated BOOLEAN DEFAULT FALSE,
    requires_approval BOOLEAN DEFAULT FALSE,
    
    active_from DATE NOT NULL DEFAULT CURRENT_DATE,
    active_until DATE,
    
    created_at TIMESTAMPTZ NOT NULL DEFAULT core.precise_now(),
    created_by UUID,
    record_hash VARCHAR(64) NOT NULL DEFAULT 'PENDING'
);

CREATE INDEX IF NOT EXISTS idx_movement_category ON core.movement_types(category, impact_type) WHERE active_until IS NULL;

-- =============================================================================
-- Populate Default Movement Types
-- =============================================================================

INSERT INTO core.movement_types (movement_code, movement_name, category, impact_type, description, is_system_generated) VALUES
('DEP', 'Deposit', 'DEPOSIT', 'CREDIT', 'Account deposit', FALSE),
('WTH', 'Withdrawal', 'WITHDRAWAL', 'DEBIT', 'Account withdrawal', FALSE),
('TFR', 'Transfer', 'TRANSFER', 'NEUTRAL', 'Internal transfer', FALSE),
('PAY', 'Payment', 'PAYMENT', 'DEBIT', 'Outgoing payment', FALSE),
('FEE', 'Fee', 'FEE', 'DEBIT', 'Transaction fee', TRUE),
('COM', 'Commission', 'COMMISSION', 'DEBIT', 'Commission charge', TRUE),
('INT', 'Interest', 'INTEREST', 'CREDIT', 'Interest earned', TRUE),
('ADJ', 'Adjustment', 'ADJUSTMENT', 'NEUTRAL', 'Manual adjustment', FALSE),
('CHG', 'Chargeback', 'CHARGEBACK', 'DEBIT', 'Reversal of transaction', FALSE),
('RFD', 'Refund', 'REFUND', 'CREDIT', 'Customer refund', FALSE)
ON CONFLICT (movement_code) DO NOTHING;

-- =============================================================================
-- RLS
-- =============================================================================

ALTER TABLE core.account_status_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE core.movement_types ENABLE ROW LEVEL SECURITY;

CREATE POLICY status_history_kernel ON core.account_status_history FOR ALL TO ussd_kernel_role USING (true);
CREATE POLICY movement_types_kernel ON core.movement_types FOR ALL TO ussd_kernel_role USING (true);

-- =============================================================================
-- END OF FILE
-- =============================================================================

COMMIT;
