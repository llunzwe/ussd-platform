-- =============================================================================
-- Migration: V060__compliance_aml_kyc_aml_tables
-- Description: Compliance aml_kyc: aml_tables
-- Dependencies: V059
-- Generated: 2026-04-02 16:56:46 UTC
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- =============================================================================
-- USSD KERNEL COMPLIANCE SCHEMA - AML & Sanctions Tables
-- Enterprise-Grade Immutable Ledger System
-- =============================================================================
-- FILENAME:    001_aml_tables.sql
-- SCHEMA:      core
-- TABLES:      aml_alerts, aml_rules, sanctions_screenings, compliance_matrix
-- DESCRIPTION: FATF AML compliance - alerts, rules, sanctions screening
-- 
-- COMPLIANCE:  FATF Recommendations 20 (Reporting), 23 (DNFBPs)
--              EU AML Directive 6
--              OFAC Sanctions Programs
-- =============================================================================

-- =============================================================================
-- TABLE: aml_alerts - Suspicious Activity Alert Management
-- =============================================================================

CREATE TABLE IF NOT EXISTS core.aml_alerts (
    alert_id UUID DEFAULT gen_random_uuid(),
    alert_reference VARCHAR(100) NOT NULL,
    PRIMARY KEY (alert_id, detected_at),
    
    -- Alert classification
    alert_type VARCHAR(50) NOT NULL 
        CHECK (alert_type IN (
            'STRUCTURAL', 'VELOCITY', 'THRESHOLD', 'PATTERN', 
            'SANCTIONS_MATCH', 'PEP_MATCH', 'ADVERSE_MEDIA', 'TIPPING_OFF'
        )),
    alert_severity VARCHAR(20) NOT NULL DEFAULT 'MEDIUM'
        CHECK (alert_severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    alert_category VARCHAR(50), -- MONEY_LAUNDERING, TERRORIST_FINANCING, FRAUD, TAX_EVASION
    alert_priority INTEGER GENERATED ALWAYS AS (
        CASE alert_severity 
            WHEN 'CRITICAL' THEN 100
            WHEN 'HIGH' THEN 75
            WHEN 'MEDIUM' THEN 50
            ELSE 25
        END
    ) STORED,
    
    -- Subject
    account_id UUID REFERENCES core.account_registry(account_id),
    account_type VARCHAR(50),
    
    -- Rule that triggered
    triggered_rule_id UUID,
    rule_name VARCHAR(100),
    rule_description TEXT,
    
    -- Related transactions
    related_transactions BIGINT[],
    transaction_count INTEGER,
    total_amount NUMERIC(20,8),
    currency VARCHAR(3),
    
    -- Alert details
    alert_score NUMERIC(5,2) CHECK (alert_score >= 0 AND alert_score <= 100),
    alert_summary TEXT,
    alert_details JSONB,
    detected_pattern TEXT,
    
    -- Investigation workflow
    investigation_status VARCHAR(20) NOT NULL DEFAULT 'PENDING'
        CHECK (investigation_status IN (
            'PENDING', 'ASSIGNED', 'UNDER_INVESTIGATION', 'ESCALATED', 
            'AWAITING_DOCUMENTS', 'EXTERNAL_CONSULTATION', 'CLOSED'
        )),
    assigned_to UUID REFERENCES core.account_registry(account_id),
    assigned_at TIMESTAMPTZ,
    assigned_by UUID REFERENCES core.account_registry(account_id),
    
    -- Investigation notes
    investigator_notes TEXT,
    supporting_documents UUID[],
    
    -- Resolution
    resolution VARCHAR(20) CHECK (resolution IN (
        'TRUE_POSITIVE', 'FALSE_POSITIVE', 'UNRESOLVED', 'ESCALATED_FIU', 
        'INTERNAL_FRAUD', 'SYSTEM_ERROR'
    )),
    resolution_notes TEXT,
    resolved_by UUID REFERENCES core.account_registry(account_id),
    resolved_at TIMESTAMPTZ,
    
    -- SAR/STR filing
    sar_filed BOOLEAN DEFAULT FALSE,
    sar_reference VARCHAR(100),
    sar_filed_at TIMESTAMPTZ,
    sar_filed_by UUID,
    fiu_acknowledged BOOLEAN DEFAULT FALSE,
    fiu_acknowledgment_reference VARCHAR(100),
    
    -- Timing
    detected_at TIMESTAMPTZ NOT NULL DEFAULT core.precise_now(),
    sla_deadline TIMESTAMPTZ, -- Regulatory SLA (usually 30 days)
    closed_at TIMESTAMPTZ,
    
    -- Audit
    created_at TIMESTAMPTZ NOT NULL DEFAULT core.precise_now(),
    record_hash VARCHAR(64) NOT NULL DEFAULT 'PENDING'
);

-- =============================================================================
-- CONVERT TO TIMESCALEDB HYPERTABLE
-- =============================================================================

SELECT create_hypertable(
    'core.aml_alerts',
    'detected_at',
    chunk_time_interval => INTERVAL '1 day',
    if_not_exists => TRUE
);

-- Indexes for aml_alerts
CREATE INDEX IF NOT EXISTS idx_aml_alerts_status ON core.aml_alerts(investigation_status, alert_severity);
CREATE INDEX IF NOT EXISTS idx_aml_alerts_account ON core.aml_alerts(account_id, detected_at DESC);
CREATE INDEX IF NOT EXISTS idx_aml_alerts_sla ON core.aml_alerts(sla_deadline) WHERE investigation_status NOT IN ('CLOSED', 'ESCALATED_FIU');
CREATE INDEX IF NOT EXISTS idx_aml_alerts_severity ON core.aml_alerts(alert_severity, detected_at DESC);
CREATE INDEX IF NOT EXISTS idx_aml_alerts_sar ON core.aml_alerts(sar_filed) WHERE sar_filed = TRUE;

-- =============================================================================
-- TABLE: aml_rules - Detection Rules Configuration
-- =============================================================================

CREATE TABLE IF NOT EXISTS core.aml_rules (
    rule_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    rule_code VARCHAR(50) UNIQUE NOT NULL,
    rule_name VARCHAR(100) NOT NULL,
    rule_description TEXT NOT NULL,
    
    rule_type VARCHAR(50) NOT NULL 
        CHECK (rule_type IN ('VELOCITY', 'AMOUNT', 'PATTERN', 'STRUCTURAL', 'SANCTIONS', 'GEOGRAPHIC')),
    
    detection_logic JSONB NOT NULL,
    base_risk_score INTEGER NOT NULL CHECK (base_risk_score >= 0 AND base_risk_score <= 100),
    risk_multiplier NUMERIC(3,2) DEFAULT 1.0,
    
    applies_to_account_types VARCHAR[] DEFAULT '{}',
    applies_to_transaction_types UUID[] DEFAULT '{}',
    applies_to_currencies VARCHAR(3)[] DEFAULT '{}',
    excluded_accounts UUID[] DEFAULT '{}',
    
    status VARCHAR(20) NOT NULL DEFAULT 'DRAFT' 
        CHECK (status IN ('DRAFT', 'TESTING', 'ACTIVE', 'PAUSED', 'DEPRECATED')),
    
    total_triggers INTEGER DEFAULT 0,
    true_positives INTEGER DEFAULT 0,
    false_positives INTEGER DEFAULT 0,
    accuracy_rate NUMERIC(5,2) GENERATED ALWAYS AS (
        CASE 
            WHEN (true_positives + false_positives) > 0 
            THEN (true_positives::NUMERIC / (true_positives + false_positives)) * 100
            ELSE 0 
        END
    ) STORED,
    
    version INTEGER DEFAULT 1,
    superseded_by UUID REFERENCES core.aml_rules(rule_id),
    
    created_at TIMESTAMPTZ NOT NULL DEFAULT core.precise_now(),
    created_by UUID,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT core.precise_now(),
    updated_by UUID,
    approved_by UUID,
    approved_at TIMESTAMPTZ,
    record_hash VARCHAR(64) NOT NULL DEFAULT 'PENDING'
);

-- Indexes for aml_rules
CREATE INDEX IF NOT EXISTS idx_aml_rules_status ON core.aml_rules(status, rule_type);
CREATE INDEX IF NOT EXISTS idx_aml_rules_active ON core.aml_rules(rule_id) WHERE status = 'ACTIVE';

-- =============================================================================
-- TABLE: sanctions_screenings - Sanctions List Screening Results
-- =============================================================================

CREATE TABLE IF NOT EXISTS core.sanctions_screenings (
    screening_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    account_id UUID REFERENCES core.account_registry(account_id),
    transaction_id BIGINT, -- References core.transaction_log (composite PK prevents direct FK)
    
    screening_trigger VARCHAR(50) NOT NULL 
        CHECK (screening_trigger IN ('ONBOARDING', 'TRANSACTION', 'PERIODIC_REVIEW', 'LIST_UPDATE', 'MANUAL')),
    screened_entity_type VARCHAR(20) NOT NULL 
        CHECK (screened_entity_type IN ('PERSON', 'ENTITY', 'TRANSACTION', 'VESSEL', 'AIRCRAFT')),
    
    screened_name VARCHAR(255) NOT NULL,
    screened_name_normalized VARCHAR(255),
    screened_address TEXT,
    screened_document_number VARCHAR(100),
    screened_country VARCHAR(2),
    
    list_name VARCHAR(100) NOT NULL 
        CHECK (list_name IN (
            'OFAC_SDN', 'OFAC_CONSOLIDATED', 'UN_CONSOLIDATED', 'EU_CONSOLIDATED', 
            'HMT', 'DFAT', 'OSFI', 'MAS', 'HKMA', 'FATF'
        )),
    list_entry_id VARCHAR(100),
    entry_type VARCHAR(50),
    
    match_score NUMERIC(5,2) NOT NULL CHECK (match_score >= 0 AND match_score <= 100),
    match_status VARCHAR(20) NOT NULL DEFAULT 'PENDING'
        CHECK (match_status IN ('PENDING', 'FALSE_POSITIVE', 'CONFIRMED_MATCH', 'POSSIBLE_MATCH')),
    match_algorithm VARCHAR(50),
    match_reasons JSONB,
    
    reviewed_by UUID REFERENCES core.account_registry(account_id),
    reviewed_at TIMESTAMPTZ,
    review_notes TEXT,
    escalation_required BOOLEAN DEFAULT FALSE,
    escalated_to UUID,
    
    action_taken VARCHAR(50) CHECK (action_taken IN ('BLOCKED', 'FROZEN', 'REJECTED', 'FLAGGED', 'CLEARED')),
    block_reference VARCHAR(100),
    
    screened_at TIMESTAMPTZ NOT NULL DEFAULT core.precise_now(),
    resolved_at TIMESTAMPTZ,
    
    record_hash VARCHAR(64) NOT NULL DEFAULT 'PENDING'
);

-- Indexes for sanctions_screenings
CREATE INDEX IF NOT EXISTS idx_sanctions_account ON core.sanctions_screenings(account_id, screened_at DESC);
CREATE INDEX IF NOT EXISTS idx_sanctions_match ON core.sanctions_screenings(match_status, match_score);
CREATE INDEX IF NOT EXISTS idx_sanctions_pending ON core.sanctions_screenings(screening_id) WHERE match_status = 'PENDING';
CREATE INDEX IF NOT EXISTS idx_sanctions_list ON core.sanctions_screenings(list_name, entry_type);

-- =============================================================================
-- TABLE: compliance_matrix - Multi-Framework Compliance Tracking
-- =============================================================================

CREATE TABLE IF NOT EXISTS core.compliance_matrix (
    matrix_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    framework_code VARCHAR(20) NOT NULL 
        CHECK (framework_code IN ('ISO27001', 'PCIDSS', 'GDPR', 'SOX', 'FATF', 'BASEL3', 'IFRS9', 'POPIA')),
    framework_name VARCHAR(100) NOT NULL,
    framework_version VARCHAR(20),
    
    control_id VARCHAR(50) NOT NULL,
    control_name VARCHAR(200) NOT NULL,
    control_description TEXT,
    control_category VARCHAR(100),
    
    implementation_status VARCHAR(20) NOT NULL DEFAULT 'NOT_STARTED'
        CHECK (implementation_status IN ('NOT_STARTED', 'IN_PROGRESS', 'IMPLEMENTED', 'TESTED', 'CERTIFIED')),
    implementation_evidence TEXT,
    implementation_date DATE,
    
    test_frequency VARCHAR(20) CHECK (test_frequency IN ('CONTINUOUS', 'DAILY', 'WEEKLY', 'MONTHLY', 'QUARTERLY', 'ANNUAL')),
    last_tested_date DATE,
    next_test_due DATE,
    test_result VARCHAR(20) CHECK (test_result IN ('PASS', 'FAIL', 'PARTIAL', 'NOT_TESTED')),
    test_evidence_location TEXT,
    
    gap_identified BOOLEAN DEFAULT FALSE,
    gap_description TEXT,
    gap_severity VARCHAR(20) CHECK (gap_severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    remediation_plan TEXT,
    remediation_target_date DATE,
    
    control_owner UUID REFERENCES core.account_registry(account_id),
    control_operator UUID REFERENCES core.account_registry(account_id),
    
    depends_on_controls VARCHAR[] DEFAULT '{}',
    related_tables VARCHAR[] DEFAULT '{}',
    
    created_at TIMESTAMPTZ NOT NULL DEFAULT core.precise_now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT core.precise_now(),
    created_by UUID,
    record_hash VARCHAR(64) NOT NULL DEFAULT 'PENDING',
    
    UNIQUE (framework_code, control_id)
);

-- Indexes for compliance_matrix
CREATE INDEX IF NOT EXISTS idx_compliance_framework ON core.compliance_matrix(framework_code, implementation_status);
CREATE INDEX IF NOT EXISTS idx_compliance_control ON core.compliance_matrix(control_id, framework_code);
CREATE INDEX IF NOT EXISTS idx_compliance_gap ON core.compliance_matrix(gap_identified, gap_severity) WHERE gap_identified = TRUE;
CREATE INDEX IF NOT EXISTS idx_compliance_test ON core.compliance_matrix(next_test_due) WHERE implementation_status IN ('IMPLEMENTED', 'TESTED');

-- =============================================================================
-- TRIGGERS
-- =============================================================================

-- Hash computation triggers
CREATE OR REPLACE FUNCTION core.compute_aml_alert_hash()
RETURNS TRIGGER AS $$
BEGIN
    NEW.record_hash := core.generate_hash(
        NEW.alert_id::TEXT || NEW.alert_type || NEW.account_id::TEXT || 
        NEW.detected_at::TEXT || NEW.investigation_status
    );
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_aml_alert_hash ON Reporting;
CREATE TRIGGER trg_aml_alert_hash BEFORE INSERT OR UPDATE ON core.aml_alerts
    FOR EACH ROW EXECUTE FUNCTION core.compute_aml_alert_hash();

CREATE OR REPLACE FUNCTION core.compute_sanctions_hash()
RETURNS TRIGGER AS $$
BEGIN
    NEW.record_hash := core.generate_hash(
        NEW.screening_id::TEXT || NEW.screened_name || NEW.list_name || 
        NEW.match_score::TEXT || NEW.screened_at::TEXT
    );
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_sanctions_hash ON core.sanctions_screenings;
CREATE TRIGGER trg_sanctions_hash BEFORE INSERT OR UPDATE ON core.sanctions_screenings
    FOR EACH ROW EXECUTE FUNCTION core.compute_sanctions_hash();

CREATE OR REPLACE FUNCTION core.compute_compliance_matrix_hash()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at := core.precise_now();
    NEW.record_hash := core.generate_hash(
        NEW.matrix_id::TEXT || NEW.framework_code || NEW.control_id || 
        NEW.implementation_status || NEW.created_at::TEXT
    );
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_compliance_matrix_hash ON core.compliance_matrix;
CREATE TRIGGER trg_compliance_matrix_hash BEFORE INSERT OR UPDATE ON core.compliance_matrix
    FOR EACH ROW EXECUTE FUNCTION core.compute_compliance_matrix_hash();

-- =============================================================================
-- RLS POLICIES
-- =============================================================================

DO $$
BEGIN
    ALTER TABLE core.aml_alerts ENABLE ROW LEVEL SECURITY;
EXCEPTION WHEN OTHERS THEN
    RAISE NOTICE 'RLS not enabled on hypertable: %', SQLERRM;
END $$;
DO $$
BEGIN
    ALTER TABLE core.aml_rules ENABLE ROW LEVEL SECURITY;
EXCEPTION WHEN OTHERS THEN
    RAISE NOTICE 'RLS not enabled on hypertable: %', SQLERRM;
END $$;
DO $$
BEGIN
    ALTER TABLE core.sanctions_screenings ENABLE ROW LEVEL SECURITY;
EXCEPTION WHEN OTHERS THEN
    RAISE NOTICE 'RLS not enabled on hypertable: %', SQLERRM;
END $$;
DO $$
BEGIN
    ALTER TABLE core.compliance_matrix ENABLE ROW LEVEL SECURITY;
EXCEPTION WHEN OTHERS THEN
    RAISE NOTICE 'RLS not enabled on hypertable: %', SQLERRM;
END $$;

-- Compliance officers can access all
CREATE POLICY aml_alerts_compliance ON core.aml_alerts FOR ALL TO ussd_app_user
    USING (EXISTS (SELECT 1 FROM core.pci_user_roles pur 
        WHERE pur.user_id = current_setting('app.current_account_id', true)::UUID
        AND pur.role_classification IN ('SECURITY_ADMIN', 'AUDITOR') AND pur.status = 'ACTIVE'));

CREATE POLICY aml_rules_compliance ON core.aml_rules FOR ALL TO ussd_app_user
    USING (EXISTS (SELECT 1 FROM core.pci_user_roles pur 
        WHERE pur.user_id = current_setting('app.current_account_id', true)::UUID
        AND pur.role_classification IN ('SECURITY_ADMIN', 'AUDITOR') AND pur.status = 'ACTIVE'));

CREATE POLICY sanctions_compliance ON core.sanctions_screenings FOR ALL TO ussd_app_user
    USING (EXISTS (SELECT 1 FROM core.pci_user_roles pur 
        WHERE pur.user_id = current_setting('app.current_account_id', true)::UUID
        AND pur.role_classification IN ('SECURITY_ADMIN', 'AUDITOR') AND pur.status = 'ACTIVE'));

CREATE POLICY compliance_matrix_access ON core.compliance_matrix FOR ALL TO ussd_app_user
    USING (EXISTS (SELECT 1 FROM core.pci_user_roles pur 
        WHERE pur.user_id = current_setting('app.current_account_id', true)::UUID
        AND pur.role_classification IN ('SECURITY_ADMIN', 'AUDITOR') AND pur.status = 'ACTIVE'));

-- Kernel access
CREATE POLICY aml_alerts_kernel ON core.aml_alerts FOR ALL TO ussd_kernel_role USING (true);
CREATE POLICY aml_rules_kernel ON core.aml_rules FOR ALL TO ussd_kernel_role USING (true);
CREATE POLICY sanctions_kernel ON core.sanctions_screenings FOR ALL TO ussd_kernel_role USING (true);
CREATE POLICY compliance_matrix_kernel ON core.compliance_matrix FOR ALL TO ussd_kernel_role USING (true);

-- =============================================================================
-- INITIAL DATA
-- =============================================================================

-- Sample AML rules
INSERT INTO core.aml_rules (rule_code, rule_name, rule_description, rule_type, detection_logic, base_risk_score, status) VALUES
('AML-001', 'High Velocity Transactions', 'More than 10 transactions in 1 hour', 'VELOCITY', '{"threshold": 10, "window": "1 hour"}', 75, 'ACTIVE'),
('AML-002', 'Large Cash Deposit', 'Cash deposit over $10,000', 'AMOUNT', '{"threshold": 10000, "currency": "USD"}', 60, 'ACTIVE'),
('AML-003', 'Rapid Movement', 'Funds in and out within 24 hours', 'PATTERN', '{"window": "24 hours"}', 80, 'ACTIVE'),
('AML-004', 'Structuring Detection', 'Multiple transactions just below reporting threshold', 'STRUCTURAL', '{"threshold": 9000, "count": 3, "window": "7 days"}', 90, 'ACTIVE');

-- Compliance matrix initial data
INSERT INTO core.compliance_matrix (framework_code, framework_name, control_id, control_name, control_category, implementation_status) VALUES
('PCIDSS', 'PCI DSS v4.0', 'Req 3.4', 'PAN Tokenization', 'Data Protection', 'IMPLEMENTED'),
('PCIDSS', 'PCI DSS v4.0', 'Req 8.2.3', 'Multi-Factor Authentication', 'Authentication', 'IMPLEMENTED'),
('FATF', 'FATF Recommendations', 'R.10', 'Customer Due Diligence', 'KYC', 'IMPLEMENTED'),
('FATF', 'FATF Recommendations', 'R.20', 'Suspicious Transaction Reporting', 'AML', 'IMPLEMENTED'),
('GDPR', 'GDPR', 'Art.15', 'Right of Access', 'Data Subject Rights', 'IMPLEMENTED'),
('ISO27001', 'ISO 27001:2022', 'A.5.18', 'Access Rights', 'Access Control', 'IMPLEMENTED'),
('ISO27001', 'ISO 27001:2022', 'A.8.15', 'Logging', 'Monitoring', 'IMPLEMENTED');

-- =============================================================================
-- END OF FILE
-- =============================================================================

COMMIT;
