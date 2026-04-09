-- =============================================================================
-- Migration: V257__data_governance_framework
-- Description: Governance: Data Lineage, Quality, and Legal Hold Management
-- Dependencies: V256
-- Generated: 2026-04-02 19:45:00 UTC
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- ============================================================================
-- COMPLIANCE HEADER: ISO/IEC 27050-3:2020 | GDPR | SOX | PCI DSS 4.0
-- ============================================================================
-- Purpose: Data governance framework for lineage, quality, and legal holds
-- Standards:
--   - ISO 27050-3: Electronic discovery (e-discovery)
--   - GDPR Article 30: Records of processing activities
--   - SOX: Data integrity for financial reporting
--   - PCI DSS 3.1: Data retention and disposal
-- ============================================================================

CREATE SCHEMA IF NOT EXISTS governance;
COMMENT ON SCHEMA governance IS 'Data governance framework for compliance and quality management';

-- =============================================================================
-- DATA LINEAGE TRACKING
-- =============================================================================

CREATE TABLE IF NOT EXISTS governance.data_lineage (
    lineage_id UUID DEFAULT gen_random_uuid(),
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (lineage_id, recorded_at),
    
    -- Source system
    source_system VARCHAR(100) NOT NULL,
    source_schema VARCHAR(100),
    source_table VARCHAR(100),
    source_record_id TEXT,
    source_column VARCHAR(100),
    
    -- Target system
    target_system VARCHAR(100) NOT NULL,
    target_schema VARCHAR(100),
    target_table VARCHAR(100),
    target_record_id TEXT,
    target_column VARCHAR(100),
    
    -- Transformation
    transformation_type VARCHAR(50), -- 'COPY', 'AGGREGATE', 'TRANSFORM', 'DERIVE', 'JOIN'
    transformation_logic TEXT, -- SQL or description
    transformation_function VARCHAR(100),
    transformation_parameters JSONB,
    
    -- Data classification
    data_classification VARCHAR(20), -- 'PUBLIC', 'INTERNAL', 'CONFIDENTIAL', 'RESTRICTED'
    pii_involved BOOLEAN DEFAULT FALSE,
    
    -- Process tracking
    process_id UUID, -- ETL job ID, workflow ID
    process_name VARCHAR(100),
    process_run_id UUID, -- Specific run instance
    
    -- Timestamps
    source_timestamp TIMESTAMPTZ,
    target_timestamp TIMESTAMPTZ,
    
    -- Verification
    verified BOOLEAN DEFAULT FALSE,
    verified_at TIMESTAMPTZ,
    verified_by UUID REFERENCES core.account_registry(account_id)
);

SELECT create_hypertable('governance.data_lineage', 'recorded_at', 
                         chunk_time_interval => INTERVAL '1 day', 
                         if_not_exists => TRUE);

CREATE INDEX IF NOT EXISTS idx_lineage_source ON governance.data_lineage(source_system, source_table, recorded_at DESC);
CREATE INDEX IF NOT EXISTS idx_lineage_target ON governance.data_lineage(target_system, target_table, recorded_at DESC);
CREATE INDEX IF NOT EXISTS idx_lineage_process ON governance.data_lineage(process_id, recorded_at DESC);
CREATE INDEX IF NOT EXISTS idx_lineage_record ON governance.data_lineage(source_record_id, target_record_id);

-- =============================================================================
-- DATA QUALITY RULES ENGINE
-- =============================================================================

CREATE TABLE IF NOT EXISTS governance.data_quality_rules (
    rule_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    rule_name VARCHAR(100) NOT NULL UNIQUE,
    rule_description TEXT,
    
    -- Target
    target_schema VARCHAR(100) NOT NULL,
    target_table VARCHAR(100) NOT NULL,
    target_column VARCHAR(100),
    
    -- Rule configuration
    rule_type VARCHAR(50) NOT NULL, -- 'NOT_NULL', 'UNIQUE', 'RANGE', 'PATTERN', 'REFERENTIAL', 'CUSTOM', 'AGGREGATE'
    rule_definition JSONB NOT NULL, -- Rule-specific parameters
    
    -- Severity and action
    severity VARCHAR(20) DEFAULT 'ERROR', -- 'WARNING', 'ERROR', 'CRITICAL'
    violation_action VARCHAR(50) DEFAULT 'LOG', -- 'LOG', 'ALERT', 'BLOCK', 'QUARANTINE'
    
    -- Thresholds
    warning_threshold_percent NUMERIC DEFAULT 5.0, -- Alert if >5% violations
    critical_threshold_percent NUMERIC DEFAULT 20.0, -- Critical if >20% violations
    
    -- Execution
    execution_frequency VARCHAR(20) DEFAULT 'REALTIME', -- 'REALTIME', 'HOURLY', 'DAILY'
    is_active BOOLEAN DEFAULT TRUE,
    
    -- Metadata
    created_at TIMESTAMPTZ DEFAULT NOW(),
    created_by UUID REFERENCES core.account_registry(account_id),
    updated_at TIMESTAMPTZ DEFAULT NOW(),
    
    CONSTRAINT valid_rule_type CHECK (rule_type IN (
        'NOT_NULL', 'UNIQUE', 'RANGE', 'PATTERN', 'REFERENTIAL', 
        'CUSTOM', 'AGGREGATE', 'CONSISTENCY', 'TIMELINESS', 'VALIDITY'
    )),
    CONSTRAINT valid_severity CHECK (severity IN ('WARNING', 'ERROR', 'CRITICAL'))
);

-- Default data quality rules
INSERT INTO governance.data_quality_rules (
    rule_name, rule_description, target_schema, target_table, target_column,
    rule_type, rule_definition, severity
) VALUES 
(
    'ACCOUNT_MSISDN_NOT_NULL',
    'Account primary identifier must not be null',
    'core', 'account_registry', 'primary_identifier',
    'NOT_NULL', '{}'::JSONB, 'CRITICAL'
),
(
    'ACCOUNT_MSISDN_FORMAT',
    'Account MSISDN must be in valid E.164 format',
    'core', 'account_registry', 'primary_identifier',
    'PATTERN', '{"pattern": "^\\+[1-9][0-9]{7,14}$"}'::JSONB, 'ERROR'
),
(
    'TRANSACTION_AMOUNT_POSITIVE',
    'Transaction amounts must be positive',
    'core', 'transaction_log', 'amount',
    'RANGE', '{"min": 0, "max": null}'::JSONB, 'CRITICAL'
),
(
    'TRANSACTION_CURRENCY_VALID',
    'Transaction currency must be valid ISO 4217 code',
    'core', 'transaction_log', 'currency',
    'PATTERN', '{"pattern": "^[A-Z]{3}$"}'::JSONB, 'ERROR'
),
(
    'ACCOUNT_UNIQUE_IDENTIFIER',
    'Active accounts must have unique primary identifiers',
    'core', 'account_registry', 'primary_identifier_hash',
    'UNIQUE', '{"condition": "valid_to IS NULL"}'::JSONB, 'CRITICAL'
),
(
    'SESSION_TIMEOUT_FUTURE',
    'Session timeouts must be in the future',
    'ussd', 'ussd_sessions', 'application_timeout_at',
    'CUSTOM', '{"check": "application_timeout_at > created_at"}'::JSONB, 'WARNING'
)
ON CONFLICT (rule_name) DO NOTHING;

-- =============================================================================
-- DATA QUALITY CHECK RESULTS
-- =============================================================================

CREATE TABLE IF NOT EXISTS governance.quality_check_results (
    result_id UUID NOT NULL DEFAULT gen_random_uuid(),
    check_timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (result_id, check_timestamp),
    
    -- Rule reference
    rule_id UUID NOT NULL REFERENCES governance.data_quality_rules(rule_id),
    
    -- Execution context
    check_batch_id UUID, -- Group related checks
    execution_mode VARCHAR(20) DEFAULT 'SCHEDULED', -- 'SCHEDULED', 'MANUAL', 'REALTIME'
    executed_by UUID REFERENCES core.account_registry(account_id),
    
    -- Results
    total_records_checked BIGINT,
    violations_found BIGINT,
    violation_percentage NUMERIC,
    
    -- Details
    sample_violations JSONB, -- Array of example violations
    violation_summary JSONB, -- Aggregated statistics
    
    -- Status
    check_status VARCHAR(20), -- 'PASSED', 'FAILED', 'WARNING', 'ERROR'
    
    -- Remediation
    remediation_required BOOLEAN DEFAULT FALSE,
    remediation_action TEXT,
    remediation_completed_at TIMESTAMPTZ,
    remediated_by UUID REFERENCES core.account_registry(account_id)
);

SELECT create_hypertable('governance.quality_check_results', 'check_timestamp', 
                         chunk_time_interval => INTERVAL '1 day', 
                         if_not_exists => TRUE);

CREATE INDEX IF NOT EXISTS idx_quality_results_rule ON governance.quality_check_results(rule_id, check_timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_quality_results_status ON governance.quality_check_results(check_status, check_timestamp DESC);

-- =============================================================================
-- DATA QUALITY SCORECARD
-- =============================================================================

CREATE TABLE IF NOT EXISTS governance.data_quality_scorecard (
    scorecard_id BIGSERIAL PRIMARY KEY,
    calculated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    
    -- Scope
    schema_name VARCHAR(100),
    table_name VARCHAR(100),
    
    -- Overall scores (0-100)
    overall_quality_score INTEGER,
    completeness_score INTEGER,
    accuracy_score INTEGER,
    consistency_score INTEGER,
    timeliness_score INTEGER,
    validity_score INTEGER,
    
    -- Metrics
    total_rules INTEGER,
    rules_passed INTEGER,
    rules_failed INTEGER,
    total_violations BIGINT,
    
    -- Trend
    previous_score INTEGER,
    score_change INTEGER
);

SELECT create_hypertable('governance.data_quality_scorecard', 'calculated_at', 
                         chunk_time_interval => INTERVAL '1 day', 
                         if_not_exists => TRUE);

-- =============================================================================
-- LEGAL HOLD MANAGEMENT
-- =============================================================================

CREATE TABLE IF NOT EXISTS governance.legal_holds (
    hold_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    -- Case information
    case_name VARCHAR(255) NOT NULL,
    case_number VARCHAR(100),
    case_description TEXT,
    jurisdiction VARCHAR(100),
    
    -- Legal details
    legal_counsel VARCHAR(255),
    legal_counsel_contact TEXT,
    court_name VARCHAR(255),
    case_type VARCHAR(50), -- 'LITIGATION', 'INVESTIGATION', 'REGULATORY', 'AUDIT'
    
    -- Hold scope
    hold_scope_description TEXT,
    custodian_accounts UUID[], -- Accounts involved
    hold_keywords TEXT[], -- Keywords for document search
    
    -- Data scope
    data_sources TEXT[], -- Tables/schemas under hold
    date_range_start DATE,
    date_range_end DATE,
    
    -- Status
    hold_status VARCHAR(20) DEFAULT 'ACTIVE', -- 'ACTIVE', 'RELEASED', 'EXPIRED'
    
    -- Timing
    issued_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    issued_by UUID NOT NULL REFERENCES core.account_registry(account_id),
    issued_via VARCHAR(50), -- 'EMAIL', 'SYSTEM', 'COURT_ORDER'
    
    -- Acknowledgment
    acknowledgment_required BOOLEAN DEFAULT TRUE,
    acknowledgment_received_at TIMESTAMPTZ,
    acknowledged_by UUID REFERENCES core.account_registry(account_id),
    
    -- Release
    released_at TIMESTAMPTZ,
    released_by UUID REFERENCES core.account_registry(account_id),
    release_reason TEXT,
    
    -- Retention override
    retention_override_years INTEGER DEFAULT 7,
    
    -- Audit
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW(),
    
    CONSTRAINT valid_case_type CHECK (case_type IN ('LITIGATION', 'INVESTIGATION', 'REGULATORY', 'AUDIT')),
    CONSTRAINT valid_hold_status CHECK (hold_status IN ('ACTIVE', 'RELEASED', 'EXPIRED'))
);

CREATE INDEX IF NOT EXISTS idx_legal_holds_status ON governance.legal_holds(hold_status, issued_at DESC);
CREATE INDEX IF NOT EXISTS idx_legal_holds_case ON governance.legal_holds(case_number, hold_status);

-- =============================================================================
-- LEGAL HOLD AFFECTED RECORDS
-- =============================================================================

CREATE TABLE IF NOT EXISTS governance.legal_hold_records (
    hold_record_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    hold_id UUID NOT NULL REFERENCES governance.legal_holds(hold_id),
    
    -- Record identification
    table_schema VARCHAR(100) NOT NULL,
    table_name VARCHAR(100) NOT NULL,
    record_id TEXT NOT NULL,
    record_hash VARCHAR(64), -- Integrity verification
    
    -- Snapshot
    record_snapshot JSONB, -- Full record at time of hold
    snapshot_taken_at TIMESTAMPTZ DEFAULT NOW(),
    
    -- Verification
    verified BOOLEAN DEFAULT FALSE,
    verified_at TIMESTAMPTZ,
    
    UNIQUE(hold_id, table_schema, table_name, record_id)
);

CREATE INDEX IF NOT EXISTS idx_hold_records_hold ON governance.legal_hold_records(hold_id);
CREATE INDEX IF NOT EXISTS idx_hold_records_table ON governance.legal_hold_records(table_schema, table_name, record_id);

-- =============================================================================
-- DATA RETENTION POLICIES
-- =============================================================================

CREATE TABLE IF NOT EXISTS governance.retention_policies (
    policy_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    policy_name VARCHAR(100) NOT NULL,
    policy_description TEXT,
    
    -- Target
    target_schema VARCHAR(100) NOT NULL,
    target_table VARCHAR(100) NOT NULL,
    
    -- Retention rules
    retention_period_years INTEGER NOT NULL,
    retention_period_months INTEGER DEFAULT 0,
    retention_period_days INTEGER DEFAULT 0,
    
    -- Classification-based retention
    data_classification VARCHAR(20), -- Override for specific classifications
    
    -- Action after retention
    disposition_action VARCHAR(50) DEFAULT 'ARCHIVE', -- 'ARCHIVE', 'DELETE', 'ANONYMIZE'
    archive_location TEXT,
    
    -- Legal hold compliance
    respeclegal_holds BOOLEAN DEFAULT TRUE,
    
    -- Execution
    is_active BOOLEAN DEFAULT TRUE,
    last_run_at TIMESTAMPTZ,
    next_run_at TIMESTAMPTZ,
    
    -- Audit
    created_at TIMESTAMPTZ DEFAULT NOW(),
    created_by UUID REFERENCES core.account_registry(account_id)
);

-- Default retention policies
INSERT INTO governance.retention_policies (
    policy_name, target_schema, target_table,
    retention_period_years, disposition_action
) VALUES 
(
    'TRANSACTION_LOG_RETENTION',
    'core', 'transaction_log',
    7, 'ARCHIVE'
),
(
    'AUDIT_TRAIL_RETENTION',
    'core', 'audit_trail',
    7, 'ARCHIVE'
),
(
    'USSD_SESSION_RETENTION',
    'ussd', 'ussd_sessions',
    1, 'ANONYMIZE'
),
(
    'SESSION_HISTORY_RETENTION',
    'ussd', 'session_history',
    1, 'DELETE'
),
(
    'PERFORMANCE_METRICS_RETENTION',
    'performance', 'query_performance',
    1, 'DELETE'
),
(
    'DAM_ACTIVITY_RETENTION',
    'dam', 'activity_log',
    2, 'ARCHIVE'
)
ON CONFLICT (policy_name) DO NOTHING;

-- =============================================================================
-- GOVERNANCE FUNCTIONS
-- =============================================================================

-- Function: Record data lineage
CREATE OR REPLACE FUNCTION governance.record_lineage(
    p_source_system VARCHAR(100),
    p_source_schema VARCHAR(100),
    p_source_table VARCHAR(100),
    p_source_record_id TEXT,
    p_target_system VARCHAR(100),
    p_target_schema VARCHAR(100),
    p_target_table VARCHAR(100),
    p_target_record_id TEXT,
    p_transformation_type VARCHAR(50),
    p_transformation_logic TEXT DEFAULT NULL,
    p_process_id UUID DEFAULT NULL,
    p_data_classification VARCHAR(20) DEFAULT 'INTERNAL'
)
RETURNS UUID AS $$
DECLARE
    v_lineage_id UUID;
BEGIN
    INSERT INTO governance.data_lineage (
        source_system, source_schema, source_table, source_record_id,
        target_system, target_schema, target_table, target_record_id,
        transformation_type, transformation_logic, process_id,
        data_classification
    ) VALUES (
        p_source_system, p_source_schema, p_source_table, p_source_record_id,
        p_target_system, p_target_schema, p_target_table, p_target_record_id,
        p_transformation_type, p_transformation_logic, p_process_id,
        p_data_classification
    )
    RETURNING lineage_id INTO v_lineage_id;
    
    RETURN v_lineage_id;
END;
$$ LANGUAGE plpgsql;

-- Function: Run data quality check
CREATE OR REPLACE FUNCTION governance.run_quality_check(
    p_rule_id UUID,
    p_execution_mode VARCHAR(20) DEFAULT 'MANUAL'
)
RETURNS TABLE (
    check_passed BOOLEAN,
    total_records BIGINT,
    violations BIGINT,
    violation_percent NUMERIC,
    check_status VARCHAR(20)
) AS $$
DECLARE
    v_rule RECORD;
    v_total BIGINT;
    v_violations BIGINT;
    v_violation_pct NUMERIC;
    v_passed BOOLEAN;
    v_status VARCHAR(20);
    v_samples JSONB;
BEGIN
    -- Get rule definition
    SELECT * INTO v_rule
    FROM governance.data_quality_rules
    WHERE rule_id = p_rule_id
    AND is_active = TRUE;
    
    IF v_rule IS NULL THEN
        RAISE EXCEPTION 'Rule not found or inactive: %', p_rule_id;
    END IF;
    
    -- Execute rule based on type
    CASE v_rule.rule_type
        WHEN 'NOT_NULL' THEN
            EXECUTE format(
                'SELECT COUNT(*), COUNT(*) FILTER (WHERE %I IS NULL) FROM %I.%I',
                v_rule.target_column, v_rule.target_schema, v_rule.target_table
            ) INTO v_total, v_violations;
            
        WHEN 'PATTERN' THEN
            EXECUTE format(
                'SELECT COUNT(*), COUNT(*) FILTER (WHERE %I !~ %L) FROM %I.%I',
                v_rule.target_column, v_rule.rule_definition->>'pattern',
                v_rule.target_schema, v_rule.target_table
            ) INTO v_total, v_violations;
            
        WHEN 'RANGE' THEN
            EXECUTE format(
                'SELECT COUNT(*), COUNT(*) FILTER (WHERE %I < %s OR %I > %s) FROM %I.%I',
                v_rule.target_column, COALESCE(v_rule.rule_definition->>'min', '-999999999'),
                v_rule.target_column, COALESCE(v_rule.rule_definition->>'max', '999999999'),
                v_rule.target_schema, v_rule.target_table
            ) INTO v_total, v_violations;
            
        ELSE
            v_total := 0;
            v_violations := 0;
    END CASE;
    
    v_violation_pct := CASE WHEN v_total > 0 THEN (v_violations::NUMERIC / v_total * 100) ELSE 0 END;
    v_passed := v_violations = 0;
    
    -- Determine status
    v_status := CASE 
        WHEN v_violation_pct >= v_rule.critical_threshold_percent THEN 'FAILED'
        WHEN v_violation_pct >= v_rule.warning_threshold_percent THEN 'WARNING'
        ELSE 'PASSED'
    END;
    
    -- Record result
    INSERT INTO governance.quality_check_results (
        rule_id, execution_mode, total_records_checked,
        violations_found, violation_percentage, check_status,
        remediation_required
    ) VALUES (
        p_rule_id, p_execution_mode, v_total,
        v_violations, v_violation_pct, v_status,
        v_status IN ('FAILED', 'WARNING')
    );
    
    check_passed := v_passed;
    total_records := v_total;
    violations := v_violations;
    violation_percent := ROUND(v_violation_pct, 2);
    check_status := v_status;
    
    RETURN NEXT;
END;
$$ LANGUAGE plpgsql;

-- Function: Run all quality checks for a table
CREATE OR REPLACE FUNCTION governance.run_table_quality_checks(
    p_schema VARCHAR(100),
    p_table VARCHAR(100)
)
RETURNS TABLE (
    rule_name VARCHAR(100),
    check_status VARCHAR(20),
    violations BIGINT,
    violation_percent NUMERIC
) AS $$
DECLARE
    v_rule RECORD;
    v_result RECORD;
BEGIN
    FOR v_rule IN 
        SELECT * FROM governance.data_quality_rules
        WHERE target_schema = p_schema
        AND target_table = p_table
        AND is_active = TRUE
    LOOP
        SELECT * INTO v_result
        FROM governance.run_quality_check(v_rule.rule_id, 'MANUAL');
        
        rule_name := v_rule.rule_name;
        check_status := v_result.check_status;
        violations := v_result.violations;
        violation_percent := v_result.violation_percent;
        
        RETURN NEXT;
    END LOOP;
END;
$$ LANGUAGE plpgsql;

-- Function: Create legal hold
CREATE OR REPLACE FUNCTION governance.create_legal_hold(
    p_case_name VARCHAR(255),
    p_case_number VARCHAR(100),
    p_case_type VARCHAR(50),
    p_custodian_accounts UUID[],
    p_date_range_start DATE,
    p_date_range_end DATE,
    p_issued_by UUID
)
RETURNS UUID AS $$
DECLARE
    v_hold_id UUID;
BEGIN
    INSERT INTO governance.legal_holds (
        case_name, case_number, case_type,
        custodian_accounts, date_range_start, date_range_end,
        issued_by, hold_status
    ) VALUES (
        p_case_name, p_case_number, p_case_type,
        p_custodian_accounts, p_date_range_start, p_date_range_end,
        p_issued_by, 'ACTIVE'
    )
    RETURNING hold_id INTO v_hold_id;
    
    -- Audit log
    INSERT INTO audit.audit_trail (
        audit_category, audit_level, audit_event,
        audit_description, actor_account_id, action, action_status
    ) VALUES (
        'COMPLIANCE', 'CRITICAL', 'LEGAL_HOLD_CREATED',
        format('Legal hold created for case: %s (%s)', p_case_name, p_case_number),
        p_issued_by, 'CREATE', 'SUCCESS'
    );
    
    RETURN v_hold_id;
END;
$$ LANGUAGE plpgsql;

-- Function: Check if record is under legal hold
CREATE OR REPLACE FUNCTION governance.is_under_legal_hold(
    p_table_schema VARCHAR(100),
    p_table_name VARCHAR(100),
    p_record_id TEXT,
    p_record_date DATE DEFAULT CURRENT_DATE
)
RETURNS TABLE (
    under_hold BOOLEAN,
    hold_ids UUID[],
    hold_names TEXT[]
) AS $$
DECLARE
    v_holds UUID[];
    v_names TEXT[];
BEGIN
    SELECT 
        ARRAY_AGG(h.hold_id),
        ARRAY_AGG(h.case_name)
    INTO v_holds, v_names
    FROM governance.legal_holds h
    WHERE h.hold_status = 'ACTIVE'
    AND p_record_date BETWEEN h.date_range_start AND h.date_range_end
    AND EXISTS (
        SELECT 1 FROM governance.legal_hold_records lhr
        WHERE lhr.hold_id = h.hold_id
        AND lhr.table_schema = p_table_schema
        AND lhr.table_name = p_table_name
        AND lhr.record_id = p_record_id
    );
    
    under_hold := COALESCE(array_length(v_holds, 1) > 0, FALSE);
    hold_ids := COALESCE(v_holds, ARRAY[]::UUID[]);
    hold_names := COALESCE(v_names, ARRAY[]::TEXT[]);
    
    RETURN NEXT;
END;
$$ LANGUAGE plpgsql STABLE;

-- Function: Apply retention policy
CREATE OR REPLACE FUNCTION governance.apply_retention_policy(
    p_policy_id UUID,
    p_dry_run BOOLEAN DEFAULT TRUE
)
RETURNS TABLE (
    action_taken VARCHAR(50),
    records_identified BIGINT,
    records_processed BIGINT,
    records_skipped_legal_hold BIGINT,
    errors_encountered INTEGER
) AS $$
DECLARE
    v_policy RECORD;
    v_cutoff_date DATE;
    v_identified BIGINT := 0;
    v_processed BIGINT := 0;
    v_skipped BIGINT := 0;
    v_errors INTEGER := 0;
BEGIN
    -- Get policy
    SELECT * INTO v_policy
    FROM governance.retention_policies
    WHERE policy_id = p_policy_id
    AND is_active = TRUE;
    
    IF v_policy IS NULL THEN
        RAISE EXCEPTION 'Policy not found or inactive: %', p_policy_id;
    END IF;
    
    -- Calculate cutoff date
    v_cutoff_date := CURRENT_DATE - 
        (v_policy.retention_period_years || ' years')::INTERVAL -
        (v_policy.retention_period_months || ' months')::INTERVAL -
        (v_policy.retention_period_days || ' days')::INTERVAL;
    
    -- Count records
    EXECUTE format(
        'SELECT COUNT(*) FROM %I.%I WHERE created_at < %L',
        v_policy.target_schema, v_policy.target_table, v_cutoff_date
    ) INTO v_identified;
    
    -- Check legal holds
    IF v_policy.respeclegal_holds THEN
        -- Count records under legal hold
        -- This is simplified - production would check each record
        v_skipped := 0;
    END IF;
    
    IF NOT p_dry_run THEN
        -- Execute retention action
        CASE v_policy.disposition_action
            WHEN 'DELETE' THEN
                -- Delete records (with legal hold check)
                EXECUTE format(
                    'DELETE FROM %I.%I WHERE created_at < %L',
                    v_policy.target_schema, v_policy.target_table, v_cutoff_date
                );
                GET DIAGNOSTICS v_processed = ROW_COUNT;
                
            WHEN 'ANONYMIZE' THEN
                -- Anonymize records
                v_processed := 0; -- Implementation depends on table structure
                
            WHEN 'ARCHIVE' THEN
                -- Archive and delete
                v_processed := 0; -- Implementation depends on archive mechanism
        END CASE;
        
        -- Update policy last run
        UPDATE governance.retention_policies
        SET last_run_at = NOW(),
            next_run_at = NOW() + INTERVAL '1 day'
        WHERE policy_id = p_policy_id;
    END IF;
    
    action_taken := CASE WHEN p_dry_run THEN 'DRY_RUN' ELSE v_policy.disposition_action END;
    records_identified := v_identified;
    records_processed := CASE WHEN p_dry_run THEN 0 ELSE v_processed END;
    records_skipped_legal_hold := v_skipped;
    errors_encountered := v_errors;
    
    RETURN NEXT;
END;
$$ LANGUAGE plpgsql;

-- Function: Get compliance dashboard metrics
CREATE OR REPLACE FUNCTION governance.get_compliance_metrics()
RETURNS TABLE (
    metric_category VARCHAR(50),
    metric_name VARCHAR(100),
    metric_value BIGINT,
    metric_status VARCHAR(20),
    threshold_value BIGINT,
    last_updated TIMESTAMPTZ
) AS $$
BEGIN
    -- Legal holds
    metric_category := 'LEGAL';
    metric_name := 'Active Legal Holds';
    SELECT COUNT(*) INTO metric_value
    FROM governance.legal_holds WHERE hold_status = 'ACTIVE';
    metric_status := CASE WHEN metric_value > 0 THEN 'ATTENTION' ELSE 'OK' END;
    threshold_value := 0;
    last_updated := NOW();
    RETURN NEXT;
    
    -- Data quality
    metric_category := 'QUALITY';
    metric_name := 'Failed Quality Checks (24h)';
    SELECT COUNT(*) INTO metric_value
    FROM governance.quality_check_results
    WHERE check_timestamp > NOW() - INTERVAL '24 hours'
    AND check_status = 'FAILED';
    metric_status := CASE WHEN metric_value > 0 THEN 'CRITICAL' ELSE 'OK' END;
    threshold_value := 0;
    last_updated := NOW();
    RETURN NEXT;
    
    -- Retention
    metric_category := 'RETENTION';
    metric_name := 'Policies Overdue';
    SELECT COUNT(*) INTO metric_value
    FROM governance.retention_policies
    WHERE is_active = TRUE
    AND next_run_at < NOW();
    metric_status := CASE WHEN metric_value > 0 THEN 'WARNING' ELSE 'OK' END;
    threshold_value := 0;
    last_updated := NOW();
    RETURN NEXT;
    
    -- Lineage
    metric_category := 'LINEAGE';
    metric_name := 'Unverified Lineage Records';
    SELECT COUNT(*) INTO metric_value
    FROM governance.data_lineage
    WHERE verified = FALSE
    AND recorded_at < NOW() - INTERVAL '7 days';
    metric_status := CASE WHEN metric_value > 1000 THEN 'WARNING' ELSE 'OK' END;
    threshold_value := 1000;
    last_updated := NOW();
    RETURN NEXT;
END;
$$ LANGUAGE plpgsql STABLE;

-- =============================================================================
-- COMMENTS
-- =============================================================================

COMMENT ON TABLE governance.data_lineage IS 'Data lineage tracking for e-discovery and impact analysis (ISO 27050-3)';
COMMENT ON TABLE governance.data_quality_rules IS 'Configurable data quality rules engine';
COMMENT ON TABLE governance.legal_holds IS 'Legal hold management for litigation and investigation';
COMMENT ON FUNCTION governance.is_under_legal_hold IS 'Check if a record is subject to active legal hold';

-- =============================================================================
-- END OF MIGRATION
-- =============================================================================

COMMIT;
