-- =============================================================================
-- V259: Testing Framework
-- =============================================================================
-- Purpose: Creates the testing schema and tables for chaos engineering,
--          integrity testing, and test data management
-- =============================================================================

SET statement_timeout = 0;
SET client_encoding = 'UTF8';

-- CRITICAL FIX: Add transaction boundary
BEGIN;

-- Create testing schema
CREATE SCHEMA IF NOT EXISTS testing;
COMMENT ON SCHEMA testing IS 'Testing framework for chaos engineering and integrity testing';

-- =============================================================================
-- CHAOS ENGINEERING TABLES
-- =============================================================================

-- chaos_experiments: Defines chaos engineering experiments
CREATE TABLE testing.chaos_experiments (
    experiment_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    experiment_name VARCHAR(200) NOT NULL,
    experiment_description TEXT,
    experiment_type VARCHAR(50) NOT NULL CHECK (experiment_type IN (
        'NETWORK_LATENCY', 'NETWORK_PARTITION', 'CPU_STRESS', 'MEMORY_STRESS',
        'DISK_STRESS', 'IO_STRESS', 'DB_CONNECTION_FAILURE', 'DB_SLOW_QUERIES',
        'SERVICE_KILL', 'SERVICE_RESTART', 'CLOCK_SKEW', 'TIME_JUMP'
    )),
    target_component VARCHAR(100) NOT NULL,
    target_node_id UUID,
    experiment_parameters JSONB NOT NULL DEFAULT '{}',
    is_scheduled BOOLEAN NOT NULL DEFAULT false,
    schedule_cron TEXT,
    auto_rollback BOOLEAN NOT NULL DEFAULT true,
    max_duration_seconds INTEGER NOT NULL DEFAULT 300 CHECK (max_duration_seconds > 0),
    abort_on_critical_alert BOOLEAN NOT NULL DEFAULT true,
    experiment_status VARCHAR(50) NOT NULL DEFAULT 'DRAFT' CHECK (experiment_status IN (
        'DRAFT', 'PENDING_REVIEW', 'APPROVED', 'SCHEDULED', 'RUNNING',
        'PAUSED', 'COMPLETED', 'ABORTED', 'FAILED', 'CANCELLED'
    )),
    approved_by UUID,
    approved_at TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    created_by UUID,
    ledger_hash VARCHAR(64),
    record_hash VARCHAR(64) GENERATED ALWAYS AS (
        encode(digest(
            experiment_id::text || experiment_name || experiment_type || 
            target_component || COALESCE(experiment_parameters::text, ''),
            'sha256'
        ), 'hex')
    ) STORED,
    CONSTRAINT chk_scheduled_requires_cron 
        CHECK (NOT is_scheduled OR schedule_cron IS NOT NULL),
    CONSTRAINT chk_approved_requires_approver 
        CHECK (experiment_status NOT IN ('APPROVED', 'SCHEDULED', 'RUNNING') OR 
               (approved_by IS NOT NULL AND approved_at IS NOT NULL))
);

COMMENT ON TABLE testing.chaos_experiments IS 'Chaos engineering experiment definitions';

-- chaos_experiment_runs: Records of chaos experiment executions
CREATE TABLE testing.chaos_experiment_runs (
    run_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    experiment_id UUID NOT NULL REFERENCES testing.chaos_experiments(experiment_id),
    run_started_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    run_completed_at TIMESTAMP WITH TIME ZONE,
    run_duration_seconds INTEGER,
    run_status VARCHAR(50) NOT NULL DEFAULT 'STARTING' CHECK (run_status IN (
        'STARTING', 'STEADY_STATE_CHECK', 'INJECTING_FAILURE', 'MONITORING',
        'ROLLING_BACK', 'COMPLETED', 'ABORTED', 'FAILED'
    )),
    abort_reason TEXT,
    hypothesis_validated BOOLEAN,
    steady_state_validated BOOLEAN,
    failure_injected BOOLEAN DEFAULT false,
    system_recovered BOOLEAN,
    recovery_time_seconds INTEGER,
    observations JSONB DEFAULT '{}',
    metrics_before JSONB DEFAULT '{}',
    metrics_during JSONB DEFAULT '{}',
    metrics_after JSONB DEFAULT '{}',
    lessons_learned TEXT,
    improvements_identified TEXT[],
    executed_by UUID,
    record_hash VARCHAR(64) GENERATED ALWAYS AS (
        encode(digest(
            run_id::text || experiment_id::text || run_started_at::text || run_status,
            'sha256'
        ), 'hex')
    ) STORED
);

COMMENT ON TABLE testing.chaos_experiment_runs IS 'Execution records of chaos experiments';

-- =============================================================================
-- INTEGRITY TESTING TABLES
-- =============================================================================

-- integrity_test_suites: Defines test suites for data integrity verification
CREATE TABLE testing.integrity_test_suites (
    suite_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    suite_name VARCHAR(200) NOT NULL,
    suite_description TEXT,
    test_scope VARCHAR(50) NOT NULL CHECK (test_scope IN (
        'FULL_LEDGER', 'CORE_TRANSACTIONS', 'ACCOUNTS', 'AUDIT_TRAIL',
        'HASH_CHAINS', 'IMMUTABILITY', 'RLS_POLICIES', 'PERFORMANCE'
    )),
    included_tests TEXT[] NOT NULL DEFAULT '{}',
    is_scheduled BOOLEAN NOT NULL DEFAULT false,
    schedule_cron TEXT,
    parallel_execution BOOLEAN NOT NULL DEFAULT true,
    max_parallel_tests INTEGER NOT NULL DEFAULT 4 CHECK (max_parallel_tests BETWEEN 1 AND 20),
    timeout_seconds INTEGER NOT NULL DEFAULT 3600 CHECK (timeout_seconds > 0),
    is_active BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_run_at TIMESTAMP WITH TIME ZONE,
    alert_on_failure BOOLEAN NOT NULL DEFAULT true,
    alert_recipients TEXT[] DEFAULT '{}',
    record_hash VARCHAR(64) GENERATED ALWAYS AS (
        encode(digest(
            suite_id::text || suite_name || test_scope || array_to_string(included_tests, ','),
            'sha256'
        ), 'hex')
    ) STORED,
    CONSTRAINT chk_suite_scheduled_requires_cron 
        CHECK (NOT is_scheduled OR schedule_cron IS NOT NULL)
);

COMMENT ON TABLE testing.integrity_test_suites IS 'Test suites for data integrity verification';

-- integrity_test_results: Results of integrity test executions
CREATE TABLE testing.integrity_test_results (
    result_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    suite_id UUID NOT NULL REFERENCES testing.integrity_test_suites(suite_id),
    test_name VARCHAR(200) NOT NULL,
    test_description TEXT,
    execution_started_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    execution_completed_at TIMESTAMP WITH TIME ZONE,
    execution_duration_ms INTEGER,
    test_status VARCHAR(50) NOT NULL DEFAULT 'PENDING' CHECK (test_status IN (
        'PENDING', 'RUNNING', 'PASSED', 'FAILED', 'ERROR', 'TIMEOUT', 'SKIPPED'
    )),
    test_passed BOOLEAN,
    records_checked BIGINT DEFAULT 0,
    violations_found BIGINT DEFAULT 0,
    violation_details JSONB DEFAULT '{}',
    error_message TEXT,
    error_stack_trace TEXT,
    remediation_required BOOLEAN DEFAULT false,
    remediation_action TEXT,
    remediation_status VARCHAR(50) CHECK (remediation_status IN (
        'NOT_REQUIRED', 'PENDING', 'IN_PROGRESS', 'COMPLETED', 'FAILED'
    )),
    remediated_at TIMESTAMP WITH TIME ZONE,
    remediated_by UUID,
    sample_violations JSONB DEFAULT '{}',
    record_hash VARCHAR(64) GENERATED ALWAYS AS (
        encode(digest(
            result_id::text || suite_id::text || test_name || execution_started_at::text || test_status,
            'sha256'
        ), 'hex')
    ) STORED
);

COMMENT ON TABLE testing.integrity_test_results IS 'Results of integrity test executions';

-- =============================================================================
-- TEST DATA MANAGEMENT
-- =============================================================================

-- test_data_sets: Manages test data sets for various testing scenarios
CREATE TABLE testing.test_data_sets (
    dataset_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    dataset_name VARCHAR(200) NOT NULL,
    dataset_description TEXT,
    data_type VARCHAR(50) NOT NULL CHECK (data_type IN (
        'ACCOUNT_DATA', 'TRANSACTION_DATA', 'AUDIT_DATA', 'CONFIG_DATA',
        'PERFORMANCE_DATA', 'SECURITY_DATA', 'ANONYMIZED_PRODUCTION'
    )),
    record_count INTEGER NOT NULL DEFAULT 0 CHECK (record_count >= 0),
    data_size_bytes BIGINT NOT NULL DEFAULT 0,
    includes_pii BOOLEAN NOT NULL DEFAULT false,
    includes_sensitive BOOLEAN NOT NULL DEFAULT false,
    is_anonymized BOOLEAN NOT NULL DEFAULT false,
    storage_location TEXT,
    creation_method VARCHAR(50) NOT NULL CHECK (creation_method IN (
        'GENERATED', 'ANONYMIZED', 'SUBSET', 'SYNTHETIC', 'IMPORTED'
    )),
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP WITH TIME ZONE,
    is_active BOOLEAN NOT NULL DEFAULT true,
    record_hash VARCHAR(64) GENERATED ALWAYS AS (
        encode(digest(
            dataset_id::text || dataset_name || data_type || creation_method,
            'sha256'
        ), 'hex')
    ) STORED,
    CONSTRAINT chk_anonymized_if_pii 
        CHECK (NOT includes_pii OR is_anonymized),
    CONSTRAINT chk_expires_after_created 
        CHECK (expires_at IS NULL OR expires_at > created_at)
);

COMMENT ON TABLE testing.test_data_sets IS 'Test data sets for various testing scenarios';

-- =============================================================================
-- INDEXES
-- =============================================================================

-- Chaos experiments indexes
CREATE INDEX idx_chaos_experiments_status ON testing.chaos_experiments(experiment_status);
CREATE INDEX idx_chaos_experiments_type ON testing.chaos_experiments(experiment_type);
CREATE INDEX idx_chaos_experiments_target ON testing.chaos_experiments(target_component);
CREATE INDEX idx_chaos_experiments_scheduled ON testing.chaos_experiments(is_scheduled) WHERE is_scheduled = true;

-- Chaos experiment runs indexes
CREATE INDEX idx_chaos_runs_experiment ON testing.chaos_experiment_runs(experiment_id);
CREATE INDEX idx_chaos_runs_status ON testing.chaos_experiment_runs(run_status);
CREATE INDEX idx_chaos_runs_started ON testing.chaos_experiment_runs(run_started_at);

-- Integrity test suites indexes
CREATE INDEX idx_integrity_suites_scope ON testing.integrity_test_suites(test_scope);
CREATE INDEX idx_integrity_suites_active ON testing.integrity_test_suites(is_active) WHERE is_active = true;
CREATE INDEX idx_integrity_suites_scheduled ON testing.integrity_test_suites(is_scheduled) WHERE is_scheduled = true;

-- Integrity test results indexes
CREATE INDEX idx_integrity_results_suite ON testing.integrity_test_results(suite_id);
CREATE INDEX idx_integrity_results_status ON testing.integrity_test_results(test_status);
CREATE INDEX idx_integrity_results_started ON testing.integrity_test_results(execution_started_at);
CREATE INDEX idx_integrity_results_passed ON testing.integrity_test_results(test_passed);

-- Test data sets indexes
CREATE INDEX idx_test_datasets_type ON testing.test_data_sets(data_type);
CREATE INDEX idx_test_datasets_active ON testing.test_data_sets(is_active) WHERE is_active = true;
CREATE INDEX idx_test_datasets_expires ON testing.test_data_sets(expires_at);

-- =============================================================================
-- TRIGGERS
-- =============================================================================

-- Trigger to update run duration on completion
CREATE OR REPLACE FUNCTION testing.update_chaos_run_duration()
RETURNS TRIGGER AS $$
BEGIN
    IF NEW.run_completed_at IS NOT NULL AND NEW.run_started_at IS NOT NULL THEN
        NEW.run_duration_seconds := EXTRACT(EPOCH FROM (NEW.run_completed_at - NEW.run_started_at))::INTEGER;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trigger_update_chaos_run_duration
    BEFORE UPDATE ON testing.chaos_experiment_runs
    FOR EACH ROW
    EXECUTE FUNCTION testing.update_chaos_run_duration();

-- Trigger to calculate test execution duration
CREATE OR REPLACE FUNCTION testing.update_test_duration()
RETURNS TRIGGER AS $$
BEGIN
    IF NEW.execution_completed_at IS NOT NULL AND NEW.execution_started_at IS NOT NULL THEN
        NEW.execution_duration_ms := EXTRACT(EPOCH FROM (NEW.execution_completed_at - NEW.execution_started_at))::INTEGER * 1000;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trigger_update_test_duration
    BEFORE UPDATE ON testing.integrity_test_results
    FOR EACH ROW
    EXECUTE FUNCTION testing.update_test_duration();

-- Trigger to update last_run_at on integrity suites
CREATE OR REPLACE FUNCTION testing.update_suite_last_run()
RETURNS TRIGGER AS $$
BEGIN
    IF NEW.test_status IN ('PASSED', 'FAILED', 'ERROR', 'TIMEOUT') THEN
        UPDATE testing.integrity_test_suites 
        SET last_run_at = CURRENT_TIMESTAMP
        WHERE suite_id = NEW.suite_id;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trigger_update_suite_last_run
    AFTER INSERT OR UPDATE ON testing.integrity_test_results
    FOR EACH ROW
    EXECUTE FUNCTION testing.update_suite_last_run();

-- =============================================================================
-- AUDIT TRIGGER
-- =============================================================================

-- Audit logging for chaos experiments
CREATE OR REPLACE FUNCTION testing.audit_chaos_experiment_changes()
RETURNS TRIGGER AS $$
DECLARE
    v_old_data JSONB;
    v_new_data JSONB;
BEGIN
    IF (TG_OP = 'UPDATE') THEN
        v_old_data := to_jsonb(OLD);
        v_new_data := to_jsonb(NEW);
        -- Log to audit trail if critical fields changed
        IF v_old_data->>'experiment_status' IS DISTINCT FROM v_new_data->>'experiment_status' THEN
            PERFORM core.log_audit_event(
                'CHAOS_EXPERIMENT_STATUS_CHANGE',
                'testing.chaos_experiments',
                NEW.experiment_id::text,
                jsonb_build_object(
                    'old_status', v_old_data->>'experiment_status',
                    'new_status', v_new_data->>'experiment_status'
                )
            );
        END IF;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trigger_audit_chaos_experiments
    AFTER UPDATE ON testing.chaos_experiments
    FOR EACH ROW
    EXECUTE FUNCTION testing.audit_chaos_experiment_changes();

-- =============================================================================
-- SEED DATA
-- =============================================================================

-- Create default integrity test suite
INSERT INTO testing.integrity_test_suites (
    suite_name,
    suite_description,
    test_scope,
    included_tests,
    is_scheduled,
    schedule_cron,
    is_active
) VALUES (
    'Daily Ledger Integrity Check',
    'Comprehensive daily verification of ledger immutability, hash chains, and data consistency',
    'FULL_LEDGER',
    ARRAY[
        'hash_chain_verification',
        'account_balance_consistency',
        'audit_trail_completeness',
        'rls_policy_compliance',
        'transaction_immutability'
    ],
    true,
    '0 2 * * *',  -- Daily at 2 AM
    true
) ON CONFLICT DO NOTHING;

COMMENT ON TABLE testing.chaos_experiments IS 'Chaos engineering experiments for resilience testing';
COMMENT ON TABLE testing.chaos_experiment_runs IS 'Execution records of chaos engineering experiments';
COMMENT ON TABLE testing.integrity_test_suites IS 'Test suites for automated integrity verification';
COMMENT ON TABLE testing.integrity_test_results IS 'Results of integrity test executions';
COMMENT ON TABLE testing.test_data_sets IS 'Managed test data sets for various testing scenarios';

-- =============================================================================
-- PERMISSIONS
-- =============================================================================

GRANT USAGE ON SCHEMA testing TO ledger_app;
GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA testing TO ledger_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA testing TO ledger_app;

-- =============================================================================
-- COMPLETION
-- =============================================================================

-- CRITICAL FIX: Commit transaction
COMMIT;

SELECT 'Testing framework initialized successfully' as status;
