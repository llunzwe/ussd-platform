-- =============================================================================
-- Migration: V269__ledger_immutability_hardening
-- Description: Ledger immutability hardening and automated verification
-- Dependencies: V268
-- Generated: 2026-04-04 16:07:48 UTC
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- =============================================================================
-- USSD KERNEL CORE SCHEMA - IMMUTABILITY HARDENING
-- Enterprise-Grade Immutable Ledger System
-- =============================================================================
-- FILENAME:    000_ledger_immutability_hardening.sql
-- SCHEMA:      core
-- CATEGORY:    Security & Verification Hardening
-- DESCRIPTION: Post-deployment hardening for immutable ledger:
--              1. Governance-controlled security configuration
--              2. Automated daily ledger integrity verification
--              3. Real-time alerting hook for immutability violations
-- =============================================================================

/*
================================================================================
COMPLIANCE FRAMEWORK
================================================================================

ISO/IEC 27001:2022 (Information Security Management Systems)
├── A.10.1 Cryptographic controls - Automated verification
├── A.12.4 Logging and monitoring - Violation alerting
└── A.16.1 Management of information security incidents - Tamper response

ISO/IEC 27040:2024 (Storage Security)
├── Automated integrity verification
├── Real-time tamper detection alerting
└── Compensating control documentation

================================================================================
*/

-- =============================================================================
-- GOVERNANCE FUNCTION: Update ledger security configuration
-- DESCRIPTION: Centralized, audited control of immutability bypass settings
-- PRIORITY: CRITICAL
-- =============================================================================
CREATE OR REPLACE FUNCTION core.set_ledger_security_config(
    p_config_key TEXT,
    p_config_value TEXT,
    p_changed_by TEXT DEFAULT CURRENT_USER
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
DECLARE
    v_old_value TEXT;
BEGIN
    -- Only superusers may change security configuration
    IF NOT (CURRENT_USER = 'postgres' OR pg_has_role(CURRENT_USER, 'pg_execute_server_program', 'MEMBER')) THEN
        RAISE EXCEPTION 'INSUFFICIENT_PRIVILEGES: Only superusers may modify ledger security configuration'
            USING HINT = 'Contact database administrator for configuration changes.';
    END IF;
    
    -- Get old value for audit
    SELECT config_value INTO v_old_value
    FROM core.ledger_security_config
    WHERE config_key = p_config_key;
    
    -- Insert or update
    INSERT INTO core.ledger_security_config (config_key, config_value, updated_by, updated_at)
    VALUES (p_config_key, p_config_value, p_changed_by, NOW())
    ON CONFLICT (config_key)
    DO UPDATE SET
        config_value = EXCLUDED.config_value,
        updated_by = EXCLUDED.updated_by,
        updated_at = EXCLUDED.updated_at;
    
    -- Audit the configuration change
    INSERT INTO core.audit_trail (
        audit_category,
        audit_level,
        audit_event,
        audit_description,
        table_name,
        record_id,
        action,
        action_status,
        actor_name,
        old_data,
        new_data
    ) VALUES (
        'SECURITY',
        'WARNING',
        'SECURITY_CONFIG_CHANGED',
        jsonb_build_object(
            'config_key', p_config_key,
            'old_value', v_old_value,
            'new_value', p_config_value,
            'changed_by', p_changed_by
        )::TEXT,
        'ledger_security_config',
        p_config_key,
        'CONFIG_UPDATE',
        'SUCCESS',
        p_changed_by,
        jsonb_build_object('value', v_old_value),
        jsonb_build_object('value', p_config_value)
    );
    
    RAISE NOTICE 'Ledger security config updated: % = % (was %)', p_config_key, p_config_value, v_old_value;
END;
$$;

COMMENT ON FUNCTION core.set_ledger_security_config IS 
    'Governance function to update ledger security configuration with mandatory audit logging. Superuser-only.';

-- =============================================================================
-- AUTOMATED VERIFICATION FUNCTION
-- DESCRIPTION: Run full ledger verification and log results
-- PRIORITY: HIGH
-- =============================================================================
CREATE OR REPLACE FUNCTION core.run_ledger_integrity_verification(
    p_scope TEXT DEFAULT 'global'
)
RETURNS TABLE (
    verification_type TEXT,
    total_checked BIGINT,
    passed BIGINT,
    failed BIGINT,
    details JSONB
)
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
DECLARE
    v_result RECORD;
    v_any_failed BOOLEAN := FALSE;
BEGIN
    -- Log start
    INSERT INTO core.audit_trail (
        audit_event,
        audit_category,
        audit_description,
        audit_level,
        action,
        action_status
    ) VALUES (
        'AUTOMATED_LEDGER_VERIFICATION_STARTED',
        'SYSTEM',
        jsonb_build_object('scope', p_scope, 'initiated_at', NOW())::TEXT,
        'INFO',
        'VERIFY',
        'SUCCESS'
    );
    
    -- Run full ledger verification
    FOR v_result IN SELECT * FROM core.verify_full_ledger()
    LOOP
        verification_type := v_result.verification_type;
        total_checked := v_result.total_checked;
        passed := v_result.passed;
        failed := v_result.failed;
        details := v_result.details;
        
        IF v_result.failed > 0 THEN
            v_any_failed := TRUE;
        END IF;
        
        RETURN NEXT;
    END LOOP;
    
    -- Log completion
    INSERT INTO core.audit_trail (
        audit_event,
        audit_category,
        audit_description,
        audit_level,
        action,
        action_status
    ) VALUES (
        CASE WHEN v_any_failed THEN 'AUTOMATED_LEDGER_VERIFICATION_FAILED' ELSE 'AUTOMATED_LEDGER_VERIFICATION_SUCCESS' END,
        'SYSTEM',
        jsonb_build_object('scope', p_scope, 'completed_at', NOW(), 'any_failed', v_any_failed)::TEXT,
        CASE WHEN v_any_failed THEN 'CRITICAL' ELSE 'INFO' END,
        'VERIFY',
        CASE WHEN v_any_failed THEN 'FAILED' ELSE 'SUCCESS' END
    );
    
    -- If failures detected, raise a warning for monitoring/alerting systems
    IF v_any_failed THEN
        RAISE WARNING 'LEDGER_INTEGRITY_FAILURE: Automated verification detected failures. Check core.audit_trail for details.';
    END IF;
END;
$$;

COMMENT ON FUNCTION core.run_ledger_integrity_verification IS 
    'Runs core.verify_full_ledger() with comprehensive audit logging and alerting. Recommended schedule: daily.';

-- =============================================================================
-- ALERT FUNCTION: Immutability violation real-time alert
-- DESCRIPTION: Called by integrity_violations inserts to trigger alerts
-- PRIORITY: HIGH
-- =============================================================================
CREATE OR REPLACE FUNCTION core.integrity_violation_alert()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
BEGIN
    -- Raise WARNING for all immutability violations (captured by monitoring)
    RAISE WARNING 'IMMUTABILITY_VIOLATION_DETECTED: Operation=% Table=%.% Record=% User=% IsSuperuser=% Query=%',
        NEW.attempted_operation,
        NEW.table_schema,
        NEW.table_name,
        NEW.record_id,
        NEW.user_name,
        NEW.is_superuser,
        LEFT(NEW.query_text, 200);
    
    -- Critical alert for TRUNCATE attempts
    IF NEW.attempted_operation = 'TRUNCATE' THEN
        RAISE WARNING 'CRITICAL_SECURITY_EVENT: TRUNCATE attempted on immutable table %.% by user %. Immediate investigation required.',
            NEW.table_schema, NEW.table_name, NEW.user_name;
    END IF;
    
    RETURN NEW;
END;
$$;

COMMENT ON FUNCTION core.integrity_violation_alert() IS 
    'Trigger function to emit real-time warnings for immutability violations. Attach to core.integrity_violations.';

-- Apply the alert trigger
DROP TRIGGER IF EXISTS trg_integrity_violations_alert ON core.integrity_violations;
CREATE TRIGGER trg_integrity_violations_alert
    AFTER INSERT ON core.integrity_violations
    FOR EACH ROW
    EXECUTE FUNCTION core.integrity_violation_alert();

-- =============================================================================
-- SCHEDULE AUTOMATED VERIFICATION
-- DESCRIPTION: Register daily ledger verification via pg_cron if available
-- =============================================================================
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'pg_cron') THEN
        PERFORM cron.schedule(
            'daily-ledger-integrity-verification',
            '0 3 * * *',
            'SELECT * FROM core.run_ledger_integrity_verification();'
        );
        RAISE NOTICE 'Daily ledger integrity verification scheduled via pg_cron at 03:00 UTC';
    ELSE
        RAISE NOTICE 'pg_cron extension not available. Schedule core.run_ledger_integrity_verification() manually or via external scheduler (recommended: daily at 03:00 UTC).';
    END IF;
EXCEPTION WHEN OTHERS THEN
    RAISE NOTICE 'Could not schedule ledger integrity verification: %', SQLERRM;
END $$;

-- =============================================================================
-- ENTERPRISE HARDENING: Apply any missing immutability triggers
-- DESCRIPTION: Safety net to ensure all core tables are protected
-- =============================================================================
DO $$
DECLARE
    v_result RECORD;
BEGIN
    FOR v_result IN SELECT * FROM core.apply_all_immutability_triggers()
    LOOP
        IF v_result.apply_status = 'TRIGGERS APPLIED' THEN
            RAISE NOTICE 'Hardening: immutability triggers confirmed on %', v_result.target_table;
        ELSIF v_result.apply_status LIKE 'ERROR%' THEN
            RAISE WARNING 'Hardening: failed to apply immutability triggers on %: %', v_result.target_table, v_result.apply_status;
        END IF;
    END LOOP;
END $$;

-- =============================================================================
-- END OF MIGRATION
-- =============================================================================

COMMIT;
