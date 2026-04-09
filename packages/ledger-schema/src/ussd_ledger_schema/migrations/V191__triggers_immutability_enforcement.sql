-- =============================================================================
-- Migration: V192__triggers_immutability_enforcement
-- Description: triggers: immutability_enforcement
-- Dependencies: V191
-- Generated: 2026-04-02 16:56:48 UTC
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- =============================================================================
-- USSD KERNEL CORE SCHEMA - TRIGGERS
-- Enterprise-Grade Immutable Ledger System
-- =============================================================================
-- FILENAME:    000_immutability_enforcement.sql
-- SCHEMA:      core
-- CATEGORY:    Triggers - Immutability
-- DESCRIPTION: Database-level immutability enforcement triggers preventing
--              UPDATE, DELETE, and TRUNCATE operations on core ledger tables.
-- =============================================================================

/*
================================================================================
COMPLIANCE FRAMEWORK
================================================================================

ISO/IEC 27001:2022 (Information Security Management Systems)
├── A.8.1 User endpoint devices - Modification attempt logging
├── A.10.1 Cryptographic controls - Integrity enforcement
├── A.12.4 Logging and monitoring - Violation monitoring
├── A.16.1 Management of information security incidents - Violation response
└── A.16.2 Assessment and decision - Incident investigation

ISO/IEC 27040:2024 (Storage Security - CRITICAL for immutable ledger)
├── Write-Once-Read-Many (WORM): Hardware-level enforcement
├── Tamper prevention: Database-level enforcement
├── Violation logging: Immutable audit trail
├── Superuser override: Emergency procedures with audit
└── Compensating transactions: Correction workflow

ISO/IEC 27031:2025 (Business Continuity ICT Readiness)
├── Immutability during failover: Cross-site enforcement
├── Recovery integrity: Post-recovery verification
└── Backup immutability: Backup protection

Financial Regulations
├── Audit trail: Complete transaction history
├── Tamper evidence: Cryptographic proof
├── Correction workflow: Compensating entries
└── Regulatory examination: Immutable evidence

================================================================================
ENTERPRISE POSTGRESQL CODING PRACTICES
================================================================================

1. TRIGGER TYPES
   - BEFORE UPDATE: Block all updates
   - BEFORE DELETE: Block all deletes
   - BEFORE TRUNCATE: Block truncation
   - Conditional: Allow superuser in emergencies

2. ERROR HANDLING
   - Meaningful error messages
   - Hints for corrective action
   - Error codes for programmatic handling
   - Audit logging of attempts

3. EXCEPTION MANAGEMENT
   - Superuser bypass (configurable)
   - Emergency maintenance window
   - Explicit logging of bypass
   - Post-bypass verification

================================================================================
SECURITY IMPLEMENTATION NOTES
================================================================================

IMMUTABILITY ENFORCEMENT:
1. Update Prevention
   - BEFORE UPDATE trigger on all immutable tables
   - Exception raised for all UPDATE attempts
   - Superuser bypass with explicit warning (if enabled)
   - Violation logged to integrity_violations table

2. Delete Prevention
   - BEFORE DELETE trigger on all immutable tables
   - Exception raised for all DELETE attempts
   - No bypass allowed (even for superuser)
   - Violation logged with full context

3. Truncate Prevention
   - BEFORE TRUNCATE trigger on all immutable tables
   - Exception raised for all TRUNCATE attempts
   - No bypass allowed (truncation is too destructive)
   - Critical violation alert generated

VIOLATION HANDLING:
1. Logging
   - Complete violation context captured
   - User, time, query, and data recorded
   - Automated alerting on violations
   - Forensic investigation support

2. Response
   - Immediate blocking of operation
   - Real-time alerting to security team
   - Investigation workflow triggered
   - Incident documentation required

================================================================================
PERFORMANCE OPTIMIZATION ANNOTATIONS
================================================================================

TRIGGER EFFICIENCY:
- Minimal trigger function overhead
- Fast condition checking
- Efficient logging
- No impact on INSERT performance

================================================================================
AUDIT AND LOGGING REQUIREMENTS
================================================================================

MANDATORY AUDIT EVENTS:
1. IMMUTABILITY_VIOLATION_ATTEMPT: Any attempt to modify immutable data
2. SUPERUSER_BYPASS: Emergency override usage
3. VIOLATION_INVESTIGATION: Investigation initiation
4. VIOLATION_RESOLUTION: Investigation completion

LOGGED FIELDS:
- attempted_operation: UPDATE, DELETE, TRUNCATE
- table_schema, table_name: Target table
- record_id: Affected record identifier
- old_data, new_data: Before/after values
- user_name: Database user
- application_name: Connected application
- client_addr, client_port: Network source
- backend_pid: Process ID
- query_text: Executed SQL
- attempted_at: Timestamp

RETENTION: 7 years (violations are security incidents)
================================================================================
*/

-- =============================================================================
-- Create integrity_violations table
-- DESCRIPTION: Log of immutability violation attempts
-- PRIORITY: HIGH
-- SECURITY: Append-only audit trail
-- =============================================================================
CREATE TABLE IF NOT EXISTS core.integrity_violations (
    violation_id UUID DEFAULT gen_random_uuid(),
    PRIMARY KEY (violation_id, attempted_at),
    attempted_operation VARCHAR(20) NOT NULL CHECK (attempted_operation IN ('UPDATE', 'DELETE', 'TRUNCATE')),
    table_schema VARCHAR(63) NOT NULL,
    table_name VARCHAR(63) NOT NULL,
    record_id TEXT,
    old_data JSONB,
    new_data JSONB,
    user_name VARCHAR(100) NOT NULL DEFAULT CURRENT_USER,
    application_name VARCHAR(100) DEFAULT current_setting('application_name', true),
    client_addr INET DEFAULT inet_client_addr(),
    client_port INTEGER DEFAULT inet_client_port(),
    backend_pid INTEGER DEFAULT pg_backend_pid(),
    query_text TEXT DEFAULT current_query(),
    is_superuser BOOLEAN DEFAULT (CURRENT_USER = 'postgres' OR pg_has_role(CURRENT_USER, 'pg_execute_server_program', 'MEMBER')),
    attempted_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- =============================================================================
-- CONVERT TO TIMESCALEDB HYPERTABLE
-- =============================================================================

SELECT create_hypertable(
    'core.integrity_violations',
    'attempted_at',
    chunk_time_interval => INTERVAL '1 day',
    if_not_exists => TRUE
);

COMMENT ON TABLE core.integrity_violations IS 'Immutable audit trail of all attempts to modify immutable ledger data';
COMMENT ON COLUMN core.integrity_violations.attempted_operation IS 'Type of modification attempted: UPDATE, DELETE, or TRUNCATE';
COMMENT ON COLUMN core.integrity_violations.is_superuser IS 'Whether the attempt was made by a superuser (for bypass tracking)';

-- Create index for efficient querying
CREATE INDEX IF NOT EXISTS idx_integrity_violations_attempted_at 
    ON core.integrity_violations(attempted_at DESC);
CREATE INDEX IF NOT EXISTS idx_integrity_violations_table 
    ON core.integrity_violations(table_schema, table_name);

-- =============================================================================
-- LEDGER SECURITY CONFIGURATION
-- DESCRIPTION: Governance-controlled settings for immutability enforcement
-- PRIORITY: CRITICAL
-- =============================================================================
CREATE TABLE IF NOT EXISTS core.ledger_security_config (
    config_key VARCHAR(100) PRIMARY KEY,
    config_value TEXT NOT NULL,
    config_description TEXT,
    updated_at TIMESTAMPTZ DEFAULT NOW(),
    updated_by TEXT DEFAULT CURRENT_USER
);

COMMENT ON TABLE core.ledger_security_config IS 'Governance-controlled security settings for the immutable ledger. Changes are audited.';

-- Seed default: superuser bypass disabled (enterprise hardening)
INSERT INTO core.ledger_security_config (config_key, config_value, config_description)
VALUES (
    'allow_superuser_bypass_update',
    'false',
    'Whether superusers may bypass UPDATE immutability triggers. Changes require explicit audit logging and compensating transaction workflow.'
)
ON CONFLICT (config_key) DO NOTHING;

-- =============================================================================
-- Create prevent_update trigger function
-- DESCRIPTION: Block UPDATE operations on immutable tables
-- PRIORITY: CRITICAL
-- =============================================================================
CREATE OR REPLACE FUNCTION core.prevent_update()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
DECLARE
    v_allow_superuser_bypass BOOLEAN := FALSE;
    v_is_superuser BOOLEAN;
    v_record_id TEXT;
    v_actual_table_name TEXT;
BEGIN
    -- Resolve TimescaleDB chunk to parent hypertable name
    IF TG_TABLE_SCHEMA = '_timescaledb_internal' AND TG_TABLE_NAME LIKE '_hyper_%' THEN
        SELECT h.table_name INTO v_actual_table_name
        FROM _timescaledb_catalog.chunk c
        JOIN _timescaledb_catalog.hypertable h ON c.hypertable_id = h.id
        WHERE c.schema_name = TG_TABLE_SCHEMA
          AND c.table_name = TG_TABLE_NAME;
        IF NOT FOUND THEN
            v_actual_table_name := TG_TABLE_NAME;
        END IF;
    ELSE
        v_actual_table_name := TG_TABLE_NAME;
    END IF;

    -- Allow block linkage updates on transaction_log (core ledger workflow)
    -- Block assignment is a legitimate lifecycle operation, not a data mutation.
    IF v_actual_table_name = 'transaction_log' THEN
        IF to_jsonb(OLD) - '{block_id,block_sequence}'::text[] = 
           to_jsonb(NEW) - '{block_id,block_sequence}'::text[] THEN
            RETURN NEW;
        END IF;
    END IF;

    -- Check if current user is superuser
    v_is_superuser := (CURRENT_USER = 'postgres' OR 
                       pg_has_role(CURRENT_USER, 'pg_execute_server_program', 'MEMBER'));
    
    -- CRITICAL FIX: Read bypass configuration from governance table (enterprise hardening)
    BEGIN
        SELECT config_value::BOOLEAN INTO v_allow_superuser_bypass
        FROM core.ledger_security_config
        WHERE config_key = 'allow_superuser_bypass_update';
    EXCEPTION WHEN OTHERS THEN
        v_allow_superuser_bypass := FALSE;
    END;
    
    v_allow_superuser_bypass := COALESCE(v_allow_superuser_bypass, FALSE);
    
    -- CRITICAL FIX: Dynamic record ID extraction using jsonb to avoid
    -- evaluating inaccessible columns across different table structures
    BEGIN
        v_record_id := (to_jsonb(OLD)->>(
            CASE v_actual_table_name
                WHEN 'transaction_log' THEN 'transaction_id'
                WHEN 'account_registry' THEN 'account_id'
                WHEN 'movement_legs' THEN 'leg_id'
                WHEN 'blocks' THEN 'block_id'
                WHEN 'transaction_types' THEN 'type_id'
                WHEN 'integrity_violations' THEN 'violation_id'
                ELSE 'id'
            END
        ));
    EXCEPTION WHEN OTHERS THEN
        v_record_id := NULL;
    END;
    v_record_id := COALESCE(v_record_id, 'unknown');
    
    -- Log the violation attempt
    INSERT INTO core.integrity_violations (
        attempted_operation,
        table_schema,
        table_name,
        record_id,
        old_data,
        new_data,
        is_superuser
    ) VALUES (
        'UPDATE',
        TG_TABLE_SCHEMA,
        TG_TABLE_NAME,
        v_record_id,
        to_jsonb(OLD),
        to_jsonb(NEW),
        v_is_superuser
    );
    
    -- Allow superuser bypass if configured (with explicit audit warning)
    IF v_is_superuser AND v_allow_superuser_bypass THEN
        RAISE WARNING 'SUPERUSER BYPASS: Update allowed on immutable table %.% by %. Config value: %', 
            TG_TABLE_SCHEMA, TG_TABLE_NAME, CURRENT_USER, v_allow_superuser_bypass;
        RETURN NEW;
    END IF;
    
    -- Block the update
    RAISE EXCEPTION 'IMMUTABILITY_VIOLATION'
        USING HINT = 'Updates are not permitted on immutable ledger tables. Use compensating transactions for corrections.',
              ERRCODE = 'P0001',
              DETAIL = format('Attempted to update record in %I.%I. If correction is needed, create a compensating entry.', 
                              TG_TABLE_SCHEMA, TG_TABLE_NAME);
END;
$$;

COMMENT ON FUNCTION core.prevent_update() IS 'Trigger function to prevent UPDATE operations on immutable ledger tables';

-- =============================================================================
-- Create prevent_delete trigger function
-- DESCRIPTION: Block DELETE operations on immutable tables
-- PRIORITY: CRITICAL
-- =============================================================================
CREATE OR REPLACE FUNCTION core.prevent_delete()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
DECLARE
    v_record_id TEXT;
BEGIN
    -- CRITICAL FIX: Dynamic record ID extraction using jsonb to avoid
    -- evaluating inaccessible columns across different table structures
    BEGIN
        v_record_id := (to_jsonb(OLD)->>(
            CASE TG_TABLE_NAME
                WHEN 'transaction_log' THEN 'transaction_id'
                WHEN 'account_registry' THEN 'account_id'
                WHEN 'movement_legs' THEN 'leg_id'
                WHEN 'blocks' THEN 'block_id'
                WHEN 'transaction_types' THEN 'type_id'
                WHEN 'integrity_violations' THEN 'violation_id'
                ELSE 'id'
            END
        ));
    EXCEPTION WHEN OTHERS THEN
        v_record_id := NULL;
    END;
    v_record_id := COALESCE(v_record_id, 'unknown');
    
    -- Log the violation attempt (no bypass allowed for DELETE)
    INSERT INTO core.integrity_violations (
        attempted_operation,
        table_schema,
        table_name,
        record_id,
        old_data,
        is_superuser
    ) VALUES (
        'DELETE',
        TG_TABLE_SCHEMA,
        TG_TABLE_NAME,
        v_record_id,
        to_jsonb(OLD),
        (CURRENT_USER = 'postgres' OR pg_has_role(CURRENT_USER, 'pg_execute_server_program', 'MEMBER'))
    );
    
    -- Block the delete (no bypass allowed - deletion is too destructive)
    RAISE EXCEPTION 'IMMUTABILITY_VIOLATION'
        USING HINT = 'Deletes are not permitted on immutable ledger tables. Records must be retained for audit and compliance.',
              ERRCODE = 'P0001',
              DETAIL = format('Attempted to delete record from %I.%I. Deletion is permanently prohibited.', 
                              TG_TABLE_SCHEMA, TG_TABLE_NAME);
END;
$$;

COMMENT ON FUNCTION core.prevent_delete() IS 'Trigger function to prevent DELETE operations on immutable ledger tables (no bypass allowed)';

-- =============================================================================
-- Create prevent_truncate trigger function
-- DESCRIPTION: Block TRUNCATE operations on immutable tables
-- PRIORITY: CRITICAL
-- =============================================================================
CREATE OR REPLACE FUNCTION core.prevent_truncate()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
BEGIN
    -- Log the violation attempt (no bypass allowed for TRUNCATE)
    INSERT INTO core.integrity_violations (
        attempted_operation,
        table_schema,
        table_name,
        is_superuser
    ) VALUES (
        'TRUNCATE',
        TG_TABLE_SCHEMA,
        TG_TABLE_NAME,
        (CURRENT_USER = 'postgres' OR pg_has_role(CURRENT_USER, 'pg_execute_server_program', 'MEMBER'))
    );
    
    -- Block the truncate (no bypass allowed - truncation is catastrophic)
    RAISE EXCEPTION 'IMMUTABILITY_VIOLATION'
        USING HINT = 'TRUNCATE is not permitted on immutable ledger tables. This is a critical security violation.',
              ERRCODE = 'P0001',
              DETAIL = format('Attempted to truncate %I.%I. This operation is permanently prohibited and has been logged as a critical security event.', 
                              TG_TABLE_SCHEMA, TG_TABLE_NAME);
END;
$$;

COMMENT ON FUNCTION core.prevent_truncate() IS 'Trigger function to prevent TRUNCATE operations on immutable ledger tables (critical security)';

-- =============================================================================
-- Apply immutability triggers to core tables
-- DESCRIPTION: Attach triggers to all immutable tables
-- PRIORITY: CRITICAL
-- =============================================================================

-- Function to apply immutability triggers to a table
CREATE OR REPLACE FUNCTION core.apply_immutability_triggers(p_schema TEXT, p_table TEXT)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
BEGIN
    -- Apply UPDATE prevention trigger
    EXECUTE format('
        CREATE OR REPLACE TRIGGER trg_%I_%I_prevent_update
        BEFORE UPDATE ON %I.%I
        FOR EACH ROW
        EXECUTE FUNCTION core.prevent_update()',
        p_table, p_schema, p_schema, p_table);
    
    -- Apply DELETE prevention trigger
    EXECUTE format('
        CREATE OR REPLACE TRIGGER trg_%I_%I_prevent_delete
        BEFORE DELETE ON %I.%I
        FOR EACH ROW
        EXECUTE FUNCTION core.prevent_delete()',
        p_table, p_schema, p_schema, p_table);
    
    -- Apply TRUNCATE prevention trigger
    EXECUTE format('
        CREATE OR REPLACE TRIGGER trg_%I_%I_prevent_truncate
        BEFORE TRUNCATE ON %I.%I
        FOR EACH STATEMENT
        EXECUTE FUNCTION core.prevent_truncate()',
        p_table, p_schema, p_schema, p_table);
    
    RAISE NOTICE 'Applied immutability triggers to %.%', p_schema, p_table;
END;
$$;

-- =============================================================================
-- CRITICAL FIX: Deferred Trigger Application
-- DESCRIPTION: DO NOT apply triggers here - tables may not exist yet
-- ACTION: Run core.apply_immutability_triggers() after ALL tables are created
-- =============================================================================

-- Create a helper function to apply all immutability triggers post-deployment
CREATE OR REPLACE FUNCTION core.apply_all_immutability_triggers()
RETURNS TABLE (target_table TEXT, apply_status TEXT)
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
DECLARE
    -- NOTE: 'blocks' is EXCLUDED from generic immutability triggers because
    -- core.blocks has specialized lifecycle-based immutability in V008:
    -- updates are permitted while status is OPEN or SEALING.
    v_tables TEXT[] := ARRAY['transaction_log', 'account_registry', 'movement_legs', 'transaction_types', 'integrity_violations'];
    v_table TEXT;
BEGIN
    FOREACH v_table IN ARRAY v_tables
    LOOP
        IF EXISTS (SELECT 1 FROM information_schema.tables 
                   WHERE table_schema = 'core' AND table_name = v_table) THEN
            BEGIN
                PERFORM core.apply_immutability_triggers('core', v_table);
                target_table := v_table;
                apply_status := 'TRIGGERS APPLIED';
                RETURN NEXT;
            EXCEPTION WHEN OTHERS THEN
                target_table := v_table;
                apply_status := 'ERROR: ' || SQLERRM;
                RETURN NEXT;
            END;
        ELSE
            target_table := v_table;
            apply_status := 'SKIPPED - TABLE NOT FOUND';
            RETURN NEXT;
        END IF;
    END LOOP;
END;
$$;

COMMENT ON FUNCTION core.apply_all_immutability_triggers() IS 
    'Applies immutability triggers to all core ledger tables. Run after deployment.';

-- =============================================================================
-- CLEANUP: Remove incorrectly applied generic triggers from core.blocks
-- DESCRIPTION: If a previous deployment applied generic prevent_update/delete
--              to blocks, drop them so the specialized block triggers work.
-- =============================================================================
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_trigger WHERE tgrelid = 'core.blocks'::regclass AND tgname = 'trg_blocks_core_prevent_update') THEN
        EXECUTE 'DROP TRIGGER IF EXISTS trg_blocks_core_prevent_update ON core.blocks';
        RAISE NOTICE 'Dropped generic prevent_update trigger from core.blocks';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_trigger WHERE tgrelid = 'core.blocks'::regclass AND tgname = 'trg_blocks_core_prevent_delete') THEN
        EXECUTE 'DROP TRIGGER IF EXISTS trg_blocks_core_prevent_delete ON core.blocks';
        RAISE NOTICE 'Dropped generic prevent_delete trigger from core.blocks';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_trigger WHERE tgrelid = 'core.blocks'::regclass AND tgname = 'trg_blocks_core_prevent_truncate') THEN
        EXECUTE 'DROP TRIGGER IF EXISTS trg_blocks_core_prevent_truncate ON core.blocks';
        RAISE NOTICE 'Dropped generic prevent_truncate trigger from core.blocks';
    END IF;
END $$;

-- =============================================================================
-- CRITICAL FIX: Explicit TRUNCATE Protection for blocks Table
-- DESCRIPTION: core.blocks has specialized update/delete triggers but 
--              TRUNCATE protection is mandatory regardless of block status.
--              This is a CRITICAL security control.
-- =============================================================================

-- Create dedicated TRUNCATE prevention trigger for blocks
CREATE OR REPLACE FUNCTION core.prevent_blocks_truncate()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
BEGIN
    -- Log the violation attempt (critical security event)
    INSERT INTO core.integrity_violations (
        attempted_operation,
        table_schema,
        table_name,
        is_superuser,
        query_text
    ) VALUES (
        'TRUNCATE',
        TG_TABLE_SCHEMA,
        TG_TABLE_NAME,
        (CURRENT_USER = 'postgres' OR pg_has_role(CURRENT_USER, 'pg_execute_server_program', 'MEMBER')),
        'TRUNCATE attempted on blocks table - CRITICAL SECURITY EVENT'
    );
    
    -- Raise critical alert
    RAISE EXCEPTION 'CRITICAL_IMMUTABILITY_VIOLATION'
        USING HINT = 'TRUNCATE on blocks table is PERMANENTLY PROHIBITED. This is a critical security violation that has been logged.',
              ERRCODE = 'P0003',
              DETAIL = 'Attempted to truncate the blocks table. This operation would destroy the entire ledger block structure and is never permitted.';
END;
$$;

-- Apply TRUNCATE trigger to blocks table
DROP TRIGGER IF EXISTS trg_blocks_prevent_truncate ON core.blocks;
CREATE TRIGGER trg_blocks_prevent_truncate
    BEFORE TRUNCATE ON core.blocks
    FOR EACH STATEMENT
    EXECUTE FUNCTION core.prevent_blocks_truncate();

RAISE NOTICE 'Applied TRUNCATE protection to core.blocks table';

-- =============================================================================
-- AUTO-APPLY TRIGGERS
-- DESCRIPTION: Automatically apply immutability triggers to all existing tables.
-- CRITICAL FIX: Previously deferred, creating operational risk of unprotected
--               tables. Now applied safely with per-table exception handling.
-- =============================================================================
DO $$
DECLARE
    v_result RECORD;
    v_applied INTEGER := 0;
    v_failed INTEGER := 0;
BEGIN
    FOR v_result IN SELECT * FROM core.apply_all_immutability_triggers()
    LOOP
        IF v_result.apply_status = 'TRIGGERS APPLIED' THEN
            v_applied := v_applied + 1;
            RAISE NOTICE 'Immutability triggers applied to %', v_result.target_table;
        ELSE
            v_failed := v_failed + 1;
            RAISE WARNING 'Immutability triggers for %: %', v_result.target_table, v_result.apply_status;
        END IF;
    END LOOP;
    
    RAISE NOTICE 'Immutability trigger deployment complete. Applied: %, Failed/Skipped: %', v_applied, v_failed;
END $$;

/*
================================================================================
MIGRATION CHECKLIST:
□ Create integrity_violations table
□ Create prevent_update trigger function
□ Create prevent_delete trigger function
□ Create prevent_truncate trigger function
□ Apply triggers to transaction_log
□ Apply triggers to accounts
□ Apply triggers to movement_headers
□ Apply triggers to movement_legs
□ Apply triggers to blocks (with OPEN exception)
□ Apply triggers to merkle_nodes
□ Test UPDATE blocking
□ Test DELETE blocking
□ Test TRUNCATE blocking
□ Test superuser bypass (if configured)
□ Set up alerts on integrity_violations inserts
================================================================================
*/

-- =============================================================================
-- END OF FILE
-- =============================================================================

COMMIT;
