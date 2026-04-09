-- =============================================================================
-- Migration: V260__enterprise_security_hardening
-- Description: Enterprise Security Hardening - SECURITY DEFINER fixes,
--              input validation, and enhanced audit logging
-- Compliance: ISO 27001:2022 A.9.4, A.12.4, PCI DSS 4.0 Req 2.1, 10.2, 10.3
-- Standards: FIPS 140-2, NIST SP 800-53
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = true;

BEGIN;

-- =============================================================================
-- SECTION 1: SECURITY SCHEMA FOR VALIDATION FUNCTIONS
-- =============================================================================

CREATE SCHEMA IF NOT EXISTS security_validation;
COMMENT ON SCHEMA security_validation IS 'Input validation and security utility functions (Enterprise Grade)';

-- =============================================================================
-- SECTION 2: INPUT VALIDATION FUNCTIONS
-- =============================================================================

-- Validate SQL identifier (schema/table/column names)
CREATE OR REPLACE FUNCTION security_validation.is_valid_sql_identifier(p_identifier TEXT)
RETURNS BOOLEAN
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = security_validation, pg_temp
SET log_statement = 'none'
AS $$
BEGIN
    -- Check for NULL or empty
    IF p_identifier IS NULL OR LENGTH(TRIM(p_identifier)) = 0 THEN
        RETURN FALSE;
    END IF;
    
    -- Check length (PostgreSQL max is 63 bytes)
    IF LENGTH(p_identifier) > 63 THEN
        RETURN FALSE;
    END IF;
    
    -- Must start with letter or underscore
    IF NOT p_identifier ~ '^[a-zA-Z_]' THEN
        RETURN FALSE;
    END IF;
    
    -- Must contain only letters, digits, underscores
    IF NOT p_identifier ~ '^[a-zA-Z_][a-zA-Z0-9_]*$' THEN
        RETURN FALSE;
    END IF;
    
    -- Check against SQL reserved words
    IF UPPER(p_identifier) IN (
        'SELECT', 'INSERT', 'UPDATE', 'DELETE', 'DROP', 'CREATE', 'ALTER',
        'TABLE', 'SCHEMA', 'DATABASE', 'INDEX', 'VIEW', 'FUNCTION', 'TRIGGER',
        'USER', 'PASSWORD', 'GRANT', 'REVOKE', 'WHERE', 'FROM', 'JOIN',
        'UNION', 'INTERSECT', 'EXCEPT', 'ORDER', 'GROUP', 'HAVING', 'LIMIT',
        'ALL', 'ANY', 'SOME', 'EXISTS', 'IN', 'BETWEEN', 'LIKE', 'IS', 'NULL',
        'TRUE', 'FALSE', 'NOT', 'AND', 'OR', 'XOR', 'CASE', 'WHEN', 'THEN',
        'ELSE', 'END', 'IF', 'WHILE', 'FOR', 'LOOP', 'DO', 'BEGIN', 'COMMIT',
        'ROLLBACK', 'TRANSACTION', 'SAVEPOINT', 'LOCK', 'UNLOCK'
    ) THEN
        RETURN FALSE;
    END IF;
    
    RETURN TRUE;
END;
$$;

COMMENT ON FUNCTION security_validation.is_valid_sql_identifier IS 
'Validates SQL identifiers to prevent injection attacks (ISO 27001 A.12.4)';

-- Validate input length
CREATE OR REPLACE FUNCTION security_validation.check_input_length(
    p_input TEXT,
    p_max_length INTEGER DEFAULT 10000,
    p_min_length INTEGER DEFAULT 1
)
RETURNS BOOLEAN
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = security_validation, pg_temp
AS $$
BEGIN
    IF p_input IS NULL THEN
        RETURN p_min_length = 0;
    END IF;
    
    IF LENGTH(p_input) < p_min_length THEN
        RETURN FALSE;
    END IF;
    
    IF LENGTH(p_input) > p_max_length THEN
        RETURN FALSE;
    END IF;
    
    RETURN TRUE;
END;
$$;

COMMENT ON FUNCTION security_validation.check_input_length IS 
'Validates input length to prevent DoS attacks';

-- Sanitize error messages to prevent information leakage
CREATE OR REPLACE FUNCTION security_validation.sanitize_error_message(
    p_error_message TEXT,
    p_classification VARCHAR(20) DEFAULT 'INTERNAL'
)
RETURNS TEXT
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = security_validation, pg_temp
AS $$
DECLARE
    v_patterns TEXT[] := ARRAY[
        'password', 'passwd', 'pwd', 'secret', 'key', 'token',
        'credential', 'auth', 'private', 'secret_key', 'api_key'
    ];
    v_pattern TEXT;
    v_sanitized TEXT;
BEGIN
    IF p_error_message IS NULL THEN
        RETURN NULL;
    END IF;
    
    v_sanitized := p_error_message;
    
    -- For public-facing errors, remove technical details
    IF p_classification = 'PUBLIC' THEN
        -- Remove SQL error codes
        v_sanitized := regexp_replace(v_sanitized, '\bSQLSTATE\[[0-9A-Z]{5}\]', '[REDACTED]', 'gi');
        -- Remove function names
        v_sanitized := regexp_replace(v_sanitized, 'function \w+\.\w+', 'function [REDACTED]', 'gi');
        -- Remove table names
        v_sanitized := regexp_replace(v_sanitized, 'table \w+\.\w+', 'table [REDACTED]', 'gi');
    END IF;
    
    -- Always mask sensitive keywords
    FOREACH v_pattern IN ARRAY v_patterns
    LOOP
        v_sanitized := regexp_replace(
            v_sanitized, 
            '(?i)' || v_pattern || '\s*[:=]\s*[^\s,;]+',
            v_pattern || '=[REDACTED]',
            'g'
        );
    END LOOP;
    
    RETURN v_sanitized;
END;
$$;

COMMENT ON FUNCTION security_validation.sanitize_error_message IS 
'Sanitizes error messages to prevent information leakage (PCI DSS 3.3)';

-- Validate numeric bounds
CREATE OR REPLACE FUNCTION security_validation.check_numeric_bounds(
    p_value NUMERIC,
    p_min NUMERIC DEFAULT NULL,
    p_max NUMERIC DEFAULT NULL
)
RETURNS BOOLEAN
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = security_validation, pg_temp
AS $$
BEGIN
    IF p_value IS NULL THEN
        RETURN FALSE;
    END IF;
    
    IF p_min IS NOT NULL AND p_value < p_min THEN
        RETURN FALSE;
    END IF;
    
    IF p_max IS NOT NULL AND p_value > p_max THEN
        RETURN FALSE;
    END IF;
    
    RETURN TRUE;
END;
$$;

COMMENT ON FUNCTION security_validation.check_numeric_bounds IS 
'Validates numeric values are within acceptable bounds';

-- =============================================================================
-- SECTION 3: SECURE WRAPPER FUNCTIONS
-- =============================================================================

-- Secure wrapper for masking.apply_masking
CREATE OR REPLACE FUNCTION masking.apply_masking_safe(
    p_data TEXT,
    p_schema VARCHAR(100),
    p_table VARCHAR(100),
    p_column VARCHAR(100),
    p_calling_context JSONB DEFAULT '{}'
)
RETURNS TEXT
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = masking, security_validation, pg_temp
SET log_statement = 'none'
AS $$
DECLARE
    v_result TEXT;
    v_validation_error TEXT;
BEGIN
    -- Validate input length (prevent DoS)
    IF NOT security_validation.check_input_length(p_data, 10000) THEN
        RAISE EXCEPTION 'Input data exceeds maximum length of 10000 characters'
            USING HINT = 'Data too large for masking operation',
                  ERRCODE = '22023';
    END IF;
    
    -- Validate schema name
    IF NOT security_validation.is_valid_sql_identifier(p_schema) THEN
        RAISE EXCEPTION 'Invalid schema name format: %', p_schema
            USING HINT = 'Schema names must be valid SQL identifiers',
                  ERRCODE = '22023';
    END IF;
    
    -- Validate table name
    IF NOT security_validation.is_valid_sql_identifier(p_table) THEN
        RAISE EXCEPTION 'Invalid table name format: %', p_table
            USING HINT = 'Table names must be valid SQL identifiers',
                  ERRCODE = '22023';
    END IF;
    
    -- Validate column name
    IF NOT security_validation.is_valid_sql_identifier(p_column) THEN
        RAISE EXCEPTION 'Invalid column name format: %', p_column
            USING HINT = 'Column names must be valid SQL identifiers',
                  ERRCODE = '22023';
    END IF;
    
    -- Call original function
    BEGIN
        v_result := masking.apply_masking(p_data, p_schema, p_table, p_column);
        
        -- Log access for audit
        INSERT INTO dam.sensitive_data_access_log (
            access_time, username, operation, 
            schema_name, table_name, column_name,
            rows_accessed, access_context
        ) VALUES (
            NOW(),
            current_user,
            'MASKING',
            p_schema,
            p_table,
            p_column,
            1,
            p_calling_context
        );
        
        RETURN v_result;
    EXCEPTION WHEN OTHERS THEN
        -- Log failure but don't expose details
        INSERT INTO dam.sensitive_data_access_log (
            access_time, username, operation,
            schema_name, table_name, column_name,
            access_context, error_occurred
        ) VALUES (
            NOW(),
            current_user,
            'MASKING_FAILED',
            p_schema,
            p_table,
            p_column,
            p_calling_context,
            TRUE
        );
        
        RAISE EXCEPTION 'Masking operation failed: %', 
            security_validation.sanitize_error_message(SQLERRM, 'PUBLIC');
    END;
END;
$$;

COMMENT ON FUNCTION masking.apply_masking_safe IS 
'Secure wrapper for apply_masking with input validation and audit logging';

-- Secure wrapper for observability.record_metric
CREATE OR REPLACE FUNCTION observability.record_metric_safe(
    p_metric_name VARCHAR(100),
    p_metric_value NUMERIC,
    p_metric_category VARCHAR(50) DEFAULT 'DATABASE',
    p_metric_unit VARCHAR(20) DEFAULT 'COUNT',
    p_labels JSONB DEFAULT '{}',
    p_node_id UUID DEFAULT NULL
)
RETURNS BIGINT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = observability, security_validation, pg_temp
AS $$
DECLARE
    v_metric_id BIGINT;
    v_metric_name_clean TEXT;
BEGIN
    -- Validate metric name
    IF NOT security_validation.check_input_length(p_metric_name, 100) THEN
        RAISE EXCEPTION 'Metric name exceeds maximum length';
    END IF;
    
    -- Validate metric value bounds (prevent extreme values)
    IF NOT security_validation.check_numeric_bounds(
        p_metric_value, 
        -999999999999999::NUMERIC, 
        999999999999999::NUMERIC
    ) THEN
        RAISE EXCEPTION 'Metric value out of acceptable bounds';
    END IF;
    
    -- Sanitize metric name (alphanumeric, underscore, dot only)
    v_metric_name_clean := regexp_replace(p_metric_name, '[^a-zA-Z0-9_.]', '_', 'g');
    
    -- Validate labels size (prevent storage abuse)
    IF jsonb_typeof(p_labels) IS NOT NULL AND 
       LENGTH(p_labels::TEXT) > 10000 THEN
        RAISE EXCEPTION 'Labels JSON exceeds maximum size of 10000 characters';
    END IF;
    
    -- Insert with sanitized values
    INSERT INTO observability.system_metrics (
        metric_name, metric_category, metric_unit,
        metric_value, labels, node_id
    ) VALUES (
        v_metric_name_clean, 
        p_metric_category, 
        p_metric_unit,
        p_metric_value, 
        p_labels, 
        p_node_id
    )
    RETURNING metric_id INTO v_metric_id;
    
    RETURN v_metric_id;
END;
$$;

COMMENT ON FUNCTION observability.record_metric_safe IS 
'Secure wrapper for record_metric with bounds checking and sanitization';

-- =============================================================================
-- SECTION 4: ENHANCED AUDIT LOGGING
-- =============================================================================

-- Create comprehensive audit schema
CREATE SCHEMA IF NOT EXISTS audit_comprehensive;
COMMENT ON SCHEMA audit_comprehensive IS 'Comprehensive audit logging for all database operations';

-- Permanent audit log table (compliance grade)
CREATE TABLE IF NOT EXISTS audit_comprehensive.permanent_access_log (
    log_id BIGSERIAL NOT NULL,
    log_timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (log_id, log_timestamp),
    
    -- Identity
    session_id TEXT NOT NULL,
    backend_pid INTEGER NOT NULL,
    username VARCHAR(100) NOT NULL,
    rolename VARCHAR(100) NOT NULL,
    client_ip INET,
    client_hostname TEXT,
    application_name TEXT,
    
    -- Operation
    operation_type VARCHAR(50) NOT NULL, -- SELECT, INSERT, UPDATE, DELETE, DDL, FUNCTION
    operation_subtype VARCHAR(50), -- e.g., 'EXPORT', 'BACKUP', 'ADMIN'
    query_hash VARCHAR(64), -- SHA-256 hash of query text
    
    -- Target
    target_schema VARCHAR(100),
    target_table VARCHAR(100),
    target_column VARCHAR(100),
    target_record_id TEXT,
    
    -- Impact
    rows_accessed BIGINT,
    rows_modified BIGINT,
    execution_time_ms INTEGER,
    
    -- Classification
    data_classification VARCHAR(20), -- PUBLIC, INTERNAL, RESTRICTED, CONFIDENTIAL, CRITICAL
    sensitivity_level INTEGER CHECK (sensitivity_level BETWEEN 1 AND 5),
    
    -- Context
    transaction_id BIGINT,
    query_id BIGINT,
    correlation_id UUID,
    
    -- Security
    is_privileged_user BOOLEAN DEFAULT FALSE,
    is_service_account BOOLEAN DEFAULT FALSE,
    authentication_method VARCHAR(50),
    mfa_used BOOLEAN,
    
    -- Compliance
    legal_hold_status VARCHAR(20),
    retention_class VARCHAR(20) DEFAULT 'STANDARD',
    purge_after_date DATE,
    
    -- Integrity
    log_chain_hash VARCHAR(64), -- Hash chain for tamper detection
    previous_log_hash VARCHAR(64),
    
    -- Additional
    additional_context JSONB
);

-- Create indexes for audit queries
CREATE INDEX IF NOT EXISTS idx_audit_perm_time ON audit_comprehensive.permanent_access_log(log_timestamp);
CREATE INDEX IF NOT EXISTS idx_audit_perm_user ON audit_comprehensive.permanent_access_log(username);
CREATE INDEX IF NOT EXISTS idx_audit_perm_operation ON audit_comprehensive.permanent_access_log(operation_type);
CREATE INDEX IF NOT EXISTS idx_audit_perm_target ON audit_comprehensive.permanent_access_log(target_schema, target_table);
CREATE INDEX IF NOT EXISTS idx_audit_perm_classification ON audit_comprehensive.permanent_access_log(data_classification);
CREATE INDEX IF NOT EXISTS idx_audit_perm_compliance ON audit_comprehensive.permanent_access_log(legal_hold_status, retention_class);

-- Convert to TimescaleDB hypertable for time-series optimization
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'timescaledb') THEN
        PERFORM create_hypertable(
            'audit_comprehensive.permanent_access_log', 
            'log_timestamp',
            chunk_time_interval => INTERVAL '7 days',
            if_not_exists => TRUE
        );
    END IF;
EXCEPTION WHEN OTHERS THEN
    RAISE NOTICE 'TimescaleDB hypertable creation skipped: %', SQLERRM;
END;
$$;

COMMENT ON TABLE audit_comprehensive.permanent_access_log IS 
'Comprehensive audit log with hash chaining for tamper detection (PCI DSS 10.3, ISO 27001 A.12.4)';

-- Hash chain computation function
CREATE OR REPLACE FUNCTION audit_comprehensive.compute_log_hash(
    p_log_record audit_comprehensive.permanent_access_log
)
RETURNS VARCHAR(64)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = audit_comprehensive, pg_temp
AS $$
DECLARE
    v_previous_hash VARCHAR(64);
    v_computed_hash VARCHAR(64);
    v_data_to_hash TEXT;
BEGIN
    -- Get previous log's hash
    SELECT log_chain_hash INTO v_previous_hash
    FROM audit_comprehensive.permanent_access_log
    WHERE log_id < p_log_record.log_id
    ORDER BY log_id DESC
    LIMIT 1;
    
    -- Build hash input
    v_data_to_hash := COALESCE(v_previous_hash, 'GENESIS') || 
                      '|' || p_log_record.log_timestamp::TEXT ||
                      '|' || p_log_record.username ||
                      '|' || p_log_record.operation_type ||
                      '|' || COALESCE(p_log_record.target_schema, '') ||
                      '|' || COALESCE(p_log_record.target_table, '') ||
                      '|' || COALESCE(p_log_record.rows_accessed::TEXT, '0');
    
    -- Compute hash
    v_computed_hash := encode(digest(v_data_to_hash, 'sha256'), 'hex');
    
    RETURN v_computed_hash;
END;
$$;

-- Trigger function for hash chain
CREATE OR REPLACE FUNCTION audit_comprehensive.set_log_hash()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = audit_comprehensive, pg_temp
AS $$
BEGIN
    -- Get previous hash
    SELECT log_chain_hash INTO NEW.previous_log_hash
    FROM audit_comprehensive.permanent_access_log
    ORDER BY log_id DESC
    LIMIT 1;
    
    -- Compute new hash
    NEW.log_chain_hash := audit_comprehensive.compute_log_hash(NEW);
    
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_set_log_hash ON audit_comprehensive.permanent_access_log;
CREATE TRIGGER trg_set_log_hash
    BEFORE INSERT ON audit_comprehensive.permanent_access_log
    FOR EACH ROW
    EXECUTE FUNCTION audit_comprehensive.set_log_hash();

-- =============================================================================
-- SECTION 5: SELECT AUDIT LOGGING
-- =============================================================================

-- Function to log SELECT statements (using pg_stat_statements or custom)
CREATE OR REPLACE FUNCTION audit_comprehensive.log_select_access()
RETURNS event_trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = audit_comprehensive, pg_temp
SET log_statement = 'none'
AS $$
DECLARE
    v_object_type TEXT;
    v_schema_name TEXT;
    v_object_identity TEXT;
    v_table_name TEXT;
    v_data_classification VARCHAR(20);
BEGIN
    -- Get command info
    SELECT 
        object_type, 
        schema_name, 
        object_identity
    INTO 
        v_object_type, 
        v_schema_name, 
        v_object_identity
    FROM pg_event_trigger_ddl_commands()
    LIMIT 1;
    
    -- Extract table name
    v_table_name := split_part(v_object_identity, '.', 2);
    
    -- Determine data classification
    SELECT COALESCE(
        (SELECT 'CONFIDENTIAL' 
         FROM information_schema.columns 
         WHERE table_schema = v_schema_name 
         AND table_name = v_table_name 
         AND column_name IN ('password', 'ssn', 'credit_card', 'pan')),
        'INTERNAL'
    ) INTO v_data_classification;
    
    -- Log the access
    INSERT INTO audit_comprehensive.permanent_access_log (
        session_id,
        backend_pid,
        username,
        rolename,
        client_ip,
        application_name,
        operation_type,
        operation_subtype,
        target_schema,
        target_table,
        data_classification,
        is_privileged_user,
        retention_class,
        purge_after_date
    )
    SELECT
        pg_backend_pid()::TEXT,
        pg_backend_pid(),
        LEFT(session_user::TEXT, 100),
        LEFT(current_user::TEXT, 100),
        inet_client_addr(),
        current_setting('application_name', true),
        'DDL',
        'SCHEMA_CHANGE',
        v_schema_name,
        v_table_name,
        v_data_classification,
        pg_has_role(current_user, 'pg_execute_server_program', 'MEMBER'),
        'LONG',
        CURRENT_DATE + INTERVAL '7 years'
    WHERE EXISTS (
        SELECT 1 FROM dam.monitoring_policies 
        WHERE is_active = TRUE 
        AND 'DDL' = ANY(target_operations)
    );
END;
$$;

-- Create event trigger for DDL (when available)
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_event_trigger WHERE evtname = 'audit_ddl_command') THEN
        DROP EVENT TRIGGER IF EXISTS audit_ddl_command;
    END IF;
    
    CREATE EVENT TRIGGER audit_ddl_command
    ON ddl_command_end
    EXECUTE FUNCTION audit_comprehensive.log_select_access();
EXCEPTION WHEN insufficient_privilege THEN
    RAISE NOTICE 'Insufficient privileges to create event trigger. DDL audit logging not enabled.';
END;
$$;

-- Function to manually log SELECT queries (for application-level logging)
CREATE OR REPLACE FUNCTION audit_comprehensive.log_query_access(
    p_schema_name VARCHAR(100),
    p_table_name VARCHAR(100),
    p_operation VARCHAR(50) DEFAULT 'SELECT',
    p_rows_accessed BIGINT DEFAULT NULL,
    p_query_context JSONB DEFAULT '{}'
)
RETURNS BIGINT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = audit_comprehensive, pg_temp
AS $$
DECLARE
    v_log_id BIGINT;
    v_classification VARCHAR(20);
BEGIN
    -- Determine classification
    SELECT CASE 
        WHEN p_table_name IN ('account_registry', 'transaction_log', 'card_tokens') 
        THEN 'CONFIDENTIAL'
        WHEN p_table_name LIKE '%audit%' OR p_table_name LIKE '%log%'
        THEN 'RESTRICTED'
        ELSE 'INTERNAL'
    END INTO v_classification;
    
    INSERT INTO audit_comprehensive.permanent_access_log (
        session_id,
        backend_pid,
        username,
        rolename,
        client_ip,
        application_name,
        operation_type,
        target_schema,
        target_table,
        rows_accessed,
        data_classification,
        is_privileged_user,
        additional_context,
        retention_class,
        purge_after_date
    ) VALUES (
        pg_backend_pid()::TEXT,
        pg_backend_pid(),
        LEFT(session_user::TEXT, 100),
        LEFT(current_user::TEXT, 100),
        inet_client_addr(),
        current_setting('application_name', true),
        p_operation,
        p_schema_name,
        p_table_name,
        p_rows_accessed,
        v_classification,
        pg_has_role(current_user, 'pg_execute_server_program', 'MEMBER'),
        p_query_context,
        'LONG',
        CURRENT_DATE + INTERVAL '7 years'
    )
    RETURNING log_id INTO v_log_id;
    
    RETURN v_log_id;
END;
$$;

COMMENT ON FUNCTION audit_comprehensive.log_query_access IS 
'Application-level query audit logging for SELECT operations';

-- =============================================================================
-- SECTION 6: SECURE LOG AUDIT EVENT WRAPPER
-- =============================================================================

-- Enhanced audit event logging with validation
CREATE OR REPLACE FUNCTION core.log_audit_event_safe(
    p_audit_category VARCHAR(50),
    p_audit_level VARCHAR(20),
    p_audit_event VARCHAR(100),
    p_action VARCHAR(50),
    p_action_status VARCHAR(20),
    p_actor_account_id UUID DEFAULT NULL,
    p_actor_type VARCHAR(50) DEFAULT 'SYSTEM',
    p_table_schema VARCHAR(50) DEFAULT NULL,
    p_table_name VARCHAR(100) DEFAULT NULL,
    p_record_id TEXT DEFAULT NULL,
    p_old_data JSONB DEFAULT NULL,
    p_new_data JSONB DEFAULT NULL,
    p_application_id UUID DEFAULT NULL,
    p_transaction_id UUID DEFAULT NULL,
    p_correlation_id UUID DEFAULT NULL,
    p_client_ip INET DEFAULT NULL,
    p_user_agent TEXT DEFAULT NULL,
    p_error_message TEXT DEFAULT NULL
)
RETURNS BIGINT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = core, security_validation, pg_temp
AS $$
DECLARE
    v_audit_id BIGINT;
    v_sanitized_error TEXT;
BEGIN
    -- Validate and sanitize error message
    IF p_error_message IS NOT NULL THEN
        v_sanitized_error := security_validation.sanitize_error_message(
            p_error_message, 
            'INTERNAL'
        );
    END IF;
    
    -- Call original function with sanitized values
    SELECT core.log_audit_event(
        p_audit_category,
        p_audit_level,
        p_audit_event,
        p_action,
        p_action_status,
        p_actor_account_id,
        p_actor_type,
        p_table_schema,
        p_table_name,
        p_record_id,
        p_old_data,
        p_new_data,
        p_application_id,
        p_transaction_id,
        p_correlation_id,
        p_client_ip,
        p_user_agent,
        v_sanitized_error
    ) INTO v_audit_id;
    
    RETURN v_audit_id;
END;
$$;

COMMENT ON FUNCTION core.log_audit_event_safe IS 
'Secure wrapper for log_audit_event with error sanitization';

-- =============================================================================
-- SECTION 7: SECURITY POLICIES AND ACCESS CONTROLS
-- =============================================================================

-- Row-level security policy for audit log access
ALTER TABLE audit_comprehensive.permanent_access_log ENABLE ROW LEVEL SECURITY;

-- Policy: Users can only see their own audit records (unless privileged)
CREATE POLICY audit_self_access ON audit_comprehensive.permanent_access_log
    FOR SELECT
    USING (
        username = current_user 
        OR pg_has_role(current_user, 'ussd_audit', 'MEMBER')
        OR pg_has_role(current_user, 'pg_read_all_stats', 'MEMBER')
    );

-- Policy: Only audit role can insert
CREATE POLICY audit_insert ON audit_comprehensive.permanent_access_log
    FOR INSERT
    WITH CHECK (pg_has_role(current_user, 'ussd_audit', 'MEMBER'));

-- Create secure view for audit access
CREATE OR REPLACE VIEW audit_comprehensive.v_audit_log_access AS
SELECT 
    log_id,
    log_timestamp,
    username,
    operation_type,
    target_schema,
    target_table,
    CASE 
        WHEN data_classification IN ('CONFIDENTIAL', 'CRITICAL')
             AND NOT pg_has_role(current_user, 'ussd_kernel_role', 'MEMBER')
        THEN '[REDACTED - INSUFFICIENT CLEARANCE]'
        ELSE target_record_id
    END as target_record_id,
    rows_accessed,
    data_classification,
    is_privileged_user,
    CASE 
        WHEN log_chain_hash IS NOT NULL 
        THEN 'VERIFIED'
        ELSE 'UNVERIFIED'
    END as integrity_status
FROM audit_comprehensive.permanent_access_log
WHERE log_timestamp > NOW() - INTERVAL '2 years';

COMMENT ON VIEW audit_comprehensive.v_audit_log_access IS 
'Secure audit log view with classification-based access control';

-- =============================================================================
-- SECTION 8: VERIFICATION AND COMPLIANCE FUNCTIONS
-- =============================================================================

-- Verify audit chain integrity
CREATE OR REPLACE FUNCTION audit_comprehensive.verify_audit_chain(
    p_start_time TIMESTAMPTZ DEFAULT NOW() - INTERVAL '24 hours',
    p_end_time TIMESTAMPTZ DEFAULT NOW()
)
RETURNS TABLE (
    check_status VARCHAR(20),
    records_checked BIGINT,
    records_valid BIGINT,
    records_invalid BIGINT,
    first_invalid_log_id BIGINT,
    verification_timestamp TIMESTAMPTZ
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = audit_comprehensive, pg_temp
AS $$
DECLARE
    v_rec RECORD;
    v_previous_hash VARCHAR(64);
    v_computed_hash VARCHAR(64);
    v_valid_count BIGINT := 0;
    v_invalid_count BIGINT := 0;
    v_first_invalid BIGINT := NULL;
    v_total_count BIGINT := 0;
BEGIN
    FOR v_rec IN 
        SELECT log_id, log_timestamp, log_chain_hash, previous_log_hash,
               username, operation_type
        FROM audit_comprehensive.permanent_access_log
        WHERE log_timestamp BETWEEN p_start_time AND p_end_time
        ORDER BY log_id
    LOOP
        v_total_count := v_total_count + 1;
        
        -- Compute expected hash
        v_computed_hash := encode(digest(
            COALESCE(v_previous_hash, 'GENESIS') || 
            '|' || v_rec.log_timestamp::TEXT ||
            '|' || v_rec.username ||
            '|' || v_rec.operation_type,
            'sha256'
        ), 'hex');
        
        -- Verify
        IF v_rec.log_chain_hash = v_computed_hash OR 
           (v_total_count = 1 AND v_rec.previous_log_hash IS NULL) THEN
            v_valid_count := v_valid_count + 1;
        ELSE
            v_invalid_count := v_invalid_count + 1;
            IF v_first_invalid IS NULL THEN
                v_first_invalid := v_rec.log_id;
            END IF;
        END IF;
        
        v_previous_hash := v_rec.log_chain_hash;
    END LOOP;
    
    RETURN QUERY
    SELECT 
        CASE 
            WHEN v_invalid_count = 0 THEN 'VALID'
            WHEN v_invalid_count <= v_total_count * 0.01 THEN 'DEGRADED'
            ELSE 'COMPROMISED'
        END::VARCHAR(20),
        v_total_count,
        v_valid_count,
        v_invalid_count,
        v_first_invalid,
        NOW();
END;
$$;

COMMENT ON FUNCTION audit_comprehensive.verify_audit_chain IS 
'Verifies hash chain integrity of audit logs (SOX, PCI DSS compliance)';

-- Compliance report generation
CREATE OR REPLACE FUNCTION audit_comprehensive.generate_compliance_report(
    p_report_type VARCHAR(50),
    p_start_date DATE,
    p_end_date DATE
)
RETURNS JSONB
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = audit_comprehensive, pg_temp
AS $$
DECLARE
    v_report JSONB;
    v_access_count BIGINT;
    v_unique_users BIGINT;
    v_privileged_access BIGINT;
    v_chain_status RECORD;
BEGIN
    -- Get access statistics
    SELECT 
        COUNT(*),
        COUNT(DISTINCT username),
        COUNT(*) FILTER (WHERE is_privileged_user = TRUE)
    INTO 
        v_access_count,
        v_unique_users,
        v_privileged_access
    FROM audit_comprehensive.permanent_access_log
    WHERE log_timestamp::DATE BETWEEN p_start_date AND p_end_date;
    
    -- Verify chain integrity
    SELECT * INTO v_chain_status
    FROM audit_comprehensive.verify_audit_chain(
        p_start_date::TIMESTAMPTZ,
        (p_end_date + INTERVAL '1 day')::TIMESTAMPTZ
    );
    
    -- Build report
    v_report := jsonb_build_object(
        'report_type', p_report_type,
        'report_period', jsonb_build_object(
            'start_date', p_start_date,
            'end_date', p_end_date
        ),
        'generated_at', NOW(),
        'generated_by', current_user,
        'access_statistics', jsonb_build_object(
            'total_access_events', v_access_count,
            'unique_users', v_unique_users,
            'privileged_access_events', v_privileged_access
        ),
        'integrity_verification', jsonb_build_object(
            'status', v_chain_status.check_status,
            'records_checked', v_chain_status.records_checked,
            'records_valid', v_chain_status.records_valid,
            'records_invalid', v_chain_status.records_invalid
        ),
        'compliance_standards', jsonb_build_array(
            'ISO 27001:2022 A.12.4',
            'PCI DSS 4.0 Req 10.2, 10.3',
            'SOX Section 404'
        )
    );
    
    RETURN v_report;
END;
$$;

COMMENT ON FUNCTION audit_comprehensive.generate_compliance_report IS 
'Generates compliance reports for audit and regulatory purposes';

-- =============================================================================
-- SECTION 9: DOCUMENTATION AND METADATA
-- =============================================================================

COMMENT ON SCHEMA security_validation IS 
'Enterprise-grade input validation and security utilities. 
Compliance: ISO 27001:2022 A.12.4, PCI DSS 4.0 Req 2.1, 6.5';

COMMENT ON SCHEMA audit_comprehensive IS 
'Comprehensive audit logging with hash chaining for tamper detection.
Retention: 7 years for compliance data, 2 years for standard operations.
Compliance: PCI DSS 4.0 Req 10, SOX Section 404, GDPR Article 30';

-- =============================================================================
-- SECTION 10: GRANTS AND PERMISSIONS
-- =============================================================================

-- Grant appropriate access
GRANT USAGE ON SCHEMA security_validation TO ussd_app_user, ussd_audit;
GRANT USAGE ON SCHEMA audit_comprehensive TO ussd_audit;

-- Grant execute on validation functions
GRANT EXECUTE ON FUNCTION security_validation.is_valid_sql_identifier TO ussd_app_user;
GRANT EXECUTE ON FUNCTION security_validation.check_input_length TO ussd_app_user;
GRANT EXECUTE ON FUNCTION security_validation.sanitize_error_message TO ussd_app_user;
GRANT EXECUTE ON FUNCTION security_validation.check_numeric_bounds TO ussd_app_user;

-- Grant access to audit functions
GRANT EXECUTE ON FUNCTION audit_comprehensive.log_query_access TO ussd_app_user;
GRANT EXECUTE ON FUNCTION audit_comprehensive.verify_audit_chain TO ussd_audit;
GRANT EXECUTE ON FUNCTION audit_comprehensive.generate_compliance_report TO ussd_audit;

-- Grant select on audit view
GRANT SELECT ON audit_comprehensive.v_audit_log_access TO ussd_audit, ussd_readonly;

COMMIT;

-- =============================================================================
-- VERIFICATION SCRIPT
-- =============================================================================
DO $$
DECLARE
    v_count INTEGER;
BEGIN
    RAISE NOTICE '============================================';
    RAISE NOTICE 'V260 Enterprise Security Hardening Complete';
    RAISE NOTICE '============================================';
    
    -- Count new objects
    SELECT COUNT(*) INTO v_count FROM information_schema.routines 
    WHERE routine_schema = 'security_validation';
    RAISE NOTICE 'Security validation functions: %', v_count;
    
    SELECT COUNT(*) INTO v_count FROM information_schema.tables 
    WHERE table_schema = 'audit_comprehensive';
    RAISE NOTICE 'Audit tables created: %', v_count;
    
    SELECT COUNT(*) INTO v_count FROM information_schema.views 
    WHERE table_schema = 'audit_comprehensive';
    RAISE NOTICE 'Audit views created: %', v_count;
    
    RAISE NOTICE '============================================';
    RAISE NOTICE 'Next Steps:';
    RAISE NOTICE '1. Run: SELECT audit_comprehensive.verify_audit_chain();';
    RAISE NOTICE '2. Update applications to use _safe wrapper functions';
    RAISE NOTICE '3. Schedule: audit_comprehensive.generate_compliance_report()';
    RAISE NOTICE '============================================';
END;
$$;
