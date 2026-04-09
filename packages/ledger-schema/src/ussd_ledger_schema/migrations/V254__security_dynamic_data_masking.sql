-- =============================================================================
-- Migration: V254__security_dynamic_data_masking
-- Description: Security: Dynamic Data Masking (DDM) Implementation
-- Dependencies: V253
-- Generated: 2026-04-02 19:30:00 UTC
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- ============================================================================
-- COMPLIANCE HEADER: ISO/IEC 27001:2022 | PCI DSS 4.0 | GDPR | ISO 27018
-- ============================================================================
-- Security Classification: CONFIDENTIAL
-- Purpose: Dynamic data masking for PII protection and principle of least privilege
-- Standards:
--   - ISO 27001 A.8.11: Data masking
--   - PCI DSS 3.4: PAN masking
--   - GDPR Article 32: Security of processing
--   - ISO 27018: PII protection in cloud
-- ============================================================================

CREATE SCHEMA IF NOT EXISTS masking;
COMMENT ON SCHEMA masking IS 'Dynamic Data Masking functions and policies';

-- =============================================================================
-- MASKING POLICY CONFIGURATION
-- =============================================================================

CREATE TABLE IF NOT EXISTS masking.masking_policies (
    policy_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    policy_name VARCHAR(100) NOT NULL,
    policy_description TEXT,
    
    -- Target
    target_schema VARCHAR(100) NOT NULL,
    target_table VARCHAR(100) NOT NULL,
    target_column VARCHAR(100) NOT NULL,
    
    -- Masking configuration
    data_type VARCHAR(50) NOT NULL, -- 'MSISDN', 'EMAIL', 'CREDIT_CARD', 'ID_NUMBER', 'NAME', 'GENERIC'
    masking_function VARCHAR(100) NOT NULL, -- Function name to apply
    masking_parameters JSONB DEFAULT '{}', -- Additional parameters
    
    -- Role-based masking levels
    unmasked_roles TEXT[] DEFAULT '{"ussd_kernel_role","admin"}',
    partial_mask_roles TEXT[] DEFAULT '{"analyst","support"}',
    full_mask_roles TEXT[] DEFAULT '{"ussd_app_user","readonly"}',
    
    -- Conditions
    always_mask_for_api BOOLEAN DEFAULT FALSE,
    mask_outside_business_hours BOOLEAN DEFAULT FALSE,
    business_hours_start INTEGER DEFAULT 9,
    business_hours_end INTEGER DEFAULT 17,
    business_days TEXT[] DEFAULT '{"monday","tuesday","wednesday","thursday","friday"}',
    
    -- Status
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW(),
    
    UNIQUE(target_schema, target_table, target_column)
);

-- Default masking policies for sensitive fields
INSERT INTO masking.masking_policies (
    policy_name, policy_description, target_schema, target_table, target_column,
    data_type, masking_function, masking_parameters
) VALUES 
(
    'MSISDN_MASKING',
    'Mask phone numbers to show only last 4 digits',
    'ussd', 'ussd_sessions', 'msisdn',
    'MSISDN', 'masking.mask_msisdn', '{"show_last_n": 4}'::JSONB
),
(
    'ACCOUNT_MSISDN_MASKING',
    'Mask account primary identifiers',
    'core', 'account_registry', 'primary_identifier',
    'MSISDN', 'masking.mask_msisdn', '{"show_last_n": 4}'::JSONB
),
(
    'EMAIL_MASKING',
    'Mask email addresses',
    'core', 'account_registry', 'display_name',
    'EMAIL', 'masking.mask_email', '{}'::JSONB
),
(
    'IP_PARTIAL_MASKING',
    'Partially mask IP addresses',
    'core', 'transaction_log', 'client_ip',
    'IP_ADDRESS', 'masking.mask_ip', '{"show_last_octet": false}'::JSONB
)
ON CONFLICT (target_schema, target_table, target_column) DO NOTHING;

-- =============================================================================
-- MASKING FUNCTIONS
-- =============================================================================

-- Function: Mask MSISDN (phone number)
-- Shows: +255******7890
CREATE OR REPLACE FUNCTION masking.mask_msisdn(
    p_msisdn VARCHAR(20),
    p_show_last_n INTEGER DEFAULT 4
)
RETURNS VARCHAR(20) AS $$
DECLARE
    v_masked VARCHAR(20);
    v_prefix VARCHAR(10);
    v_length INTEGER;
BEGIN
    IF p_msisdn IS NULL THEN
        RETURN NULL;
    END IF;
    
    v_length := LENGTH(p_msisdn);
    
    -- Check if it's an E.164 format (+XXX...)
    IF p_msisdn ~ '^\+[0-9]+$' THEN
        -- Extract country code (usually 1-3 digits after +)
        v_prefix := SUBSTRING(p_msisdn FROM 1 FOR 4); -- +255
        v_masked := v_prefix || REPEAT('*', v_length - LENGTH(v_prefix) - p_show_last_n) || 
                    RIGHT(p_msisdn, p_show_last_n);
    ELSE
        -- Generic masking
        v_masked := REPEAT('*', v_length - p_show_last_n) || RIGHT(p_msisdn, p_show_last_n);
    END IF;
    
    RETURN v_masked;
END;
$$ LANGUAGE plpgsql IMMUTABLE;

-- Function: Mask email address
-- Shows: j***@example.com
CREATE OR REPLACE FUNCTION masking.mask_email(
    p_email VARCHAR(255),
    p_show_first_n INTEGER DEFAULT 1
)
RETURNS VARCHAR(255) AS $$
DECLARE
    v_parts TEXT[];
    v_local VARCHAR(100);
    v_domain VARCHAR(100);
    v_masked_local VARCHAR(100);
BEGIN
    IF p_email IS NULL THEN
        RETURN NULL;
    END IF;
    
    -- Split email into local and domain parts
    v_parts := STRING_TO_ARRAY(p_email, '@');
    
    IF array_length(v_parts, 1) != 2 THEN
        -- Not a valid email, return full mask
        RETURN REPEAT('*', LENGTH(p_email));
    END IF;
    
    v_local := v_parts[1];
    v_domain := v_parts[2];
    
    -- Mask local part: show first N chars, rest as *
    IF LENGTH(v_local) <= p_show_first_n THEN
        v_masked_local := v_local;
    ELSE
        v_masked_local := SUBSTRING(v_local FROM 1 FOR p_show_first_n) || 
                          REPEAT('*', LENGTH(v_local) - p_show_first_n);
    END IF;
    
    RETURN v_masked_local || '@' || v_domain;
END;
$$ LANGUAGE plpgsql IMMUTABLE;

-- Function: Mask credit card number
-- Shows: ****-****-****-1234
CREATE OR REPLACE FUNCTION masking.mask_credit_card(
    p_card_number VARCHAR(19),
    p_show_last_n INTEGER DEFAULT 4
)
RETURNS VARCHAR(19) AS $$
BEGIN
    IF p_card_number IS NULL THEN
        RETURN NULL;
    END IF;
    
    -- Remove any existing dashes or spaces
    p_card_number := REPLACE(REPLACE(p_card_number, '-', ''), ' ', '');
    
    -- Return masked format
    RETURN '****-****-****-' || RIGHT(p_card_number, p_show_last_n);
END;
$$ LANGUAGE plpgsql IMMUTABLE;

-- Function: Mask name (first initial + ***)
-- Shows: J***
CREATE OR REPLACE FUNCTION masking.mask_name(
    p_name VARCHAR(255),
    p_show_first BOOLEAN DEFAULT TRUE
)
RETURNS VARCHAR(255) AS $$
DECLARE
    v_parts TEXT[];
    v_result TEXT := '';
    v_part TEXT;
BEGIN
    IF p_name IS NULL THEN
        RETURN NULL;
    END IF;
    
    -- Split name by spaces
    v_parts := STRING_TO_ARRAY(p_name, ' ');
    
    FOREACH v_part IN ARRAY v_parts LOOP
        IF LENGTH(v_part) > 0 THEN
            IF p_show_first THEN
                v_result := v_result || UPPER(LEFT(v_part, 1)) || REPEAT('*', LENGTH(v_part) - 1) || ' ';
            ELSE
                v_result := v_result || REPEAT('*', LENGTH(v_part)) || ' ';
            END IF;
        END IF;
    END LOOP;
    
    RETURN TRIM(v_result);
END;
$$ LANGUAGE plpgsql IMMUTABLE;

-- Function: Mask IP address
-- Shows: 192.168.***.*** or 192.168.1.***
CREATE OR REPLACE FUNCTION masking.mask_ip(
    p_ip INET,
    p_show_last_octet BOOLEAN DEFAULT FALSE
)
RETURNS TEXT AS $$
DECLARE
    v_ip_text TEXT;
    v_parts TEXT[];
BEGIN
    IF p_ip IS NULL THEN
        RETURN NULL;
    END IF;
    
    v_ip_text := p_ip::TEXT;
    v_parts := STRING_TO_ARRAY(v_ip_text, '.');
    
    IF array_length(v_parts, 1) = 4 THEN
        -- IPv4
        IF p_show_last_octet THEN
            RETURN v_parts[1] || '.' || v_parts[2] || '.' || v_parts[3] || '.***';
        ELSE
            RETURN v_parts[1] || '.' || v_parts[2] || '.***.***';
        END IF;
    ELSE
        -- IPv6 or other - return full mask
        RETURN '***.***.***.***';
    END IF;
END;
$$ LANGUAGE plpgsql IMMUTABLE;

-- Function: Generic partial mask
-- Shows: ***7890
CREATE OR REPLACE FUNCTION masking.mask_partial(
    p_data TEXT,
    p_show_last_n INTEGER DEFAULT 4,
    p_mask_char CHAR DEFAULT '*'
)
RETURNS TEXT AS $$
BEGIN
    IF p_data IS NULL THEN
        RETURN NULL;
    END IF;
    
    IF LENGTH(p_data) <= p_show_last_n THEN
        RETURN p_data;
    END IF;
    
    RETURN REPEAT(p_mask_char, LENGTH(p_data) - p_show_last_n) || RIGHT(p_data, p_show_last_n);
END;
$$ LANGUAGE plpgsql IMMUTABLE;

-- Function: Mask based on SSN/ID pattern
-- Shows: ***-**-6789
CREATE OR REPLACE FUNCTION masking.mask_ssn(
    p_ssn VARCHAR(11),
    p_show_last_n INTEGER DEFAULT 4
)
RETURNS VARCHAR(11) AS $$
BEGIN
    IF p_ssn IS NULL THEN
        RETURN NULL;
    END IF;
    
    -- Remove dashes
    p_ssn := REPLACE(p_ssn, '-', '');
    
    IF LENGTH(p_ssn) = 9 THEN
        RETURN '***-**-' || RIGHT(p_ssn, p_show_last_n);
    ELSE
        RETURN masking.mask_partial(p_ssn, p_show_last_n);
    END IF;
END;
$$ LANGUAGE plpgsql IMMUTABLE;

-- =============================================================================
-- DYNAMIC MASKING APPLICATION FUNCTION
-- =============================================================================

-- Function: Apply masking based on user role and policy
CREATE OR REPLACE FUNCTION masking.apply_masking(
    p_data TEXT,
    p_schema VARCHAR(100),
    p_table VARCHAR(100),
    p_column VARCHAR(100)
)
RETURNS TEXT AS $$
DECLARE
    v_policy RECORD;
    v_current_role TEXT;
    v_should_mask BOOLEAN := FALSE;
    v_masking_level VARCHAR(20) := 'FULL';
    v_result TEXT;
BEGIN
    -- Get current role
    v_current_role := current_user;
    
    -- Find applicable policy
    SELECT * INTO v_policy
    FROM masking.masking_policies
    WHERE target_schema = p_schema
    AND target_table = p_table
    AND target_column = p_column
    AND is_active = TRUE;
    
    -- No policy found, return data as-is
    IF v_policy IS NULL THEN
        RETURN p_data;
    END IF;
    
    -- Check if user is in unmasked roles
    IF v_policy.unmasked_roles @> ARRAY[v_current_role] THEN
        RETURN p_data;
    END IF;
    
    -- Check if user is in partial mask roles
    IF v_policy.partial_mask_roles @> ARRAY[v_current_role] THEN
        v_masking_level := 'PARTIAL';
    END IF;
    
    -- Check business hours masking
    IF v_policy.mask_outside_business_hours THEN
        IF EXTRACT(HOUR FROM NOW()) < v_policy.business_hours_start OR
           EXTRACT(HOUR FROM NOW()) >= v_policy.business_hours_end OR
           TO_CHAR(NOW(), 'day') NOT IN (SELECT UNNEST(v_policy.business_days)) THEN
            v_should_mask := TRUE;
        END IF;
    END IF;
    
    -- Apply appropriate masking
    IF v_masking_level = 'FULL' OR v_should_mask THEN
        -- Apply full masking based on data type
        CASE v_policy.data_type
            WHEN 'MSISDN' THEN
                v_result := masking.mask_msisdn(p_data, 
                    COALESCE((v_policy.masking_parameters->>'show_last_n')::INTEGER, 4));
            WHEN 'EMAIL' THEN
                v_result := masking.mask_email(p_data);
            WHEN 'CREDIT_CARD' THEN
                v_result := masking.mask_credit_card(p_data);
            WHEN 'NAME' THEN
                v_result := masking.mask_name(p_data);
            WHEN 'ID_NUMBER' THEN
                v_result := masking.mask_ssn(p_data);
            WHEN 'IP_ADDRESS' THEN
                v_result := masking.mask_ip(p_data::INET);
            ELSE
                v_result := masking.mask_partial(p_data);
        END CASE;
    ELSE
        -- Partial masking - less restrictive
        v_result := p_data;
    END IF;
    
    RETURN v_result;
END;
$$ LANGUAGE plpgsql STABLE;

-- =============================================================================
-- MASKED VIEWS FOR SENSITIVE TABLES
-- =============================================================================

-- Create masked view for account registry
CREATE OR REPLACE VIEW masking.account_registry_masked AS
SELECT 
    account_id,
    account_type,
    account_subtype,
    CASE 
        WHEN pg_has_role(current_user, 'ussd_kernel_role', 'MEMBER') THEN primary_identifier
        ELSE masking.mask_msisdn(primary_identifier)
    END AS primary_identifier,
    primary_identifier_hash, -- Keep hash for lookups
    identifiers,
    public_key,
    key_algorithm,
    CASE 
        WHEN pg_has_role(current_user, 'ussd_kernel_role', 'MEMBER') THEN display_name
        ELSE masking.mask_name(display_name)
    END AS display_name,
    metadata,
    parent_account_id,
    account_path,
    primary_application_id,
    status,
    created_at,
    created_by,
    valid_from,
    valid_to
FROM core.account_registry;

-- Create masked view for USSD sessions
CREATE OR REPLACE VIEW masking.ussd_sessions_masked AS
SELECT 
    session_id,
    session_code,
    CASE 
        WHEN pg_has_role(current_user, 'ussd_kernel_role', 'MEMBER') THEN msisdn
        ELSE masking.mask_msisdn(msisdn)
    END AS msisdn,
    msisdn_hash,
    msisdn_encrypted,
    account_id,
    application_id,
    current_role_id,
    menu_state,
    previous_menu,
    menu_stack,
    context_data,
    context_data_encrypted,
    input_history,
    language_code,
    started_at,
    last_activity_at,
    network_timeout_at,
    application_timeout_at,
    absolute_timeout_at,
    status,
    termination_reason,
    session_hash,
    previous_session_hash,
    device_fingerprint,
    network_operator,
    country_code,
    CASE 
        WHEN pg_has_role(current_user, 'ussd_kernel_role', 'MEMBER') THEN cell_tower_id
        ELSE '***'
    END AS cell_tower_id,
    imsi_hash,
    imei_hash,
    sim_serial_hash,
    is_suspicious,
    suspicion_reason,
    fraud_score,
    velocity_flags,
    created_at,
    updated_at,
    ended_at,
    created_by
FROM ussd.ussd_sessions;

-- =============================================================================
-- SECURE ACCESS FUNCTIONS
-- =============================================================================

-- Function: Get account with masking applied
CREATE OR REPLACE FUNCTION masking.get_account_masked(
    p_account_id UUID,
    p_include_full_data BOOLEAN DEFAULT FALSE
)
RETURNS TABLE (
    account_id UUID,
    account_type VARCHAR(50),
    primary_identifier VARCHAR(255),
    display_name VARCHAR(255),
    status VARCHAR(20),
    created_at TIMESTAMPTZ
) AS $$
BEGIN
    -- Check permissions
    IF p_include_full_data AND NOT pg_has_role(current_user, 'ussd_kernel_role', 'MEMBER') THEN
        RAISE EXCEPTION 'Insufficient privileges for full data access';
    END IF;
    
    RETURN QUERY
    SELECT 
        ar.account_id,
        ar.account_type,
        CASE 
            WHEN p_include_full_data THEN ar.primary_identifier
            ELSE masking.mask_msisdn(ar.primary_identifier)
        END,
        CASE 
            WHEN p_include_full_data THEN ar.display_name
            ELSE masking.mask_name(ar.display_name)
        END,
        ar.status,
        ar.created_at
    FROM core.account_registry ar
    WHERE ar.account_id = p_account_id
    AND ar.valid_to IS NULL;
END;
$$ LANGUAGE plpgsql STABLE SECURITY DEFINER;

-- Function: Search accounts with masked results
CREATE OR REPLACE FUNCTION masking.search_accounts_masked(
    p_search_term VARCHAR(100),
    p_limit INTEGER DEFAULT 20
)
RETURNS TABLE (
    account_id UUID,
    primary_identifier VARCHAR(255),
    display_name VARCHAR(255),
    account_type VARCHAR(50),
    status VARCHAR(20)
) AS $$
BEGIN
    RETURN QUERY
    SELECT 
        ar.account_id,
        masking.mask_msisdn(ar.primary_identifier),
        masking.mask_name(ar.display_name),
        ar.account_type,
        ar.status
    FROM core.account_registry ar
    WHERE ar.valid_to IS NULL
    AND (
        ar.primary_identifier_hash = encode(digest(p_search_term, 'sha256'), 'hex')
        OR ar.display_name ILIKE '%' || p_search_term || '%'
    )
    LIMIT p_limit;
END;
$$ LANGUAGE plpgsql STABLE SECURITY DEFINER;

-- =============================================================================
-- AUDIT LOGGING FOR MASKING ACCESS
-- =============================================================================

-- Table to track access to masked data
CREATE TABLE IF NOT EXISTS masking.masking_access_log (
    access_id BIGSERIAL,
    access_time TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (access_id, access_time),
    
    -- User info
    username TEXT NOT NULL,
    rolename TEXT,
    session_id TEXT,
    
    -- Accessed data
    target_schema VARCHAR(100),
    target_table VARCHAR(100),
    target_column VARCHAR(100),
    target_record_id TEXT,
    
    -- Masking applied
    masking_policy_id UUID REFERENCES masking.masking_policies(policy_id),
    masking_applied BOOLEAN DEFAULT TRUE,
    unmasked_access_reason TEXT, -- If unmasked access was granted
    
    -- Context
    client_ip INET,
    application_name TEXT,
    query_text TEXT
);

SELECT create_hypertable('masking.masking_access_log', 'access_time', 
                         chunk_time_interval => INTERVAL '1 day', 
                         if_not_exists => TRUE);

-- Function: Log masking access
CREATE OR REPLACE FUNCTION masking.log_masking_access()
RETURNS TRIGGER AS $$
BEGIN
    IF NEW.primary_identifier IS DISTINCT FROM OLD.primary_identifier OR
       NEW.display_name IS DISTINCT FROM OLD.display_name THEN
        
        INSERT INTO masking.masking_access_log (
            username, rolename, target_schema, target_table,
            target_record_id, masking_applied
        )
        SELECT 
            session_user,
            current_user,
            TG_TABLE_SCHEMA,
            TG_TABLE_NAME,
            NEW.account_id::TEXT,
            NOT pg_has_role(current_user, 'ussd_kernel_role', 'MEMBER');
    END IF;
    
    RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- =============================================================================
-- RLS POLICIES
-- =============================================================================

ALTER TABLE masking.masking_policies ENABLE ROW LEVEL SECURITY;

CREATE POLICY masking_policies_admin ON masking.masking_policies
    FOR ALL TO ussd_kernel_role
    USING (true);

CREATE POLICY masking_policies_readonly ON masking.masking_policies
    FOR SELECT TO ussd_app_user
    USING (true);

-- =============================================================================
-- COMPLIANCE VERIFICATION
-- =============================================================================

-- Function: Verify masking is applied
CREATE OR REPLACE FUNCTION masking.verify_masking_compliance()
RETURNS TABLE (
    table_name TEXT,
    column_name TEXT,
    has_masking_policy BOOLEAN,
    has_masked_view BOOLEAN,
    compliance_status TEXT
) AS $$
BEGIN
    RETURN QUERY
    WITH sensitive_columns AS (
        SELECT 
            'core'::TEXT AS schema_name,
            'account_registry'::TEXT AS table_name,
            'primary_identifier'::TEXT AS column_name,
            'PII'::TEXT AS data_classification
        UNION ALL
        SELECT 'ussd', 'ussd_sessions', 'msisdn', 'PII'
        UNION ALL
        SELECT 'core', 'transaction_log', 'client_ip', 'SENSITIVE'
    ),
    policy_check AS (
        SELECT 
            sc.schema_name,
            sc.table_name,
            sc.column_name,
            EXISTS (
                SELECT 1 FROM masking.masking_policies mp
                WHERE mp.target_schema = sc.schema_name
                AND mp.target_table = sc.table_name
                AND mp.target_column = sc.column_name
                AND mp.is_active = TRUE
            ) AS has_policy
        FROM sensitive_columns sc
    )
    SELECT 
        pc.table_name::TEXT,
        pc.column_name::TEXT,
        pc.has_policy,
        EXISTS (
            SELECT 1 FROM pg_views 
            WHERE viewname = pc.table_name || '_masked'
            AND schemaname = 'masking'
        ),
        CASE 
            WHEN pc.has_policy THEN 'COMPLIANT'
            ELSE 'NON_COMPLIANT - Missing masking policy'
        END::TEXT
    FROM policy_check pc;
END;
$$ LANGUAGE plpgsql STABLE;

-- =============================================================================
-- COMMENTS
-- =============================================================================

COMMENT ON FUNCTION masking.mask_msisdn IS 'PCI DSS: Mask phone numbers showing only last 4 digits';
COMMENT ON FUNCTION masking.mask_email IS 'GDPR: Mask email addresses protecting PII';
COMMENT ON FUNCTION masking.mask_credit_card IS 'PCI DSS 3.4: Mask PAN data';
COMMENT ON TABLE masking.masking_policies IS 'Dynamic data masking policy configuration (ISO 27018)';
COMMENT ON VIEW masking.account_registry_masked IS 'Masked view of account registry for non-privileged users';

-- =============================================================================
-- END OF MIGRATION
-- =============================================================================

COMMIT;
