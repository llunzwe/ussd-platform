-- =============================================================================
-- Migration: V261__gdpr_compliance_framework
-- Description: GDPR Compliance Framework - Data Subject Rights Implementation
-- Compliance: GDPR Articles 15-22, 25, 30, 32
-- Standards: EU GDPR 2016/679, ISO 27001:2022 A.18.1
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = true;

BEGIN;

-- =============================================================================
-- SECTION 1: GDPR SCHEMA
-- =============================================================================

CREATE SCHEMA IF NOT EXISTS gdpr;
COMMENT ON SCHEMA gdpr IS 'GDPR compliance framework for data subject rights management (EU 2016/679)';

-- =============================================================================
-- SECTION 2: DATA SUBJECT REGISTRY
-- =============================================================================

CREATE TABLE IF NOT EXISTS gdpr.data_subjects (
    subject_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    -- Identification
    account_id UUID REFERENCES core.account_registry(account_id),
    external_reference VARCHAR(255),
    subject_type VARCHAR(50) NOT NULL DEFAULT 'INDIVIDUAL', -- INDIVIDUAL, MINOR, REPRESENTATIVE
    
    -- Contact for data subject requests
    primary_email VARCHAR(255),
    primary_phone VARCHAR(50),
    postal_address JSONB,
    
    -- Legal basis
    legal_basis VARCHAR(50) NOT NULL, -- CONSENT, CONTRACT, LEGAL_OBLIGATION, VITAL_INTEREST, PUBLIC_TASK, LEGITIMATE_INTEREST
    legal_basis_details JSONB,
    
    -- Consent management
    consent_given BOOLEAN DEFAULT FALSE,
    consent_date TIMESTAMPTZ,
    consent_version VARCHAR(20),
    consent_document_url TEXT,
    consent_withdrawn_at TIMESTAMPTZ,
    consent_withdrawal_method VARCHAR(50),
    
    -- Special categories (Article 9)
    is_special_category BOOLEAN DEFAULT FALSE,
    special_category_types VARCHAR(50)[], -- HEALTH, BIOMETRIC, GENETIC, etc.
    
    -- Processing restrictions
    processing_restricted BOOLEAN DEFAULT FALSE,
    restriction_reason TEXT,
    restriction_applied_at TIMESTAMPTZ,
    restriction_lifted_at TIMESTAMPTZ,
    
    -- Status
    subject_status VARCHAR(20) DEFAULT 'ACTIVE', -- ACTIVE, DECEASED, ERASED, RESTRICTED
    
    -- Metadata
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW(),
    created_by UUID,
    updated_by UUID,
    
    -- Constraints
    CONSTRAINT valid_legal_basis CHECK (legal_basis IN (
        'CONSENT', 'CONTRACT', 'LEGAL_OBLIGATION', 'VITAL_INTEREST', 
        'PUBLIC_TASK', 'LEGITIMATE_INTEREST'
    )),
    CONSTRAINT valid_subject_type CHECK (subject_type IN (
        'INDIVIDUAL', 'MINOR', 'REPRESENTATIVE', 'LEGAL_GUARDIAN'
    )),
    CONSTRAINT valid_subject_status CHECK (subject_status IN (
        'ACTIVE', 'DECEASED', 'ERASED', 'RESTRICTED', 'PENDING_VERIFICATION'
    ))
);

CREATE INDEX IF NOT EXISTS idx_gdpr_subjects_account ON gdpr.data_subjects(account_id);
CREATE INDEX IF NOT EXISTS idx_gdpr_subjects_email ON gdpr.data_subjects(primary_email);
CREATE INDEX IF NOT EXISTS idx_gdpr_subjects_consent ON gdpr.data_subjects(consent_given, consent_date);
CREATE INDEX IF NOT EXISTS idx_gdpr_subjects_status ON gdpr.data_subjects(subject_status);
CREATE UNIQUE INDEX IF NOT EXISTS idx_gdpr_subjects_unique_account ON gdpr.data_subjects(account_id) WHERE account_id IS NOT NULL;

COMMENT ON TABLE gdpr.data_subjects IS 
'Registry of data subjects and their consent/legal basis status (GDPR Article 6, 7)';

-- =============================================================================
-- SECTION 3: DATA SUBJECT REQUESTS (DSR)
-- =============================================================================

CREATE TABLE IF NOT EXISTS gdpr.data_subject_requests (
    request_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    -- Request identification
    request_reference VARCHAR(100) UNIQUE NOT NULL,
    subject_id UUID NOT NULL REFERENCES gdpr.data_subjects(subject_id),
    
    -- Request details
    request_type VARCHAR(50) NOT NULL, -- ACCESS, RECTIFICATION, ERASURE, RESTRICTION, PORTABILITY, OBJECTION
    request_status VARCHAR(50) DEFAULT 'PENDING', -- PENDING, VERIFICATION_REQUIRED, IN_PROGRESS, COMPLETED, REJECTED, PARTIAL
    
    -- Request content
    request_description TEXT,
    request_scope JSONB, -- Tables, fields, date ranges
    specific_data_points TEXT[],
    
    -- Verification
    identity_verification_method VARCHAR(50), -- EMAIL, DOCUMENT, PHONE, IN_PERSON
    identity_verified BOOLEAN DEFAULT FALSE,
    identity_verified_at TIMESTAMPTZ,
    identity_verified_by UUID,
    verification_documents JSONB,
    
    -- Processing
    assigned_to UUID,
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    deadline_at TIMESTAMPTZ NOT NULL, -- 30 days from receipt (Article 12.3)
    extension_requested BOOLEAN DEFAULT FALSE,
    extension_reason TEXT,
    extended_deadline_at TIMESTAMPTZ,
    
    -- Results
    result_summary JSONB,
    records_provided INTEGER,
    records_erased INTEGER,
    records_rectified INTEGER,
    records_restricted INTEGER,
    data_format VARCHAR(20), -- JSON, CSV, XML, PDF
    download_url TEXT,
    download_expires_at TIMESTAMPTZ,
    
    -- Rejection (if applicable)
    rejection_reason TEXT,
    rejection_basis VARCHAR(100), -- Legal basis for rejection
    
    -- Legal holds check
    legal_hold_checked BOOLEAN DEFAULT FALSE,
    legal_hold_conflicts JSONB, -- Any legal holds preventing full compliance
    
    -- Communication
    confirmation_sent BOOLEAN DEFAULT FALSE,
    confirmation_sent_at TIMESTAMPTZ,
    completion_sent BOOLEAN DEFAULT FALSE,
    completion_sent_at TIMESTAMPTZ,
    
    -- Audit
    created_at TIMESTAMPTZ DEFAULT NOW(),
    created_by UUID,
    updated_at TIMESTAMPTZ DEFAULT NOW(),
    updated_by UUID,
    
    -- Constraints
    CONSTRAINT valid_request_type CHECK (request_type IN (
        'ACCESS', 'RECTIFICATION', 'ERASURE', 'RESTRICTION', 
        'PORTABILITY', 'OBJECTION', 'AUTOMATED_DECISION_CONTEST'
    )),
    CONSTRAINT valid_request_status CHECK (request_status IN (
        'PENDING', 'VERIFICATION_REQUIRED', 'IN_PROGRESS', 'COMPLETED',
        'REJECTED', 'PARTIAL', 'ESCALATED', 'ON_HOLD'
    )),
    CONSTRAINT valid_verification_method CHECK (identity_verification_method IN (
        'EMAIL', 'DOCUMENT', 'PHONE', 'IN_PERSON', 'VIDEO_CALL', 'BANK_TRANSFER'
    )),
    CONSTRAINT deadline_after_created CHECK (deadline_at > created_at)
);

CREATE INDEX IF NOT EXISTS idx_gdpr_requests_subject ON gdpr.data_subject_requests(subject_id);
CREATE INDEX IF NOT EXISTS idx_gdpr_requests_status ON gdpr.data_subject_requests(request_status);
CREATE INDEX IF NOT EXISTS idx_gdpr_requests_deadline ON gdpr.data_subject_requests(deadline_at);
CREATE INDEX IF NOT EXISTS idx_gdpr_requests_type ON gdpr.data_subject_requests(request_type, request_status);
CREATE INDEX IF NOT EXISTS idx_gdpr_requests_created ON gdpr.data_subject_requests(created_at);

COMMENT ON TABLE gdpr.data_subject_requests IS 
'Log of all data subject requests and their processing status (GDPR Articles 15-22)';

-- =============================================================================
-- SECTION 4: PROCESSING ACTIVITIES (Article 30)
-- =============================================================================

CREATE TABLE IF NOT EXISTS gdpr.processing_activities (
    activity_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    -- Activity details
    activity_name VARCHAR(200) NOT NULL,
    activity_description TEXT,
    activity_purpose TEXT NOT NULL,
    
    -- Data controller info
    controller_name VARCHAR(200) NOT NULL,
    controller_contact JSONB,
    dpo_contact JSONB, -- Data Protection Officer
    
    -- Processing details
    legal_basis VARCHAR(50) NOT NULL,
    legitimate_interest_assessment JSONB, -- If LEGITIMATE_INTEREST basis
    data_categories TEXT[],
    data_subject_categories TEXT[],
    
    -- Recipients
    internal_recipients TEXT[],
    external_recipients JSONB, -- Third parties, processors
    international_transfers JSONB, -- Countries, safeguards
    
    -- Retention
    retention_period VARCHAR(100),
    retention_justification TEXT,
    erasure_policy TEXT,
    
    -- Security
    security_measures TEXT[],
    encryption_status VARCHAR(50),
    
    -- DPIA (Data Protection Impact Assessment)
    dpia_required BOOLEAN DEFAULT FALSE,
    dpia_completed BOOLEAN DEFAULT FALSE,
    dpia_document_url TEXT,
    dpia_risk_level VARCHAR(20), -- LOW, MEDIUM, HIGH
    
    -- Status
    is_active BOOLEAN DEFAULT TRUE,
    review_date DATE,
    last_reviewed_at TIMESTAMPTZ,
    last_reviewed_by UUID,
    
    -- Metadata
    created_at TIMESTAMPTZ DEFAULT NOW(),
    created_by UUID,
    updated_at TIMESTAMPTZ DEFAULT NOW(),
    updated_by UUID
);

COMMENT ON TABLE gdpr.processing_activities IS 
'Record of processing activities (GDPR Article 30 - ROPA)';

-- Link processing activities to tables
CREATE TABLE IF NOT EXISTS gdpr.processing_activity_tables (
    link_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    activity_id UUID REFERENCES gdpr.processing_activities(activity_id) ON DELETE CASCADE,
    schema_name VARCHAR(100) NOT NULL,
    table_name VARCHAR(100) NOT NULL,
    column_names TEXT[],
    processing_purpose TEXT,
    is_mandatory BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_gdpr_proc_tables_activity ON gdpr.processing_activity_tables(activity_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_gdpr_proc_tables_unique ON gdpr.processing_activity_tables(activity_id, schema_name, table_name);

-- =============================================================================
-- SECTION 5: CONSENT MANAGEMENT
-- =============================================================================

CREATE TABLE IF NOT EXISTS gdpr.consent_records (
    consent_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    subject_id UUID NOT NULL REFERENCES gdpr.data_subjects(subject_id) ON DELETE CASCADE,
    
    -- Consent details
    consent_type VARCHAR(100) NOT NULL, -- MARKETING, ANALYTICS, THIRD_PARTY, etc.
    consent_version VARCHAR(20) NOT NULL,
    consent_language VARCHAR(10) DEFAULT 'en',
    
    -- Consent status
    consent_given BOOLEAN NOT NULL,
    consent_timestamp TIMESTAMPTZ DEFAULT NOW(),
    consent_method VARCHAR(50), -- WEB_FORM, MOBILE_APP, EMAIL, SMS, VERBAL
    
    -- Withdrawal
    withdrawn BOOLEAN DEFAULT FALSE,
    withdrawn_at TIMESTAMPTZ,
    withdrawal_method VARCHAR(50),
    withdrawal_reason TEXT,
    
    -- Proof
    ip_address INET,
    user_agent TEXT,
    consent_record_hash VARCHAR(64), -- Hash of consent record for proof
    consent_document_url TEXT,
    
    -- Granular consent
    granular_consents JSONB, -- {"email": true, "sms": false, "phone": false}
    
    -- Metadata
    created_at TIMESTAMPTZ DEFAULT NOW(),
    created_by UUID,
    expires_at TIMESTAMPTZ,
    
    CONSTRAINT valid_consent_method CHECK (consent_method IN (
        'WEB_FORM', 'MOBILE_APP', 'EMAIL', 'SMS', 'PHONE', 'VERBAL', 'WRITTEN'
    ))
);

CREATE INDEX IF NOT EXISTS idx_gdpr_consent_subject ON gdpr.consent_records(subject_id);
CREATE INDEX IF NOT EXISTS idx_gdpr_consent_type ON gdpr.consent_records(consent_type, consent_given);
CREATE INDEX IF NOT EXISTS idx_gdpr_consent_timestamp ON gdpr.consent_records(consent_timestamp);
CREATE INDEX IF NOT EXISTS idx_gdpr_consent_withdrawn ON gdpr.consent_records(withdrawn, withdrawn_at) WHERE withdrawn = TRUE;

COMMENT ON TABLE gdpr.consent_records IS 
'Detailed consent records with proof of consent (GDPR Article 7)';

-- =============================================================================
-- SECTION 6: DATA ERASURE LOG
-- =============================================================================

CREATE TABLE IF NOT EXISTS gdpr.erasure_log (
    erasure_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    -- Request link
    request_id UUID REFERENCES gdpr.data_subject_requests(request_id),
    subject_id UUID NOT NULL REFERENCES gdpr.data_subjects(subject_id),
    
    -- Erasure details
    erasure_type VARCHAR(50), -- FULL, PARTIAL, ANONYMIZATION
    erasure_method VARCHAR(50), -- DELETION, ANONYMIZATION, PSEUDONYMIZATION
    
    -- What was erased
    schema_name VARCHAR(100),
    table_name VARCHAR(100),
    record_count INTEGER,
    record_identifiers TEXT[], -- Hashed/anonymized identifiers
    
    -- Legal hold check
    legal_hold_checked BOOLEAN DEFAULT FALSE,
    legal_hold_present BOOLEAN DEFAULT FALSE,
    legal_hold_details JSONB,
    
    -- Verification
    verification_method VARCHAR(50),
    verified_by UUID,
    verified_at TIMESTAMPTZ,
    verification_hash VARCHAR(64),
    
    -- Audit
    performed_at TIMESTAMPTZ DEFAULT NOW(),
    performed_by UUID,
    additional_context JSONB
);

CREATE INDEX IF NOT EXISTS idx_gdpr_erasure_subject ON gdpr.erasure_log(subject_id);
CREATE INDEX IF NOT EXISTS idx_gdpr_erasure_request ON gdpr.erasure_log(request_id);
CREATE INDEX IF NOT EXISTS idx_gdpr_erasure_performed ON gdpr.erasure_log(performed_at);

COMMENT ON TABLE gdpr.erasure_log IS 
'Log of all data erasure actions (GDPR Article 17 - Right to be forgotten)';

-- =============================================================================
-- SECTION 7: FUNCTIONS - RIGHT TO ACCESS (Article 15)
-- =============================================================================

CREATE OR REPLACE FUNCTION gdpr.export_data_subject(
    p_subject_id UUID,
    p_format VARCHAR(10) DEFAULT 'JSON'
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = gdpr, core, app, pg_temp
AS $$
DECLARE
    v_subject RECORD;
    v_result JSONB;
    v_account_data JSONB;
    v_transactions JSONB;
    v_audit_trail JSONB;
    v_consent_history JSONB;
    v_processing_activities JSONB;
BEGIN
    -- Get subject information
    SELECT * INTO v_subject FROM gdpr.data_subjects WHERE subject_id = p_subject_id;
    
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Data subject not found: %', p_subject_id;
    END IF;
    
    -- Check legal holds
    IF EXISTS (
        SELECT 1 FROM governance.legal_holds 
        WHERE hold_status = 'ACTIVE' 
        AND account_id = v_subject.account_id
    ) THEN
        RAISE EXCEPTION 'Data subject is under legal hold and cannot be exported';
    END IF;
    
    -- Get account registry data (masked)
    SELECT jsonb_build_object(
        'account_id', ar.account_id,
        'account_type', ar.account_type,
        'status', ar.status,
        'created_at', ar.created_at,
        'metadata', ar.metadata
    ) INTO v_account_data
    FROM core.account_registry ar
    WHERE ar.account_id = v_subject.account_id;
    
    -- Get transaction summary (last 2 years only)
    SELECT jsonb_agg(jsonb_build_object(
        'transaction_id', tl.transaction_id,
        'transaction_type', tl.transaction_type,
        'amount', tl.amount,
        'currency', tl.currency,
        'status', tl.status,
        'committed_at', tl.committed_at
    )) INTO v_transactions
    FROM core.transaction_log tl
    WHERE tl.initiator_account_id = v_subject.account_id
    AND tl.committed_at > NOW() - INTERVAL '2 years'
    LIMIT 1000;
    
    -- Get consent history
    SELECT jsonb_agg(jsonb_build_object(
        'consent_type', cr.consent_type,
        'consent_given', cr.consent_given,
        'consent_timestamp', cr.consent_timestamp,
        'withdrawn', cr.withdrawn,
        'withdrawn_at', cr.withdrawn_at
    )) INTO v_consent_history
    FROM gdpr.consent_records cr
    WHERE cr.subject_id = p_subject_id;
    
    -- Get relevant processing activities
    SELECT jsonb_agg(jsonb_build_object(
        'activity_name', pa.activity_name,
        'legal_basis', pa.legal_basis,
        'purpose', pa.activity_purpose
    )) INTO v_processing_activities
    FROM gdpr.processing_activities pa
    WHERE pa.is_active = TRUE;
    
    -- Build complete export
    v_result := jsonb_build_object(
        'export_metadata', jsonb_build_object(
            'export_id', gen_random_uuid(),
            'subject_id', p_subject_id,
            'export_timestamp', NOW(),
            'export_format', p_format,
            'data_controller', 'USSD Ledger System',
            'retention_period', '2 years for transaction data'
        ),
        'data_subject_information', jsonb_build_object(
            'subject_id', v_subject.subject_id,
            'subject_type', v_subject.subject_type,
            'legal_basis', v_subject.legal_basis,
            'consent_status', jsonb_build_object(
                'consent_given', v_subject.consent_given,
                'consent_date', v_subject.consent_date,
                'consent_withdrawn_at', v_subject.consent_withdrawn_at
            )
        ),
        'account_data', v_account_data,
        'transactions', COALESCE(v_transactions, '[]'::JSONB),
        'consent_history', COALESCE(v_consent_history, '[]'::JSONB),
        'processing_activities', COALESCE(v_processing_activities, '[]'::JSONB),
        'data_sources', jsonb_build_array(
            'core.account_registry',
            'core.transaction_log',
            'gdpr.consent_records',
            'gdpr.processing_activities'
        ),
        'rights_information', jsonb_build_object(
            'right_to_access', 'Exercised via this export',
            'right_to_rectification', 'Contact DPO to request corrections',
            'right_to_erasure', 'Subject to legal holds and retention requirements',
            'right_to_portability', 'Available in JSON format',
            'right_to_object', 'Contact DPO to object to processing',
            'complaint_right', 'Contact your local supervisory authority'
        )
    );
    
    -- Log the export
    INSERT INTO audit_comprehensive.permanent_access_log (
        operation_type,
        operation_subtype,
        target_schema,
        target_table,
        additional_context,
        data_classification
    ) VALUES (
        'EXPORT',
        'GDPR_DATA_SUBJECT_ACCESS',
        'gdpr',
        'data_subjects',
        jsonb_build_object(
            'subject_id', p_subject_id,
            'export_format', p_format
        ),
        'CONFIDENTIAL'
    );
    
    RETURN v_result;
END;
$$;

COMMENT ON FUNCTION gdpr.export_data_subject IS 
'Exports all personal data for a data subject (GDPR Article 15 - Right of Access)';

-- =============================================================================
-- SECTION 8: FUNCTIONS - RIGHT TO ERASURE (Article 17)
-- =============================================================================

CREATE OR REPLACE FUNCTION gdpr.request_erasure(
    p_subject_id UUID,
    p_request_reason TEXT DEFAULT NULL,
    p_verification_documents JSONB DEFAULT NULL
)
RETURNS TABLE (
    erasure_status TEXT,
    records_affected INTEGER,
    legal_hold_conflicts JSONB,
    completion_estimate TIMESTAMPTZ
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = gdpr, core, governance, pg_temp
AS $$
DECLARE
    v_request_id UUID;
    v_request_reference VARCHAR(100);
    v_subject RECORD;
    v_legal_hold_count INTEGER;
    v_legal_holds JSONB;
    v_affected_count INTEGER := 0;
BEGIN
    -- Get subject
    SELECT * INTO v_subject FROM gdpr.data_subjects WHERE subject_id = p_subject_id;
    
    IF NOT FOUND THEN
        erasure_status := 'SUBJECT_NOT_FOUND';
        records_affected := 0;
        legal_hold_conflicts := '[]'::JSONB;
        completion_estimate := NULL;
        RETURN NEXT;
        RETURN;
    END IF;
    
    -- Check for legal holds
    SELECT 
        COUNT(*),
        jsonb_agg(jsonb_build_object(
            'hold_id', lh.hold_id,
            'hold_reason', lh.hold_reason,
            'hold_authority', lh.hold_authority
        ))
    INTO v_legal_hold_count, v_legal_holds
    FROM governance.legal_holds lh
    WHERE lh.account_id = v_subject.account_id
    AND lh.hold_status = 'ACTIVE';
    
    -- Generate request reference
    v_request_reference := 'DSR-ERASURE-' || TO_CHAR(NOW(), 'YYYYMMDD') || '-' || SUBSTRING(MD5(RANDOM()::TEXT), 1, 8);
    
    -- Create DSR record
    INSERT INTO gdpr.data_subject_requests (
        request_reference,
        subject_id,
        request_type,
        request_status,
        request_description,
        request_scope,
        verification_documents,
        deadline_at,
        legal_hold_checked,
        legal_hold_conflicts
    ) VALUES (
        v_request_reference,
        p_subject_id,
        'ERASURE',
        CASE WHEN v_legal_hold_count > 0 THEN 'ON_HOLD' ELSE 'IN_PROGRESS' END,
        p_request_reason,
        jsonb_build_object(
            'account_id', v_subject.account_id,
            'include_transactions', TRUE,
            'include_audit_logs', FALSE, -- Audit logs retained for compliance
            'include_consent_records', TRUE
        ),
        p_verification_documents,
        NOW() + INTERVAL '30 days',
        TRUE,
        COALESCE(v_legal_holds, '[]'::JSONB)
    )
    RETURNING request_id INTO v_request_id;
    
    -- If no legal holds, proceed with erasure
    IF v_legal_hold_count = 0 THEN
        -- Anonymize account registry (don't delete for referential integrity)
        UPDATE core.account_registry
        SET 
            primary_identifier = 'ANONYMIZED-' || SUBSTRING(MD5(account_id::TEXT), 1, 12),
            display_name = 'Anonymized User',
            identifiers = '{}',
            public_key = NULL,
            metadata = jsonb_build_object('anonymized', TRUE, 'anonymized_at', NOW()),
            status = 'ANONYMIZED'
        WHERE account_id = v_subject.account_id;
        
        GET DIAGNOSTICS v_affected_count = ROW_COUNT;
        
        -- Log erasure
        INSERT INTO gdpr.erasure_log (
            request_id,
            subject_id,
            erasure_type,
            erasure_method,
            schema_name,
            table_name,
            record_count,
            legal_hold_checked,
            legal_hold_present,
            performed_by
        ) VALUES (
            v_request_id,
            p_subject_id,
            'PARTIAL',
            'ANONYMIZATION',
            'core',
            'account_registry',
            v_affected_count,
            TRUE,
            FALSE,
            current_user
        );
        
        -- Update subject status
        UPDATE gdpr.data_subjects
        SET subject_status = 'ERASED',
            updated_at = NOW(),
            updated_by = current_user
        WHERE subject_id = p_subject_id;
        
        -- Update request as completed
        UPDATE gdpr.data_subject_requests
        SET request_status = 'COMPLETED',
            completed_at = NOW(),
            records_erased = v_affected_count,
            result_summary = jsonb_build_object(
                'account_anonymized', TRUE,
                'transactions_retained_anonymized', TRUE,
                'audit_logs_retained', TRUE
            )
        WHERE request_id = v_request_id;
        
        erasure_status := 'COMPLETED';
        records_affected := v_affected_count;
        legal_hold_conflicts := '[]'::JSONB;
        completion_estimate := NOW();
    ELSE
        erasure_status := 'ON_HOLD_LEGAL';
        records_affected := 0;
        legal_hold_conflicts := v_legal_holds;
        completion_estimate := NULL;
    END IF;
    
    RETURN NEXT;
END;
$$;

COMMENT ON FUNCTION gdpr.request_erasure IS 
'Processes data subject erasure request with legal hold checks (GDPR Article 17)';

-- =============================================================================
-- SECTION 9: FUNCTIONS - DATA PORTABILITY (Article 20)
-- =============================================================================

CREATE OR REPLACE FUNCTION gdpr.export_portable_data(
    p_subject_id UUID
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = gdpr, core, pg_temp
AS $$
DECLARE
    v_subject RECORD;
    v_portable_data JSONB;
BEGIN
    SELECT * INTO v_subject FROM gdpr.data_subjects WHERE subject_id = p_subject_id;
    
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Data subject not found: %', p_subject_id;
    END IF;
    
    -- Build portable data export (machine-readable, structured format)
    SELECT jsonb_build_object(
        'data_portability_export', jsonb_build_object(
            'version', '1.0',
            'standard', 'GDPR_Article_20',
            'export_date', NOW(),
            'subject_id', p_subject_id
        ),
        'personal_data', jsonb_build_object(
            'account_information', (
                SELECT jsonb_build_object(
                    'account_type', ar.account_type,
                    'account_subtype', ar.account_subtype,
                    'created_at', ar.created_at,
                    'metadata', ar.metadata
                )
                FROM core.account_registry ar
                WHERE ar.account_id = v_subject.account_id
            ),
            'transaction_history', (
                SELECT jsonb_agg(jsonb_build_object(
                    'transaction_date', tl.committed_at,
                    'transaction_type', tl.transaction_type,
                    'amount', tl.amount,
                    'currency', tl.currency,
                    'reference', tl.reference
                ) ORDER BY tl.committed_at)
                FROM core.transaction_log tl
                WHERE tl.initiator_account_id = v_subject.account_id
                AND tl.committed_at > NOW() - INTERVAL '6 years'
            )
        ),
        'processing_context', (
            SELECT jsonb_agg(jsonb_build_object(
                'activity_name', pa.activity_name,
                'purpose', pa.activity_purpose,
                'legal_basis', pa.legal_basis,
                'retention_period', pa.retention_period
            ))
            FROM gdpr.processing_activities pa
            WHERE pa.is_active = TRUE
        )
    ) INTO v_portable_data;
    
    -- Log the export
    INSERT INTO gdpr.data_subject_requests (
        request_reference,
        subject_id,
        request_type,
        request_status,
        completed_at,
        result_summary
    ) VALUES (
        'PORTABILITY-' || TO_CHAR(NOW(), 'YYYYMMDDHH24MISS'),
        p_subject_id,
        'PORTABILITY',
        'COMPLETED',
        NOW(),
        jsonb_build_object('exported', TRUE)
    );
    
    RETURN v_portable_data;
END;
$$;

COMMENT ON FUNCTION gdpr.export_portable_data IS 
'Exports data in machine-readable format for portability (GDPR Article 20)';

-- =============================================================================
-- SECTION 10: FUNCTIONS - RECTIFICATION (Article 16)
-- =============================================================================

CREATE OR REPLACE FUNCTION gdpr.request_rectification(
    p_subject_id UUID,
    p_field_name TEXT,
    p_new_value TEXT,
    p_verification_document TEXT DEFAULT NULL,
    p_rectification_reason TEXT DEFAULT NULL
)
RETURNS TABLE (
    rectification_status BOOLEAN,
    previous_value TEXT,
    change_reference UUID
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = gdpr, core, pg_temp
AS $$
DECLARE
    v_request_id UUID;
    v_subject RECORD;
    v_old_value TEXT;
    v_table_name TEXT;
    v_column_name TEXT;
BEGIN
    SELECT * INTO v_subject FROM gdpr.data_subjects WHERE subject_id = p_subject_id;
    
    IF NOT FOUND THEN
        rectification_status := FALSE;
        previous_value := NULL;
        change_reference := NULL;
        RETURN NEXT;
        RETURN;
    END IF;
    
    -- Parse field name (format: table.column)
    v_table_name := split_part(p_field_name, '.', 1);
    v_column_name := split_part(p_field_name, '.', 2);
    
    -- Get current value
    EXECUTE format('SELECT %I::TEXT FROM core.account_registry WHERE account_id = $1', v_column_name)
    INTO v_old_value
    USING v_subject.account_id;
    
    -- Create rectification request
    INSERT INTO gdpr.data_subject_requests (
        request_reference,
        subject_id,
        request_type,
        request_status,
        request_description,
        verification_documents,
        started_at,
        completed_at,
        result_summary
    ) VALUES (
        'RECTIFY-' || TO_CHAR(NOW(), 'YYYYMMDDHH24MISS'),
        p_subject_id,
        'RECTIFICATION',
        'COMPLETED',
        p_rectification_reason,
        jsonb_build_object('document', p_verification_document),
        NOW(),
        NOW(),
        jsonb_build_object(
            'field', p_field_name,
            'previous_value', 'REDACTED',
            'new_value', 'REDACTED'
        )
    )
    RETURNING request_id INTO v_request_id;
    
    -- Apply rectification
    EXECUTE format('UPDATE core.account_registry SET %I = $1 WHERE account_id = $2', v_column_name)
    USING p_new_value, v_subject.account_id;
    
    -- Log audit
    PERFORM core.log_audit_event(
        'DATA_CHANGE'::VARCHAR(50),
        'INFO'::VARCHAR(20),
        'GDPR_RECTIFICATION'::VARCHAR(100),
        'UPDATE'::VARCHAR(50),
        'SUCCESS'::VARCHAR(20),
        v_subject.account_id,
        'DATA_SUBJECT',
        'core'::VARCHAR(50),
        'account_registry'::VARCHAR(100),
        v_subject.account_id::TEXT,
        jsonb_build_object(v_column_name, v_old_value),
        jsonb_build_object(v_column_name, p_new_value)
    );
    
    rectification_status := TRUE;
    previous_value := v_old_value;
    change_reference := v_request_id;
    
    RETURN NEXT;
END;
$$;

COMMENT ON FUNCTION gdpr.request_rectification IS 
'Processes data subject rectification request (GDPR Article 16)';

-- =============================================================================
-- SECTION 11: CONSENT MANAGEMENT FUNCTIONS
-- =============================================================================

CREATE OR REPLACE FUNCTION gdpr.record_consent(
    p_subject_id UUID,
    p_consent_type VARCHAR(100),
    p_consent_given BOOLEAN,
    p_consent_metadata JSONB DEFAULT '{}',
    p_granular_consents JSONB DEFAULT NULL
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = gdpr, pg_temp
AS $$
DECLARE
    v_consent_id UUID;
    v_consent_hash VARCHAR(64);
    v_ip_address INET;
BEGIN
    -- Get client IP
    BEGIN
        v_ip_address := inet_client_addr();
    EXCEPTION WHEN OTHERS THEN
        v_ip_address := NULL;
    END;
    
    -- Compute consent record hash for proof
    v_consent_hash := encode(digest(
        p_subject_id::TEXT || p_consent_type || p_consent_given::TEXT || NOW()::TEXT,
        'sha256'
    ), 'hex');
    
    INSERT INTO gdpr.consent_records (
        subject_id,
        consent_type,
        consent_given,
        consent_version,
        consent_method,
        ip_address,
        user_agent,
        consent_record_hash,
        granular_consents,
        expires_at
    ) VALUES (
        p_subject_id,
        p_consent_type,
        p_consent_given,
        COALESCE(p_consent_metadata->>'version', '1.0'),
        COALESCE(p_consent_metadata->>'method', 'WEB_FORM'),
        v_ip_address,
        current_setting('application_name', true),
        v_consent_hash,
        p_granular_consents,
        CASE 
            WHEN p_consent_given THEN NOW() + INTERVAL '2 years'
            ELSE NULL
        END
    )
    RETURNING consent_id INTO v_consent_id;
    
    -- Update subject consent status
    IF p_consent_given THEN
        UPDATE gdpr.data_subjects
        SET consent_given = TRUE,
            consent_date = NOW(),
            consent_version = COALESCE(p_consent_metadata->>'version', '1.0'),
            updated_at = NOW()
        WHERE subject_id = p_subject_id;
    END IF;
    
    RETURN v_consent_id;
END;
$$;

COMMENT ON FUNCTION gdpr.record_consent IS 
'Records detailed consent with proof (GDPR Article 7)';

-- =============================================================================
-- SECTION 12: MONITORING AND COMPLIANCE VIEWS
-- =============================================================================

-- DSR Processing Status View
CREATE OR REPLACE VIEW gdpr.v_dsr_processing_status AS
SELECT 
    dsr.request_id,
    dsr.request_reference,
    ds.account_id,
    dsr.request_type,
    dsr.request_status,
    dsr.created_at as request_received_at,
    dsr.deadline_at,
    dsr.completed_at,
    CASE 
        WHEN dsr.completed_at IS NOT NULL THEN 'COMPLETED'
        WHEN dsr.deadline_at < NOW() THEN 'OVERDUE'
        WHEN dsr.deadline_at < NOW() + INTERVAL '7 days' THEN 'DUE_SOON'
        ELSE 'ON_TRACK'
    END as sla_status,
    EXTRACT(DAY FROM (dsr.deadline_at - NOW())) as days_until_deadline,
    dsr.legal_hold_checked,
    jsonb_array_length(dsr.legal_hold_conflicts) as legal_hold_count
FROM gdpr.data_subject_requests dsr
JOIN gdpr.data_subjects ds ON dsr.subject_id = ds.subject_id;

COMMENT ON VIEW gdpr.v_dsr_processing_status IS 
'Real-time status of Data Subject Requests with SLA tracking';

-- Consent Status Overview
CREATE OR REPLACE VIEW gdpr.v_consent_status_overview AS
SELECT 
    ds.subject_id,
    ds.account_id,
    ds.consent_given,
    ds.consent_date,
    ds.consent_withdrawn_at,
    jsonb_object_agg(
        cr.consent_type,
        jsonb_build_object(
            'given', cr.consent_given,
            'date', cr.consent_timestamp,
            'withdrawn', cr.withdrawn,
            'expires', cr.expires_at
        )
    ) FILTER (WHERE cr.consent_id IS NOT NULL) as detailed_consents,
    COUNT(cr.consent_id) FILTER (WHERE cr.consent_given = TRUE AND cr.withdrawn = FALSE) as active_consents,
    COUNT(cr.consent_id) FILTER (WHERE cr.withdrawn = TRUE) as withdrawn_consents
FROM gdpr.data_subjects ds
LEFT JOIN gdpr.consent_records cr ON ds.subject_id = cr.subject_id
GROUP BY ds.subject_id, ds.account_id, ds.consent_given, ds.consent_date, ds.consent_withdrawn_at;

COMMENT ON VIEW gdpr.v_consent_status_overview IS 
'Overview of consent status by data subject';

-- GDPR Compliance Dashboard
CREATE OR REPLACE VIEW gdpr.v_compliance_dashboard AS
WITH dsr_stats AS (
    SELECT 
        COUNT(*) FILTER (WHERE request_status NOT IN ('COMPLETED', 'REJECTED')) as pending_requests,
        COUNT(*) FILTER (WHERE request_status = 'COMPLETED' AND completed_at <= deadline_at) as completed_on_time,
        COUNT(*) FILTER (WHERE request_status != 'COMPLETED' AND deadline_at < NOW()) as overdue_requests,
        AVG(EXTRACT(EPOCH FROM (completed_at - created_at))/86400) 
            FILTER (WHERE request_status = 'COMPLETED') as avg_completion_days
    FROM gdpr.data_subject_requests
    WHERE created_at > NOW() - INTERVAL '90 days'
),
consent_stats AS (
    SELECT 
        COUNT(*) as total_subjects,
        COUNT(*) FILTER (WHERE consent_given = TRUE) as with_consent,
        COUNT(*) FILTER (WHERE consent_withdrawn_at IS NOT NULL) as withdrawn_consent
    FROM gdpr.data_subjects
)
SELECT 
    NOW() as report_timestamp,
    ds.pending_requests,
    ds.completed_on_time,
    ds.overdue_requests,
    ROUND(COALESCE(ds.avg_completion_days, 0)::NUMERIC, 1) as avg_completion_days,
    cs.total_subjects,
    cs.with_consent,
    cs.withdrawn_consent,
    CASE 
        WHEN ds.overdue_requests > 0 THEN 'AT_RISK'
        WHEN ds.pending_requests > 10 THEN 'ATTENTION'
        ELSE 'COMPLIANT'
    END as compliance_status
FROM dsr_stats ds
CROSS JOIN consent_stats cs;

COMMENT ON VIEW gdpr.v_compliance_dashboard IS 
'GDPR compliance status dashboard';

-- =============================================================================
-- SECTION 13: TRIGGER FUNCTIONS
-- =============================================================================

-- Auto-update timestamp trigger
CREATE OR REPLACE FUNCTION gdpr.update_subject_timestamp()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = gdpr, pg_temp
AS $$
BEGIN
    NEW.updated_at = NOW();
    NEW.updated_by = current_user::UUID;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_update_subject_timestamp ON gdpr.data_subjects;
CREATE TRIGGER trg_update_subject_timestamp
    BEFORE UPDATE ON gdpr.data_subjects
    FOR EACH ROW
    EXECUTE FUNCTION gdpr.update_subject_timestamp();

-- =============================================================================
-- SECTION 14: RLS POLICIES
-- =============================================================================

-- CRITICAL FIX: Add both ENABLE and FORCE ROW LEVEL SECURITY
ALTER TABLE gdpr.data_subjects ENABLE ROW LEVEL SECURITY;
ALTER TABLE gdpr.data_subjects FORCE ROW LEVEL SECURITY;

ALTER TABLE gdpr.data_subject_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE gdpr.data_subject_requests FORCE ROW LEVEL SECURITY;

ALTER TABLE gdpr.consent_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE gdpr.consent_records FORCE ROW LEVEL SECURITY;

-- Also add RLS to other GDPR tables that were missing it
ALTER TABLE gdpr.processing_activities ENABLE ROW LEVEL SECURITY;
ALTER TABLE gdpr.processing_activities FORCE ROW LEVEL SECURITY;

ALTER TABLE gdpr.erasure_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE gdpr.erasure_log FORCE ROW LEVEL SECURITY;

-- Policy: Subjects can only see their own data
CREATE POLICY gdpr_subject_self_access ON gdpr.data_subjects
    FOR SELECT
    USING (
        account_id = core.current_account_id()
        OR pg_has_role(current_user, 'ussd_audit', 'MEMBER')
    );

-- Policy: Only DPO role can see all requests
CREATE POLICY gdpr_dpo_request_access ON gdpr.data_subject_requests
    FOR ALL
    USING (pg_has_role(current_user, 'ussd_audit', 'MEMBER'));

-- =============================================================================
-- SECTION 15: DOCUMENTATION
-- =============================================================================

COMMENT ON TABLE gdpr.data_subjects IS 
'Registry of data subjects and consent status. Retention: Duration of relationship + 7 years';

COMMENT ON TABLE gdpr.data_subject_requests IS 
'Log of all data subject requests. Retention: 7 years after completion';

COMMENT ON TABLE gdpr.processing_activities IS 
'Article 30 ROPA (Record of Processing Activities). Review: Annual';

COMMENT ON TABLE gdpr.consent_records IS 
'Detailed consent records with proof. Retention: Duration of relationship + 7 years';

COMMENT ON TABLE gdpr.erasure_log IS 
'Log of erasure actions for compliance audit. Retention: Permanent';


-- =============================================================================
-- SECTION 16: DATA BREACH NOTIFICATION (GDPR Article 33/34) - CRITICAL FIX
-- =============================================================================
-- CRITICAL FIX: Complete data breach register with all required GDPR fields
CREATE TABLE IF NOT EXISTS gdpr.data_breach_register (
    breach_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    breach_reference VARCHAR(100) UNIQUE NOT NULL,
    breach_discovery_date TIMESTAMPTZ NOT NULL,
    breach_start_date TIMESTAMPTZ,  -- When breach actually started
    
    -- Breach classification
    breach_type VARCHAR(50) NOT NULL,
    severity VARCHAR(20) NOT NULL,
    likelihood_of_harm VARCHAR(20), -- UNLIKELY, POSSIBLE, LIKELY, CERTAIN
    
    -- Affected data (Article 33 requirements)
    affected_data_subjects INTEGER,  -- Approximate count
    affected_data_categories TEXT[], -- e.g., '{email, phone, financial}'
    affected_systems TEXT[],         -- Which systems were compromised
    
    -- Description and analysis
    breach_description TEXT NOT NULL,
    root_cause_analysis TEXT,
    likely_consequences TEXT,        -- Article 33 requirement
    containment_measures TEXT,       -- Article 33 requirement
    measures_taken TEXT,             -- Article 33 requirement
    measures_proposed TEXT,          -- Article 33 requirement
    
    -- Supervisory authority notification (Article 33)
    supervisory_authority_notified BOOLEAN DEFAULT FALSE,
    authority_notification_deadline TIMESTAMPTZ NOT NULL, -- 72 hours
    authority_notification_date TIMESTAMPTZ,
    authority_reference VARCHAR(100),
    notification_delay_reason TEXT,  -- If notification delayed beyond 72 hours
    
    -- Data subject notification (Article 34)
    data_subjects_notified BOOLEAN DEFAULT FALSE,
    subject_notification_required BOOLEAN DEFAULT FALSE,
    subject_notification_date TIMESTAMPTZ,
    subject_notification_method VARCHAR(50), -- EMAIL, POST, WEBSITE, MEDIA
    subject_notification_text TEXT,
    
    -- Cross-border processing (Article 60 One-Stop-Shop)
    is_cross_border BOOLEAN DEFAULT FALSE,
    lead_supervisory_authority VARCHAR(100), -- e.g., 'IE_DPC' for Ireland
    affected_member_states VARCHAR(2)[],     -- ISO country codes
    
    -- Status and ownership
    breach_status VARCHAR(20) DEFAULT 'DETECTED', -- DETECTED, ASSESSING, CONTAINED, NOTIFIED, CLOSED
    dpo_id UUID,
    dpo_notified_at TIMESTAMPTZ,
    responsible_manager UUID,
    assigned_investigator UUID,
    
    -- Timestamps
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW(),
    closed_at TIMESTAMPTZ,
    
    -- Constraints
    CONSTRAINT valid_breach_type CHECK (breach_type IN ('CONFIDENTIALITY', 'INTEGRITY', 'AVAILABILITY', 'OTHER')),
    CONSTRAINT valid_severity CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    CONSTRAINT valid_breach_status CHECK (breach_status IN ('DETECTED', 'ASSESSING', 'CONTAINED', NOTIFIED', 'CLOSED')),
    CONSTRAINT valid_notification_timing CHECK (
        authority_notification_date IS NULL OR 
        authority_notification_date <= authority_notification_deadline
    )
);

CREATE INDEX IF NOT EXISTS idx_gdpr_breach_deadline ON gdpr.data_breach_register(authority_notification_deadline)
    WHERE supervisory_authority_notified = FALSE;
CREATE INDEX IF NOT EXISTS idx_gdpr_breach_status ON gdpr.data_breach_register(breach_status);
CREATE INDEX IF NOT EXISTS idx_gdpr_breach_severity ON gdpr.data_breach_register(severity);

-- CRITICAL FIX: Add RLS protection to breach register
ALTER TABLE gdpr.data_breach_register ENABLE ROW LEVEL SECURITY;
ALTER TABLE gdpr.data_breach_register FORCE ROW LEVEL SECURITY;

-- Also add RLS to any other GDPR tables that might be missing it
ALTER TABLE gdpr.data_breach_register FORCE ROW LEVEL SECURITY;

-- Policy: Only DPO and authorized roles can access breach data
CREATE POLICY gdpr_breach_dpo_access ON gdpr.data_breach_register
    FOR ALL
    USING (
        pg_has_role(current_user, 'gdpr_dpo', 'MEMBER') OR
        pg_has_role(current_user, 'ussd_admin', 'MEMBER') OR
        pg_has_role(current_user, 'ussd_audit', 'MEMBER')
    );

-- Function to register a new data breach
CREATE OR REPLACE FUNCTION gdpr.register_data_breach(
    p_breach_type VARCHAR,
    p_severity VARCHAR,
    p_description TEXT,
    p_affected_subjects INTEGER DEFAULT NULL,
    p_affected_categories TEXT[] DEFAULT NULL
)
RETURNS TABLE (breach_id UUID, ref VARCHAR, deadline TIMESTAMPTZ) AS $$
DECLARE
    v_id UUID;
    v_ref VARCHAR;
    v_deadline TIMESTAMPTZ;
BEGIN
    v_ref := 'BREACH-' || TO_CHAR(NOW(), 'YYYYMMDD') || '-' || substring(md5(random()::text) from 1 for 6);
    v_deadline := NOW() + INTERVAL '72 hours';
    
    INSERT INTO gdpr.data_breach_register (
        breach_reference,
        breach_discovery_date,
        breach_type,
        severity,
        breach_description,
        affected_data_subjects,
        affected_data_categories,
        authority_notification_deadline,
        subject_notification_required,
        dpo_notified_at
    ) VALUES (
        v_ref,
        NOW(),
        p_breach_type,
        p_severity,
        p_description,
        p_affected_subjects,
        p_affected_categories,
        v_deadline,
        p_severity IN ('HIGH', 'CRITICAL'), -- High severity requires subject notification
        NOW()
    )
    RETURNING gdpr.data_breach_register.breach_id INTO v_id;
    
    -- Audit log the breach detection
    INSERT INTO core.audit_trail (
        audit_category,
        audit_event,
        audit_level,
        action,
        action_status,
        audit_description
    ) VALUES (
        'SECURITY',
        'DATA_BREACH_REGISTERED',
        CASE WHEN p_severity IN ('HIGH', 'CRITICAL') THEN 'CRITICAL' ELSE 'WARNING' END,
        'BREACH_REGISTER',
        'SUCCESS',
        jsonb_build_object(
            'breach_id', v_id,
            'reference', v_ref,
            'severity', p_severity,
            'deadline', v_deadline
        )::TEXT
    );
    
    breach_id := v_id;
    ref := v_ref;
    deadline := v_deadline;
    RETURN NEXT;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- Function to get pending breach notifications (for DPO dashboard)
CREATE OR REPLACE FUNCTION gdpr.get_pending_breach_notifications()
RETURNS TABLE (
    breach_id UUID,
    breach_reference VARCHAR,
    severity VARCHAR,
    hours_remaining NUMERIC,
    affected_subjects INTEGER,
    authority_notified BOOLEAN,
    subjects_notified BOOLEAN
) AS $$
BEGIN
    RETURN QUERY
    SELECT 
        br.breach_id,
        br.breach_reference,
        br.severity,
        ROUND(EXTRACT(EPOCH FROM (br.authority_notification_deadline - NOW())) / 3600, 1) as hours_remaining,
        br.affected_data_subjects,
        br.supervisory_authority_notified,
        br.data_subjects_notified
    FROM gdpr.data_breach_register br
    WHERE br.breach_status NOT IN ('CLOSED', 'NOTIFIED')
    ORDER BY br.authority_notification_deadline ASC;
END;
$$ LANGUAGE plpgsql STABLE SECURITY DEFINER;

-- Function to mark breach as notified to supervisory authority
CREATE OR REPLACE FUNCTION gdpr.mark_breach_authority_notified(
    p_breach_id UUID,
    p_authority_reference VARCHAR
)
RETURNS BOOLEAN AS $$
BEGIN
    UPDATE gdpr.data_breach_register
    SET 
        supervisory_authority_notified = TRUE,
        authority_notification_date = NOW(),
        authority_reference = p_authority_reference,
        breach_status = 'NOTIFIED',
        updated_at = NOW()
    WHERE breach_id = p_breach_id
    AND supervisory_authority_notified = FALSE;
    
    RETURN FOUND;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- Function to mark breach as notified to data subjects
CREATE OR REPLACE FUNCTION gdpr.mark_breach_subjects_notified(
    p_breach_id UUID,
    p_notification_method VARCHAR
)
RETURNS BOOLEAN AS $$
BEGIN
    UPDATE gdpr.data_breach_register
    SET 
        data_subjects_notified = TRUE,
        subject_notification_date = NOW(),
        subject_notification_method = p_notification_method,
        updated_at = NOW()
    WHERE breach_id = p_breach_id
    AND data_subjects_notified = FALSE;
    
    RETURN FOUND;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- =============================================================================
-- SECTION 17: GRANTS
-- =============================================================================
-- =============================================================================
-- SECTION 18: GRANTS
-- =============================================================================

GRANT USAGE ON SCHEMA gdpr TO ussd_app_user, ussd_audit;
GRANT SELECT ON gdpr.v_dsr_processing_status TO ussd_audit;
GRANT SELECT ON gdpr.v_consent_status_overview TO ussd_audit;
GRANT SELECT ON gdpr.v_compliance_dashboard TO ussd_audit;
GRANT EXECUTE ON FUNCTION gdpr.export_data_subject TO ussd_audit;
GRANT EXECUTE ON FUNCTION gdpr.request_erasure TO ussd_audit;
GRANT EXECUTE ON FUNCTION gdpr.export_portable_data TO ussd_audit;
GRANT EXECUTE ON FUNCTION gdpr.request_rectification TO ussd_audit;
GRANT EXECUTE ON FUNCTION gdpr.record_consent TO ussd_app_user;

COMMIT;

-- Verification
DO $$
BEGIN
    RAISE NOTICE '============================================';
    RAISE NOTICE 'GDPR Compliance Framework Complete';
    RAISE NOTICE '============================================';
    RAISE NOTICE 'Tables created:';
    RAISE NOTICE '  - data_subjects';
    RAISE NOTICE '  - data_subject_requests';
    RAISE NOTICE '  - processing_activities';
    RAISE NOTICE '  - consent_records';
    RAISE NOTICE '  - erasure_log';
    RAISE NOTICE 'Functions created:';
    RAISE NOTICE '  - export_data_subject (Article 15)';
    RAISE NOTICE '  - request_erasure (Article 17)';
    RAISE NOTICE '  - export_portable_data (Article 20)';
    RAISE NOTICE '  - request_rectification (Article 16)';
    RAISE NOTICE '  - record_consent (Article 7)';
    RAISE NOTICE '============================================';
END;
$$;
