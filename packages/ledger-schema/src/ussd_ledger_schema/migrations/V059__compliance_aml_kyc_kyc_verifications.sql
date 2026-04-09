-- =============================================================================
-- Migration: V059__compliance_aml_kyc_kyc_verifications
-- Description: Compliance aml_kyc: kyc_verifications
-- Dependencies: V058
-- Generated: 2026-04-02 16:56:46 UTC
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- =============================================================================
-- USSD KERNEL COMPLIANCE SCHEMA - KYC Verification Tracking
-- Enterprise-Grade Immutable Ledger System
-- =============================================================================
-- FILENAME:    000_kyc_verifications.sql
-- SCHEMA:      core
-- TABLE:       kyc_verifications
-- DESCRIPTION: FATF AML - Know Your Customer verification status
-- 
-- COMPLIANCE:  FATF Recommendation 10 (Customer Due Diligence)
--              EU AML Directives 4, 5, 6
--              USA PATRIOT Act Section 326
--              POPIA (Protection of Personal Information Act)
-- =============================================================================

/*
================================================================================
KYC LEVELS (As per COMPREHENSIVE_SYSTEM_DOCUMENTATION.md)
================================================================================

Level 1: Basic ($100/day limit)
├── Phone verification
└── Self-declaration

Level 2: Standard ($1,000/day limit)
├── Government-issued ID
├── Selfie/photo verification
└── Address verification

Level 3: Enhanced ($10,000/day limit)
├── Source of funds verification
├── Enhanced due diligence (EDD)
├── PEP screening
└── Ongoing monitoring

================================================================================
COMPLIANCE FRAMEWORK
================================================================================

FATF Recommendation 10:
├── Identify customer and verify identity
├── Identify beneficial owner
├── Understand purpose of relationship
├── Conduct ongoing due diligence
└── Apply enhanced due diligence for high risk

EU AML Directive 5:
├── Electronic identity verification
├── Beneficial ownership registers
└── Prepaid card limits

================================================================================
*/

-- =============================================================================
-- CREATE TABLE: kyc_verifications
-- =============================================================================

CREATE TABLE IF NOT EXISTS core.kyc_verifications (
    verification_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    verification_reference VARCHAR(100) UNIQUE NOT NULL,
    
    -- Subject identification
    account_id UUID NOT NULL REFERENCES core.account_registry(account_id),
    
    -- KYC Level (documented limits)
    kyc_level INTEGER NOT NULL CHECK (kyc_level IN (1, 2, 3)),
    kyc_level_name VARCHAR(20) GENERATED ALWAYS AS (
        CASE kyc_level 
            WHEN 1 THEN 'BASIC' 
            WHEN 2 THEN 'STANDARD' 
            ELSE 'ENHANCED' 
        END
    ) STORED,
    
    -- Daily limits per level
    daily_limit_amount NUMERIC(20,8) GENERATED ALWAYS AS (
        CASE kyc_level 
            WHEN 1 THEN 100 
            WHEN 2 THEN 1000 
            ELSE 10000 
        END
    ) STORED,
    monthly_limit_amount NUMERIC(20,8) GENERATED ALWAYS AS (
        CASE kyc_level 
            WHEN 1 THEN 3000 
            WHEN 2 THEN 30000 
            ELSE 300000 
        END
    ) STORED,
    annual_limit_amount NUMERIC(20,8) GENERATED ALWAYS AS (
        CASE kyc_level 
            WHEN 1 THEN 36500 
            WHEN 2 THEN 365000 
            ELSE 3650000 
        END
    ) STORED,
    
    -- Verification status workflow
    verification_status VARCHAR(20) NOT NULL DEFAULT 'PENDING'
        CHECK (verification_status IN (
            'PENDING',           -- Awaiting submission
            'DOCUMENTS_SUBMITTED', -- Documents received
            'IN_REVIEW',         -- Under review
            'ADDITIONAL_INFO_REQUIRED', -- Need more documents
            'VERIFIED',          -- Successfully verified
            'REJECTED',          -- Verification failed
            'EXPIRED',           -- Verification period lapsed
            'REVOKED',           -- Verification withdrawn
            'SUSPENDED'          -- Temporarily suspended
        )),
    
    -- Identity documents
    id_document_type VARCHAR(50) CHECK (id_document_type IN (
        'PASSPORT', 'NATIONAL_ID', 'DRIVERS_LICENSE', 'RESIDENCE_PERMIT',
        'BIRTH_CERTIFICATE', 'SOCIAL_SECURITY', 'TAX_ID', 'VOTER_ID',
        'MILITARY_ID', 'DIPLOMATIC_ID'
    )),
    id_document_number VARCHAR(100),
    id_document_country VARCHAR(2), -- ISO country code of issuance
    id_document_issued_date DATE,
    id_document_expiry_date DATE,
    id_document_verified BOOLEAN DEFAULT FALSE,
    id_document_verified_at TIMESTAMPTZ,
    id_document_images UUID[], -- References to document_registry
    
    -- Document verification provider
    document_verification_provider VARCHAR(100), -- e.g., 'Onfido', 'Jumio', 'Shufti Pro'
    document_verification_reference VARCHAR(255),
    document_verification_result JSONB, -- Detailed provider response
    document_authenticity_score NUMERIC(5,2), -- 0-100 authenticity confidence
    
    -- Personal details (verified)
    full_name_verified VARCHAR(255),
    first_name_verified VARCHAR(100),
    middle_name_verified VARCHAR(100),
    last_name_verified VARCHAR(100),
    date_of_birth_verified DATE,
    place_of_birth_verified VARCHAR(100),
    nationality VARCHAR(2), -- ISO country code
    nationality_secondary VARCHAR(2), -- Dual citizenship
    gender VARCHAR(20) CHECK (gender IN ('MALE', 'FEMALE', 'OTHER', 'NOT_DISCLOSED')),
    
    -- Address verification
    address_verified BOOLEAN DEFAULT FALSE,
    address_verification_method VARCHAR(50) CHECK (address_verification_method IN (
        'UTILITY_BILL', 'BANK_STATEMENT', 'GOVT_CORRESPONDENCE', 'RENTAL_AGREEMENT',
        'CREDIT_BUREAU', 'ADDRESS_VERIFICATION_SERVICE', 'PHYSICAL_VISIT'
    )),
    address_line1_verified VARCHAR(255),
    address_line2_verified VARCHAR(255),
    city_verified VARCHAR(100),
    state_province_verified VARCHAR(100),
    postal_code_verified VARCHAR(20),
    country_verified VARCHAR(2),
    address_verified_at TIMESTAMPTZ,
    address_document_images UUID[],
    
    -- Biometric verification
    selfie_verified BOOLEAN DEFAULT FALSE,
    selfie_verified_at TIMESTAMPTZ,
    selfie_match_score NUMERIC(5,2), -- Face match confidence 0-100
    liveness_check_passed BOOLEAN DEFAULT FALSE,
    liveness_check_score NUMERIC(5,2),
    biometric_template_reference VARCHAR(255), -- Reference to secure biometric storage
    
    -- Contact verification
    phone_verified BOOLEAN DEFAULT FALSE,
    phone_verified_at TIMESTAMPTZ,
    phone_verification_method VARCHAR(50), -- SMS_OTP, VOICE_CALL, THIRD_PARTY
    email_verified BOOLEAN DEFAULT FALSE,
    email_verified_at TIMESTAMPTZ,
    
    -- Source of funds (Level 3)
    source_of_funds_verified BOOLEAN DEFAULT FALSE,
    source_of_funds_description TEXT,
    source_of_funds_documents UUID[],
    estimated_annual_income NUMERIC(20,8),
    income_currency VARCHAR(3),
    income_source VARCHAR(100), -- SALARY, BUSINESS, INVESTMENT, INHERITANCE, etc.
    occupation_verified VARCHAR(100),
    employer_name VARCHAR(255),
    employer_address TEXT,
    employment_verified BOOLEAN DEFAULT FALSE,
    employment_verified_at TIMESTAMPTZ,
    
    -- Business/Entity information (for corporate accounts)
    is_business_entity BOOLEAN DEFAULT FALSE,
    business_name VARCHAR(255),
    business_registration_number VARCHAR(100),
    business_type VARCHAR(50),
    business_incorporation_date DATE,
    business_country VARCHAR(2),
    beneficial_owners_verified BOOLEAN DEFAULT FALSE,
    beneficial_owners JSONB, -- [{name, dob, nationality, ownership_percent}]
    
    -- PEP (Politically Exposed Person) screening
    pep_status VARCHAR(20) CHECK (pep_status IN ('NOT_PEP', 'PEP', 'FAMILY_PEP', 'ASSOCIATE_PEP', 'FORMER_PEP')),
    pep_checked_at TIMESTAMPTZ,
    pep_screening_provider VARCHAR(100),
    pep_screening_reference VARCHAR(255),
    pep_details JSONB, -- {position, country, date_identified}
    pep_risk_level VARCHAR(20), -- LOW, MEDIUM, HIGH
    enhanced_monitoring_required BOOLEAN DEFAULT FALSE,
    
    -- Sanctions screening
    sanctions_clearance BOOLEAN DEFAULT FALSE,
    sanctions_checked_at TIMESTAMPTZ,
    sanctions_screening_provider VARCHAR(100),
    sanctions_screening_reference VARCHAR(255),
    sanctions_match_found BOOLEAN DEFAULT FALSE,
    sanctions_false_positive BOOLEAN DEFAULT FALSE,
    
    -- Adverse media screening
    adverse_media_checked BOOLEAN DEFAULT FALSE,
    adverse_media_checked_at TIMESTAMPTZ,
    adverse_media_found BOOLEAN DEFAULT FALSE,
    adverse_media_details JSONB, -- {source, date, severity, summary}
    adverse_media_risk_level VARCHAR(20),
    
    -- Risk assessment
    overall_risk_rating VARCHAR(20) CHECK (overall_risk_rating IN ('LOW', 'MEDIUM', 'HIGH', 'PROHIBITED')),
    risk_rating_rationale TEXT,
    risk_factors JSONB DEFAULT '{}', -- {geographic_risk: HIGH, business_risk: MEDIUM}
    enhanced_due_diligence_required BOOLEAN DEFAULT FALSE,
    edd_completed BOOLEAN DEFAULT FALSE,
    edd_completed_at TIMESTAMPTZ,
    
    -- Verifier information
    verified_by UUID REFERENCES core.account_registry(account_id),
    verified_at TIMESTAMPTZ,
    verification_method VARCHAR(50) CHECK (verification_method IN (
        'MANUAL', 'AUTOMATED', 'HYBRID', 'THIRD_PARTY', 'VIDEO_CALL'
    )),
    verification_provider VARCHAR(100), -- Third-party KYC provider
    external_verification_reference VARCHAR(255), -- External reference
    verification_notes TEXT,
    
    -- Quality assurance
    qa_reviewed BOOLEAN DEFAULT FALSE,
    qa_reviewed_by UUID REFERENCES core.account_registry(account_id),
    qa_reviewed_at TIMESTAMPTZ,
    qa_result VARCHAR(20) CHECK (qa_result IN ('PASS', 'FAIL', 'NEEDS_REVIEW')),
    qa_notes TEXT,
    
    -- Expiry and renewal
    valid_from TIMESTAMPTZ NOT NULL DEFAULT core.precise_now(),
    valid_until TIMESTAMPTZ,
    renewal_reminder_sent BOOLEAN DEFAULT FALSE,
    renewal_reminder_sent_at TIMESTAMPTZ,
    
    -- Rejection details
    rejected_at TIMESTAMPTZ,
    rejected_by UUID REFERENCES core.account_registry(account_id),
    rejection_reason TEXT,
    rejection_category VARCHAR(50), -- DOCUMENT_FRAUD, IDENTITY_MISMATCH, INCOMPLETE, etc.
    rejection_details JSONB,
    can_reapply BOOLEAN DEFAULT TRUE,
    reapply_after DATE,
    
    -- Audit
    created_at TIMESTAMPTZ NOT NULL DEFAULT core.precise_now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT core.precise_now(),
    created_by UUID REFERENCES core.account_registry(account_id),
    updated_by UUID REFERENCES core.account_registry(account_id),
    record_hash VARCHAR(64) NOT NULL DEFAULT 'PENDING',
    
    -- Constraints
    CONSTRAINT chk_kyc_expiry CHECK (
        (verification_status != 'VERIFIED') OR (valid_until IS NOT NULL)
    ),
    CONSTRAINT chk_kyc_pep CHECK (
        (pep_status IS NULL) OR (pep_checked_at IS NOT NULL)
    ),
    CONSTRAINT chk_kyc_rejection CHECK (
        (verification_status != 'REJECTED') OR (rejection_reason IS NOT NULL)
    )
);

-- Add comment for kyc_level column
COMMENT ON COLUMN core.kyc_verifications.kyc_level IS '1=Basic($100/day), 2=Standard($1,000/day), 3=Enhanced($10,000/day)';

-- =============================================================================
-- INDEXES
-- =============================================================================

-- Primary lookups
CREATE UNIQUE INDEX IF NOT EXISTS idx_kyc_account_level 
    ON core.kyc_verifications(account_id, kyc_level) 
    WHERE verification_status = 'VERIFIED';

CREATE INDEX IF NOT EXISTS idx_kyc_account_status 
    ON core.kyc_verifications(account_id, verification_status, valid_until);

-- Status monitoring
CREATE INDEX IF NOT EXISTS idx_kyc_status 
    ON core.kyc_verifications(verification_status, kyc_level, created_at);

-- Expiry monitoring
CREATE INDEX IF NOT EXISTS idx_kyc_expiry 
    ON core.kyc_verifications(valid_until, verification_status) 
    WHERE verification_status = 'VERIFIED';

-- PEP screening
CREATE INDEX IF NOT EXISTS idx_kyc_pep 
    ON core.kyc_verifications(pep_status, enhanced_monitoring_required) 
    WHERE pep_status != 'NOT_PEP';

-- Sanctions clearance
CREATE INDEX IF NOT EXISTS idx_kyc_sanctions 
    ON core.kyc_verifications(sanctions_clearance, sanctions_match_found);

-- Risk rating
CREATE INDEX IF NOT EXISTS idx_kyc_risk 
    ON core.kyc_verifications(overall_risk_rating, enhanced_due_diligence_required);

-- High risk for review
CREATE INDEX IF NOT EXISTS idx_kyc_high_risk 
    ON core.kyc_verifications(verification_id) 
    WHERE overall_risk_rating IN ('HIGH', 'PROHIBITED');

-- Pending verifications
CREATE INDEX IF NOT EXISTS idx_kyc_pending 
    ON core.kyc_verifications(created_at) 
    WHERE verification_status IN ('PENDING', 'IN_REVIEW', 'ADDITIONAL_INFO_REQUIRED');

-- Document verification
CREATE INDEX IF NOT EXISTS idx_kyc_document_verified 
    ON core.kyc_verifications(id_document_verified, id_document_verified_at);

-- =============================================================================
-- TRIGGERS
-- =============================================================================

-- Update timestamp and hash
CREATE OR REPLACE FUNCTION core.update_kyc_verification()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    NEW.updated_at := core.precise_now();
    
    -- Compute hash
    NEW.record_hash := core.generate_hash(
        NEW.verification_id::TEXT || 
        NEW.account_id::TEXT || 
        NEW.kyc_level::TEXT ||
        NEW.verification_status ||
        NEW.full_name_verified ||
        COALESCE(NEW.date_of_birth_verified::TEXT, '') ||
        NEW.created_at::TEXT
    );
    
    -- Auto-set valid_until for verified KYC (1 year for basic, 2 for standard, 3 for enhanced)
    IF NEW.verification_status = 'VERIFIED' AND OLD.verification_status != 'VERIFIED' THEN
        NEW.valid_until := core.precise_now() + (NEW.kyc_level || ' years')::INTERVAL;
        NEW.verified_at := core.precise_now();
    END IF;
    
    -- Auto-set rejection timestamp
    IF NEW.verification_status = 'REJECTED' AND OLD.verification_status != 'REJECTED' THEN
        NEW.rejected_at := core.precise_now();
    END IF;
    
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_kyc_verification_update ON core.kyc_verifications;
CREATE TRIGGER trg_kyc_verification_update
    BEFORE UPDATE ON core.kyc_verifications
    FOR EACH ROW
    EXECUTE FUNCTION core.update_kyc_verification();

-- Insert trigger
CREATE OR REPLACE FUNCTION core.insert_kyc_verification()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    -- Generate reference if not provided
    IF NEW.external_verification_reference IS NULL THEN
        NEW.external_verification_reference := 'KYC-' || TO_CHAR(NOW(), 'YYYYMMDD') || '-' || SUBSTRING(MD5(RANDOM()::TEXT), 1, 8);
    END IF;
    
    -- Compute initial hash
    NEW.record_hash := core.generate_hash(
        NEW.verification_id::TEXT || 
        NEW.account_id::TEXT || 
        NEW.kyc_level::TEXT ||
        NEW.verification_status ||
        NEW.created_at::TEXT
    );
    
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_kyc_verification_insert ON core.kyc_verifications;
CREATE TRIGGER trg_kyc_verification_insert
    BEFORE INSERT ON core.kyc_verifications
    FOR EACH ROW
    EXECUTE FUNCTION core.insert_kyc_verification();

-- Audit trigger for status changes
CREATE OR REPLACE FUNCTION core.audit_kyc_status_change()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF OLD.verification_status != NEW.verification_status THEN
        INSERT INTO core.audit_trail (
            audit_category,
            audit_level,
            audit_event,
            audit_description,
            actor_account_id,
            action,
            action_status,
            table_schema,
            table_name,
            record_id,
            old_data,
            new_data
        ) VALUES (
            'COMPLIANCE',
            CASE 
                WHEN NEW.verification_status IN ('VERIFIED', 'REJECTED') THEN 'INFO'
                ELSE 'WARNING'
            END,
            'kyc_status_changed',
            'KYC status changed from ' || OLD.verification_status || ' to ' || NEW.verification_status,
            COALESCE(NEW.updated_by, NEW.created_by),
            'UPDATE',
            'SUCCESS',
            'core',
            'kyc_verifications',
            NEW.verification_id::TEXT,
            jsonb_build_object('status', OLD.verification_status),
            jsonb_build_object('status', NEW.verification_status)
        );
    END IF;
    
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_kyc_status_audit ON core.kyc_verifications;
CREATE TRIGGER trg_kyc_status_audit
    AFTER UPDATE ON core.kyc_verifications
    FOR EACH ROW
    EXECUTE FUNCTION core.audit_kyc_status_change();

-- =============================================================================
-- RLS POLICIES
-- =============================================================================

-- Enable RLS
ALTER TABLE core.kyc_verifications ENABLE ROW LEVEL SECURITY;

-- Policy: Account owners can view their own KYC
CREATE POLICY kyc_self_access ON core.kyc_verifications
    FOR SELECT
    TO ussd_app_user
    USING (
        account_id = current_setting('app.current_account_id', true)::UUID
    );

-- Policy: Compliance officers can view all KYC
-- NOTE: Uses session setting to determine compliance role.
-- Full PCI-based role check will be implemented when pci_user_roles table
-- is available (V060).
CREATE POLICY kyc_compliance_access ON core.kyc_verifications
    FOR ALL
    TO ussd_app_user
    USING (
        current_setting('app.user_is_compliance_officer', true)::BOOLEAN = TRUE
    );

-- Policy: Kernel role has full access
CREATE POLICY kyc_kernel_access ON core.kyc_verifications
    FOR ALL
    TO ussd_kernel_role
    USING (true);

-- =============================================================================
-- HELPER FUNCTIONS
-- =============================================================================

-- Function: Get account's highest KYC level
CREATE OR REPLACE FUNCTION core.get_account_kyc_level(
    p_account_id UUID
)
RETURNS TABLE (
    kyc_level INTEGER,
    kyc_level_name VARCHAR,
    verification_status VARCHAR,
    daily_limit NUMERIC,
    valid_until TIMESTAMPTZ
)
LANGUAGE plpgsql
STABLE
AS $$
BEGIN
    RETURN QUERY
    SELECT 
        kv.kyc_level,
        kv.kyc_level_name,
        kv.verification_status,
        kv.daily_limit_amount,
        kv.valid_until
    FROM core.kyc_verifications kv
    WHERE kv.account_id = p_account_id
      AND kv.verification_status = 'VERIFIED'
      AND (kv.valid_until IS NULL OR kv.valid_until > core.precise_now())
    ORDER BY kv.kyc_level DESC
    LIMIT 1;
END;
$$;

-- Function: Check if account has minimum KYC level
CREATE OR REPLACE FUNCTION core.check_kyc_level(
    p_account_id UUID,
    p_min_level INTEGER
)
RETURNS BOOLEAN
LANGUAGE plpgsql
STABLE
AS $$
DECLARE
    v_max_level INTEGER;
BEGIN
    SELECT MAX(kyc_level) INTO v_max_level
    FROM core.kyc_verifications
    WHERE account_id = p_account_id
      AND verification_status = 'VERIFIED'
      AND (valid_until IS NULL OR valid_until > core.precise_now());
    
    RETURN COALESCE(v_max_level, 0) >= p_min_level;
END;
$$;

-- Function: Get KYC summary statistics
CREATE OR REPLACE FUNCTION core.get_kyc_statistics()
RETURNS TABLE (
    kyc_level INTEGER,
    verified_count BIGINT,
    pending_count BIGINT,
    rejected_count BIGINT,
    expired_count BIGINT,
    pep_count BIGINT,
    high_risk_count BIGINT
)
LANGUAGE plpgsql
STABLE
AS $$
BEGIN
    RETURN QUERY
    SELECT 
        kv.kyc_level,
        COUNT(*) FILTER (WHERE kv.verification_status = 'VERIFIED') as verified_count,
        COUNT(*) FILTER (WHERE kv.verification_status IN ('PENDING', 'IN_REVIEW')) as pending_count,
        COUNT(*) FILTER (WHERE kv.verification_status = 'REJECTED') as rejected_count,
        COUNT(*) FILTER (WHERE kv.verification_status = 'EXPIRED') as expired_count,
        COUNT(*) FILTER (WHERE kv.pep_status != 'NOT_PEP') as pep_count,
        COUNT(*) FILTER (WHERE kv.overall_risk_rating = 'HIGH') as high_risk_count
    FROM core.kyc_verifications kv
    GROUP BY kv.kyc_level
    ORDER BY kv.kyc_level;
END;
$$;

-- Function: Get expired KYC verifications
CREATE OR REPLACE FUNCTION core.get_expired_kyc_verifications(
    p_days_ahead INTEGER DEFAULT 30
)
RETURNS TABLE (
    verification_id UUID,
    account_id UUID,
    kyc_level INTEGER,
    valid_until TIMESTAMPTZ,
    days_until_expiry INTEGER
)
LANGUAGE plpgsql
STABLE
AS $$
BEGIN
    RETURN QUERY
    SELECT 
        kv.verification_id,
        kv.account_id,
        kv.kyc_level,
        kv.valid_until,
        EXTRACT(DAY FROM (kv.valid_until - core.precise_now()))::INTEGER as days_until_expiry
    FROM core.kyc_verifications kv
    WHERE kv.verification_status = 'VERIFIED'
      AND kv.valid_until <= core.precise_now() + (p_days_ahead || ' days')::INTERVAL
    ORDER BY kv.valid_until;
END;
$$;

-- =============================================================================
-- TABLE COMMENTS
-- =============================================================================

COMMENT ON TABLE core.kyc_verifications IS 
    'FATF AML KYC verification tracking with PEP screening and risk assessment';

COMMENT ON COLUMN core.kyc_verifications.kyc_level IS 
    '1=Basic($100/day), 2=Standard($1,000/day), 3=Enhanced($10,000/day)';

COMMENT ON COLUMN core.kyc_verifications.pep_status IS 
    'Politically Exposed Person status per FATF recommendations';

COMMENT ON COLUMN core.kyc_verifications.enhanced_due_diligence_required IS 
    'TRUE if EDD is required for high-risk customers';

-- =============================================================================
-- END OF FILE
-- =============================================================================

COMMIT;
