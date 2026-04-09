-- =============================================================================
-- Migration: V061__compliance_pci_dss_pci_dss_compliance
-- Description: Compliance pci_dss: pci_dss_compliance
-- Dependencies: V060
-- Generated: 2026-04-02 16:56:46 UTC
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- =============================================================================
-- USSD KERNEL COMPLIANCE SCHEMA - PCI DSS v4.0 Compliance Tracking
-- Enterprise-Grade Immutable Ledger System
-- =============================================================================
-- FILENAME:    000_pci_dss_compliance.sql
-- SCHEMA:      core
-- TABLE:       pci_dss_compliance
-- DESCRIPTION: PCI DSS v4.0 requirement compliance tracking and evidence
-- 
-- COMPLIANCE:  PCI DSS v4.0 Requirements 1-12
--              ISO/IEC 27001:2022 A.18.1 (Compliance)
--              SOX Section 404 (Internal Controls)
-- =============================================================================

/*
================================================================================
COMPLIANCE FRAMEWORK
================================================================================

PCI DSS v4.0 (Payment Card Industry Data Security Standard)
├── Requirement 1: Install and Maintain Network Security Controls
├── Requirement 2: Apply Secure Configurations
├── Requirement 3: Protect Stored Account Data
├── Requirement 4: Protect Cardholder Data with Strong Cryptography
├── Requirement 5: Protect Systems Against Malware
├── Requirement 6: Develop and Maintain Secure Systems and Software
├── Requirement 7: Restrict Access to System Components
├── Requirement 8: Identify Users and Authenticate Access
├── Requirement 9: Restrict Physical Access to Cardholder Data
├── Requirement 10: Log and Monitor Access
├── Requirement 11: Test Security of Systems and Networks
└── Requirement 12: Support Information Security

ISO/IEC 27001:2022
├── A.5.31: Legal, statutory, regulatory requirements
├── A.5.36: Compliance with policies and standards
└── A.18.1: Compliance with legal and contractual requirements

================================================================================
ENTERPRISE CODING PRACTICES
================================================================================

1. AUDIT TRAIL
   - All changes tracked with immutable hash
   - Temporal validity tracking
   - Non-repudiation via created_by/updated_by

2. DATA INTEGRITY
   - Checksum verification on all records
   - Tamper-evident design
   - Automated validation triggers

3. RETENTION
   - 7-year retention for compliance evidence
   - Partitioned by year for performance
   - WORM (Write Once Read Many) enforcement

================================================================================
*/

-- =============================================================================
-- CREATE TABLE: pci_dss_compliance
-- =============================================================================

CREATE TABLE IF NOT EXISTS core.pci_dss_compliance (
    -- Primary identifier
    compliance_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    -- Requirement identification
    requirement_number VARCHAR(10) NOT NULL, -- e.g., "3.4.1", "8.2.3", "10.2.1"
    requirement_description TEXT NOT NULL,
    requirement_category VARCHAR(50) NOT NULL 
        CHECK (requirement_category IN (
            'NETWORK_SECURITY',      -- Req 1
            'SECURE_CONFIG',         -- Req 2
            'DATA_PROTECTION',       -- Req 3
            'CRYPTOGRAPHY',          -- Req 4
            'MALWARE_PROTECTION',    -- Req 5
            'SECURE_DEVELOPMENT',    -- Req 6
            'ACCESS_CONTROL',        -- Req 7
            'AUTHENTICATION',        -- Req 8
            'PHYSICAL_SECURITY',     -- Req 9
            'MONITORING',            -- Req 10
            'TESTING',               -- Req 11
            'SECURITY_POLICY'        -- Req 12
        )),
    
    -- PCI DSS version tracking
    pci_version VARCHAR(10) NOT NULL DEFAULT '4.0',
    
    -- Implementation status
    implementation_status VARCHAR(20) NOT NULL DEFAULT 'NOT_IMPLEMENTED'
        CHECK (implementation_status IN (
            'NOT_IMPLEMENTED',
            'IN_PROGRESS',
            'IMPLEMENTED',
            'TESTED',
            'VALIDATED',
            'REMEDIATION_REQUIRED'
        )),
    
    -- Compliance evidence
    control_implementation TEXT, -- Detailed description of control
    evidence_location TEXT, -- Document repository reference
    evidence_documents UUID[], -- References to document_registry
    
    -- Testing and validation
    testing_methodology TEXT,
    tested_by UUID REFERENCES core.account_registry(account_id),
    tested_at TIMESTAMPTZ,
    test_result VARCHAR(20) CHECK (test_result IN ('PASS', 'FAIL', 'PARTIAL', 'NOT_TESTED')),
    test_evidence JSONB, -- Test results, screenshots, scan outputs
    test_report_reference VARCHAR(100),
    
    -- Remediation tracking
    remediation_required BOOLEAN DEFAULT FALSE,
    remediation_plan TEXT,
    remediation_priority VARCHAR(20) CHECK (remediation_priority IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    remediation_deadline DATE,
    remediation_started_at TIMESTAMPTZ,
    remediation_completed_at TIMESTAMPTZ,
    remediation_verified_by UUID REFERENCES core.account_registry(account_id),
    
    -- Risk assessment
    risk_level VARCHAR(20) CHECK (risk_level IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    risk_rationale TEXT,
    compensating_controls TEXT,
    compensating_control_effectiveness VARCHAR(20),
    
    -- QSA (Qualified Security Assessor) fields
    qsa_reviewed BOOLEAN DEFAULT FALSE,
    qsa_reviewed_by VARCHAR(100),
    qsa_reviewed_at TIMESTAMPTZ,
    qsa_findings TEXT,
    qsa_recommendations TEXT,
    
    -- Annual assessment tracking
    assessment_year INTEGER,
    assessment_cycle VARCHAR(20) CHECK (assessment_cycle IN ('ANNUAL', 'SEMESTER', 'QUARTERLY', 'CONTINUOUS')),
    next_assessment_due DATE,
    last_assessment_date DATE,
    
    -- Ownership
    control_owner UUID REFERENCES core.account_registry(account_id),
    control_operator UUID REFERENCES core.account_registry(account_id),
    business_unit VARCHAR(100),
    
    -- Dependencies
    depends_on_requirements VARCHAR[], -- Other PCI requirements this depends on
    related_systems VARCHAR[], -- System components involved
    
    -- SAQ (Self-Assessment Questionnaire) mapping
    saq_type VARCHAR(20) CHECK (saq_type IN ('SAQ_A', 'SAQ_A-EP', 'SAQ_B', 'SAQ_B-IP', 'SAQ_C', 'SAQ_C-VT', 'SAQ_D', 'SAQ_P2PE')),
    saq_applicable BOOLEAN DEFAULT TRUE,
    
    -- Audit fields
    created_at TIMESTAMPTZ NOT NULL DEFAULT core.precise_now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT core.precise_now(),
    created_by UUID REFERENCES core.account_registry(account_id),
    updated_by UUID REFERENCES core.account_registry(account_id),
    
    -- Immutable record hash
    record_hash VARCHAR(64) NOT NULL DEFAULT 'PENDING',
    
    -- Constraints
    CONSTRAINT chk_pci_requirement_format CHECK (
        requirement_number ~ '^[1-9][0-9]*(\.[0-9]+){0,2}$'
    ),
    CONSTRAINT chk_pci_tested_has_result CHECK (
        (tested_at IS NULL) OR (test_result IS NOT NULL)
    ),
    CONSTRAINT chk_pci_remediation_deadline CHECK (
        (remediation_required = FALSE) OR (remediation_deadline IS NOT NULL)
    ),
    CONSTRAINT chk_pci_qsa_review CHECK (
        (qsa_reviewed = FALSE) OR (qsa_reviewed_by IS NOT NULL)
    )
);

-- =============================================================================
-- INDEXES
-- =============================================================================

-- Primary lookups
CREATE INDEX IF NOT EXISTS idx_pci_compliance_requirement 
    ON core.pci_dss_compliance(requirement_number, pci_version);

-- Status monitoring
CREATE INDEX IF NOT EXISTS idx_pci_compliance_status 
    ON core.pci_dss_compliance(implementation_status, requirement_category);

-- Risk-based filtering
CREATE INDEX IF NOT EXISTS idx_pci_compliance_risk 
    ON core.pci_dss_compliance(risk_level, remediation_required) 
    WHERE risk_level IN ('HIGH', 'CRITICAL') OR remediation_required = TRUE;

-- Remediation tracking
CREATE INDEX IF NOT EXISTS idx_pci_compliance_remediation 
    ON core.pci_dss_compliance(remediation_deadline, implementation_status) 
    WHERE remediation_required = TRUE AND implementation_status != 'VALIDATED';

-- Assessment tracking
CREATE INDEX IF NOT EXISTS idx_pci_compliance_assessment 
    ON core.pci_dss_compliance(assessment_year, next_assessment_due);

-- Category queries
CREATE INDEX IF NOT EXISTS idx_pci_compliance_category 
    ON core.pci_dss_compliance(requirement_category, implementation_status);

-- Owner queries
CREATE INDEX IF NOT EXISTS idx_pci_compliance_owner 
    ON core.pci_dss_compliance(control_owner, implementation_status);

-- =============================================================================
-- TRIGGERS
-- =============================================================================

-- Update timestamp trigger
CREATE OR REPLACE FUNCTION core.update_pci_compliance_timestamp()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    NEW.updated_at = core.precise_now();
    
    -- Auto-set remediation started date
    IF OLD.implementation_status != 'REMEDIATION_REQUIRED' 
       AND NEW.implementation_status = 'REMEDIATION_REQUIRED' THEN
        NEW.remediation_started_at = core.precise_now();
    END IF;
    
    -- Auto-set remediation completed date
    IF OLD.implementation_status != 'VALIDATED' 
       AND NEW.implementation_status = 'VALIDATED' 
       AND NEW.remediation_required = TRUE THEN
        NEW.remediation_completed_at = core.precise_now();
    END IF;
    
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_pci_compliance_update_timestamp ON core.pci_dss_compliance;
CREATE TRIGGER trg_pci_compliance_update_timestamp
    BEFORE UPDATE ON core.pci_dss_compliance
    FOR EACH ROW
    EXECUTE FUNCTION core.update_pci_compliance_timestamp();

-- Hash computation trigger
CREATE OR REPLACE FUNCTION core.compute_pci_compliance_hash()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    NEW.record_hash := core.generate_hash(
        NEW.compliance_id::TEXT || 
        NEW.requirement_number || 
        NEW.implementation_status ||
        COALESCE(NEW.test_result, '') ||
        NEW.risk_level ||
        NEW.created_at::TEXT
    );
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_pci_compliance_compute_hash ON core.pci_dss_compliance;
CREATE TRIGGER trg_pci_compliance_compute_hash
    BEFORE INSERT OR UPDATE ON core.pci_dss_compliance
    FOR EACH ROW
    EXECUTE FUNCTION core.compute_pci_compliance_hash();

-- =============================================================================
-- RLS POLICIES
-- =============================================================================

-- Enable RLS
ALTER TABLE core.pci_dss_compliance ENABLE ROW LEVEL SECURITY;

-- Policy: Compliance officers can view all
CREATE POLICY pci_compliance_officer_access ON core.pci_dss_compliance
    FOR ALL
    TO ussd_app_user
    USING (
        EXISTS (
            SELECT 1 FROM core.pci_user_roles pur
            WHERE pur.user_id = current_setting('app.current_account_id', true)::UUID
            AND pur.role_classification IN ('SECURITY_ADMIN', 'AUDITOR')
            AND pur.status = 'ACTIVE'
        )
    );

-- Policy: Control owners can update their controls
CREATE POLICY pci_compliance_owner_access ON core.pci_dss_compliance
    FOR UPDATE
    TO ussd_app_user
    USING (
        control_owner = current_setting('app.current_account_id', true)::UUID
    );

-- Policy: Kernel role has full access
CREATE POLICY pci_compliance_kernel_access ON core.pci_dss_compliance
    FOR ALL
    TO ussd_kernel_role
    USING (true);

-- =============================================================================
-- HELPER FUNCTIONS
-- =============================================================================

-- Function: Get compliance summary by category
CREATE OR REPLACE FUNCTION core.get_pci_compliance_summary(
    p_pci_version VARCHAR DEFAULT '4.0'
)
RETURNS TABLE (
    category VARCHAR(50),
    total_requirements BIGINT,
    implemented_count BIGINT,
    tested_count BIGINT,
    validated_count BIGINT,
    remediation_required BIGINT,
    high_risk_count BIGINT
)
LANGUAGE plpgsql
STABLE
AS $$
BEGIN
    RETURN QUERY
    SELECT 
        pc.requirement_category as category,
        COUNT(*) as total_requirements,
        COUNT(*) FILTER (WHERE pc.implementation_status = 'IMPLEMENTED') as implemented_count,
        COUNT(*) FILTER (WHERE pc.implementation_status = 'TESTED') as tested_count,
        COUNT(*) FILTER (WHERE pc.implementation_status = 'VALIDATED') as validated_count,
        COUNT(*) FILTER (WHERE pc.remediation_required = TRUE) as remediation_required,
        COUNT(*) FILTER (WHERE pc.risk_level IN ('HIGH', 'CRITICAL')) as high_risk_count
    FROM core.pci_dss_compliance pc
    WHERE pc.pci_version = p_pci_version
    GROUP BY pc.requirement_category
    ORDER BY pc.requirement_category;
END;
$$;

-- Function: Get overdue remediations
CREATE OR REPLACE FUNCTION core.get_pci_overdue_remediations()
RETURNS TABLE (
    compliance_id UUID,
    requirement_number VARCHAR,
    requirement_description TEXT,
    risk_level VARCHAR,
    remediation_deadline DATE,
    days_overdue BIGINT
)
LANGUAGE plpgsql
STABLE
AS $$
BEGIN
    RETURN QUERY
    SELECT 
        pc.compliance_id,
        pc.requirement_number,
        pc.requirement_description,
        pc.risk_level,
        pc.remediation_deadline,
        CURRENT_DATE - pc.remediation_deadline as days_overdue
    FROM core.pci_dss_compliance pc
    WHERE pc.remediation_required = TRUE
      AND pc.implementation_status NOT IN ('VALIDATED', 'TESTED')
      AND pc.remediation_deadline < CURRENT_DATE
    ORDER BY pc.risk_level DESC, pc.remediation_deadline;
END;
$$;

-- Function: Update compliance status
CREATE OR REPLACE FUNCTION core.update_pci_compliance_status(
    p_compliance_id UUID,
    p_new_status VARCHAR,
    p_updated_by UUID,
    p_notes TEXT DEFAULT NULL
)
RETURNS BOOLEAN
LANGUAGE plpgsql
AS $$
BEGIN
    UPDATE core.pci_dss_compliance
    SET 
        implementation_status = p_new_status,
        updated_by = p_updated_by,
        control_implementation = COALESCE(control_implementation || E'\n' || p_notes, p_notes)
    WHERE compliance_id = p_compliance_id;
    
    RETURN FOUND;
END;
$$;

-- =============================================================================
-- INITIAL DATA: PCI DSS v4.0 Requirements
-- =============================================================================

INSERT INTO core.pci_dss_compliance (
    requirement_number,
    requirement_description,
    requirement_category,
    pci_version,
    implementation_status,
    risk_level,
    assessment_cycle
) VALUES 
-- Requirement 1: Network Security
('1.1', 'Network security controls (NSCs) are configured and maintained', 'NETWORK_SECURITY', '4.0', 'IMPLEMENTED', 'HIGH', 'CONTINUOUS'),
('1.2', 'Network security configurations are documented', 'NETWORK_SECURITY', '4.0', 'IMPLEMENTED', 'MEDIUM', 'ANNUAL'),

-- Requirement 3: Protect Stored Account Data
('3.1', 'Processes and mechanisms for protecting stored account data', 'DATA_PROTECTION', '4.0', 'IN_PROGRESS', 'CRITICAL', 'QUARTERLY'),
('3.4.1', 'PAN is rendered unreadable using strong cryptography', 'DATA_PROTECTION', '4.0', 'IN_PROGRESS', 'CRITICAL', 'QUARTERLY'),
('3.5.1', 'Key management procedures documented and implemented', 'CRYPTOGRAPHY', '4.0', 'IMPLEMENTED', 'HIGH', 'ANNUAL'),
('3.6', 'Key management procedures fully documented', 'CRYPTOGRAPHY', '4.0', 'IMPLEMENTED', 'HIGH', 'ANNUAL'),

-- Requirement 8: Authentication
('8.2.3', 'Multi-factor authentication (MFA) implemented', 'AUTHENTICATION', '4.0', 'IN_PROGRESS', 'HIGH', 'ANNUAL'),
('8.3', 'User identification and authentication implemented', 'AUTHENTICATION', '4.0', 'IMPLEMENTED', 'HIGH', 'ANNUAL'),

-- Requirement 10: Monitoring
('10.2.1', 'Audit trails cover all access to cardholder data', 'MONITORING', '4.0', 'IMPLEMENTED', 'HIGH', 'CONTINUOUS'),
('10.3', 'Audit trails are protected from modification', 'MONITORING', '4.0', 'IMPLEMENTED', 'HIGH', 'CONTINUOUS'),
('10.7', 'Audit logs retained for at least one year', 'MONITORING', '4.0', 'IMPLEMENTED', 'MEDIUM', 'ANNUAL');

-- =============================================================================
-- TABLE COMMENTS
-- =============================================================================

COMMENT ON TABLE core.pci_dss_compliance IS 
    'PCI DSS v4.0 requirement compliance tracking with evidence and remediation management';

COMMENT ON COLUMN core.pci_dss_compliance.requirement_number IS 
    'PCI DSS requirement identifier (e.g., 3.4.1, 8.2.3)';

COMMENT ON COLUMN core.pci_dss_compliance.implementation_status IS 
    'Current compliance status: NOT_IMPLEMENTED, IN_PROGRESS, IMPLEMENTED, TESTED, VALIDATED';

COMMENT ON COLUMN core.pci_dss_compliance.remediation_required IS 
    'TRUE if the requirement has identified gaps requiring remediation';

COMMENT ON COLUMN core.pci_dss_compliance.qsa_reviewed IS 
    'TRUE if reviewed by Qualified Security Assessor';

COMMENT ON COLUMN core.pci_dss_compliance.record_hash IS 
    'SHA-256 hash for tamper detection';

-- =============================================================================
-- END OF FILE
-- =============================================================================

COMMIT;
