-- =============================================================================
-- Migration: V262__sox_compliance_framework
-- Description: SOX Compliance Framework - Internal Controls and Attestation
-- Compliance: Sarbanes-Oxley Act Section 302, 404, 409
-- Standards: COSO Framework, COBIT
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = true;

BEGIN;

-- =============================================================================
-- SECTION 1: SOX SCHEMA
-- =============================================================================

CREATE SCHEMA IF NOT EXISTS sox;
COMMENT ON SCHEMA sox IS 'SOX compliance framework for internal controls and financial reporting (Sarbanes-Oxley Act)';

-- =============================================================================
-- SECTION 2: INTERNAL CONTROLS REGISTRY
-- =============================================================================

CREATE TABLE IF NOT EXISTS sox.internal_controls (
    control_id VARCHAR(50) PRIMARY KEY,
    
    -- Control identification
    control_name VARCHAR(200) NOT NULL,
    control_description TEXT NOT NULL,
    control_objective TEXT NOT NULL,
    
    -- COSO classification
    coso_component VARCHAR(50), -- CONTROL_ENVIRONMENT, RISK_ASSESSMENT, CONTROL_ACTIVITIES, INFORMATION_COMMUNICATION, MONITORING
    coso_principle INTEGER CHECK (coso_principle BETWEEN 1 AND 17),
    
    -- Control details
    control_type VARCHAR(50), -- PREVENTIVE, DETECTIVE, CORRECTIVE, COMPENSATING
    control_nature VARCHAR(50), -- MANUAL, AUTOMATED, SEMI_AUTOMATED
    control_frequency VARCHAR(50), -- CONTINUOUS, DAILY, WEEKLY, MONTHLY, QUARTERLY, ANNUALLY
    
    -- Risk linkage
    risk_id VARCHAR(50),
    risk_description TEXT,
    risk_level VARCHAR(20), -- LOW, MEDIUM, HIGH, CRITICAL
    
    -- Implementation
    implementation_status VARCHAR(50) DEFAULT 'IMPLEMENTED', -- PLANNED, IMPLEMENTED, TESTING, REMEDIATION
    implementation_date DATE,
    implemented_by UUID,
    
    -- Financial statement assertion
    financial_assertion VARCHAR(50), -- EXISTENCE, COMPLETENESS, RIGHTS, VALUATION, PRESENTATION
    account_groups TEXT[], -- Affected GL account groups
    
    -- Dependencies
    depends_on_controls TEXT[], -- Other control IDs this depends on
    related_controls TEXT[], -- Related control IDs
    
    -- Status
    control_status VARCHAR(20) DEFAULT 'OPERATIONAL', -- OPERATIONAL, INEFFECTIVE, REMEDIATION, DECOMMISSIONED
    effectiveness_rating VARCHAR(20), -- EFFECTIVE, PARTIALLY_EFFECTIVE, INEFFECTIVE, NOT_TESTED
    last_tested_date DATE,
    next_test_date DATE,
    
    -- Audit trail
    created_at TIMESTAMPTZ DEFAULT NOW(),
    created_by UUID,
    updated_at TIMESTAMPTZ DEFAULT NOW(),
    updated_by UUID,
    
    CONSTRAINT valid_coso_component CHECK (coso_component IN (
        'CONTROL_ENVIRONMENT', 'RISK_ASSESSMENT', 'CONTROL_ACTIVITIES', 
        'INFORMATION_COMMUNICATION', 'MONITORING'
    )),
    CONSTRAINT valid_control_type CHECK (control_type IN (
        'PREVENTIVE', 'DETECTIVE', 'CORRECTIVE', 'COMPENSATING'
    )),
    CONSTRAINT valid_control_nature CHECK (control_nature IN (
        'MANUAL', 'AUTOMATED', 'SEMI_AUTOMATED'
    ))
);

CREATE INDEX IF NOT EXISTS idx_sox_controls_status ON sox.internal_controls(control_status);
CREATE INDEX IF NOT EXISTS idx_sox_controls_effectiveness ON sox.internal_controls(effectiveness_rating);
CREATE INDEX IF NOT EXISTS idx_sox_controls_coso ON sox.internal_controls(coso_component, coso_principle);

COMMENT ON TABLE sox.internal_controls IS 
'Registry of SOX internal controls mapped to COSO framework';

-- =============================================================================
-- SECTION 3: CONTROL TESTING RESULTS
-- =============================================================================

CREATE TABLE IF NOT EXISTS sox.control_tests (
    test_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    -- Test identification
    test_reference VARCHAR(100) UNIQUE NOT NULL,
    control_id VARCHAR(50) NOT NULL REFERENCES sox.internal_controls(control_id),
    
    -- Test details
    test_type VARCHAR(50) NOT NULL, -- DESIGN_EFFECTIVENESS, OPERATING_EFFECTIVENESS
    test_period_start DATE NOT NULL,
    test_period_end DATE NOT NULL,
    test_methodology TEXT,
    
    -- Test execution
    tester_id UUID NOT NULL,
    tester_name VARCHAR(200),
    tester_role VARCHAR(100),
    tested_at TIMESTAMPTZ,
    
    -- Sample information
    sample_size INTEGER,
    sample_selection_method VARCHAR(100),
    population_size INTEGER,
    
    -- Results
    exceptions_found INTEGER DEFAULT 0,
    exception_rate NUMERIC(5,2), -- Percentage
    test_result VARCHAR(50), -- PASS, FAIL, PARTIAL, INCONCLUSIVE
    result_summary TEXT,
    detailed_findings JSONB,
    
    -- Remediation
    remediation_required BOOLEAN DEFAULT FALSE,
    remediation_plan TEXT,
    remediation_owner UUID,
    remediation_due_date DATE,
    remediation_completed_at TIMESTAMPTZ,
    remediation_verified_by UUID,
    
    -- Documentation
    evidence_urls TEXT[],
    workpaper_reference VARCHAR(100),
    
    -- Review
    reviewed_by UUID,
    reviewed_at TIMESTAMPTZ,
    review_notes TEXT,
    
    -- Status
    test_status VARCHAR(50) DEFAULT 'PLANNED', -- PLANNED, IN_PROGRESS, COMPLETED, CLOSED
    
    created_at TIMESTAMPTZ DEFAULT NOW(),
    created_by UUID
);

CREATE INDEX IF NOT EXISTS idx_sox_tests_control ON sox.control_tests(control_id);
CREATE INDEX IF NOT EXISTS idx_sox_tests_period ON sox.control_tests(test_period_start, test_period_end);
CREATE INDEX IF NOT EXISTS idx_sox_tests_result ON sox.control_tests(test_result);
CREATE INDEX IF NOT EXISTS idx_sox_tests_status ON sox.control_tests(test_status);

COMMENT ON TABLE sox.control_tests IS 
'Results of SOX control testing (Design and Operating Effectiveness)';

-- =============================================================================
-- SECTION 4: SEGREGATION OF DUTIES (SOD)
-- =============================================================================

CREATE TABLE IF NOT EXISTS sox.sod_rules (
    rule_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    -- Rule definition
    rule_name VARCHAR(200) NOT NULL,
    rule_description TEXT,
    
    -- Conflicting permissions
    permission_set_a TEXT[] NOT NULL, -- Array of permission codes
    permission_set_b TEXT[] NOT NULL,
    
    -- Risk assessment
    risk_level VARCHAR(20) NOT NULL, -- LOW, MEDIUM, HIGH, CRITICAL
    risk_description TEXT,
    
    -- Enforcement
    enforcement_type VARCHAR(50) DEFAULT 'PREVENT', -- PREVENT, WARN, AUDIT
    exception_allowed BOOLEAN DEFAULT FALSE,
    exception_approver_role VARCHAR(100),
    
    -- Status
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    created_by UUID
);

COMMENT ON TABLE sox.sod_rules IS 
'Segregation of Duties rules defining conflicting permissions';

-- SOD Violations Log
CREATE TABLE IF NOT EXISTS sox.sod_violations (
    violation_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    -- Violation details
    rule_id UUID REFERENCES sox.sod_rules(rule_id),
    user_id UUID NOT NULL,
    username VARCHAR(100),
    
    -- Violation context
    conflicting_permission_a TEXT,
    conflicting_permission_b TEXT,
    current_roles TEXT[],
    
    -- Detection
    detected_at TIMESTAMPTZ DEFAULT NOW(),
    detected_by VARCHAR(100), -- System or manual review
    
    -- Resolution
    violation_status VARCHAR(50) DEFAULT 'OPEN', -- OPEN, APPROVED, REMEDIATED, ESCALATED
    approved_by UUID,
    approved_at TIMESTAMPTZ,
    approval_reason TEXT,
    
    -- Remediation
    remediated_at TIMESTAMPTZ,
    remediation_action TEXT,
    role_removed TEXT,
    
    created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_sox_sod_violations_user ON sox.sod_violations(user_id);
CREATE INDEX IF NOT EXISTS idx_sox_sod_violations_status ON sox.sod_violations(violation_status);
CREATE INDEX IF NOT EXISTS idx_sox_sod_violations_detected ON sox.sod_violations(detected_at);

COMMENT ON TABLE sox.sod_violations IS 
'Log of Segregation of Duties violations and resolutions';

-- =============================================================================
-- SECTION 5: ACCESS CERTIFICATION
-- =============================================================================

CREATE TABLE IF NOT EXISTS sox.access_certifications (
    certification_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    -- Certification details
    certification_period VARCHAR(50) NOT NULL, -- e.g., '2026-Q1'
    certification_type VARCHAR(50) NOT NULL, -- QUARTERLY, ANNUAL, ADHOC
    
    -- Scope
    certification_scope JSONB, -- Define what's being certified
    
    -- Reviewer
    reviewer_id UUID NOT NULL,
    reviewer_name VARCHAR(200),
    reviewer_title VARCHAR(100),
    reviewer_email VARCHAR(255),
    
    -- Timeline
    initiated_at TIMESTAMPTZ DEFAULT NOW(),
    due_date DATE NOT NULL,
    completed_at TIMESTAMPTZ,
    
    -- Results
    total_accesses_reviewed INTEGER DEFAULT 0,
    accesses_approved INTEGER DEFAULT 0,
    accesses_revoked INTEGER DEFAULT 0,
    accesses_modified INTEGER DEFAULT 0,
    
    -- Certification statement
    certification_statement TEXT,
    reviewer_signature TEXT, -- Digital signature or hash
    signed_at TIMESTAMPTZ,
    
    -- Status
    certification_status VARCHAR(50) DEFAULT 'IN_PROGRESS', -- IN_PROGRESS, COMPLETED, OVERDUE
    
    created_at TIMESTAMPTZ DEFAULT NOW(),
    created_by UUID
);

-- Access Certification Items (line items)
CREATE TABLE IF NOT EXISTS sox.access_certification_items (
    item_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    certification_id UUID REFERENCES sox.access_certifications(certification_id) ON DELETE CASCADE,
    
    -- User being reviewed
    user_id UUID NOT NULL,
    username VARCHAR(100),
    user_department VARCHAR(100),
    user_manager VARCHAR(100),
    
    -- Access being reviewed
    role_id UUID,
    role_name VARCHAR(100),
    permissions_summary TEXT[],
    
    -- Review
    review_decision VARCHAR(50), -- APPROVE, REVOKE, MODIFY
    review_comments TEXT,
    reviewed_at TIMESTAMPTZ,
    
    -- Action taken
    action_taken VARCHAR(50), -- NONE, ROLE_REVOKED, PERMISSIONS_MODIFIED
    action_taken_at TIMESTAMPTZ,
    action_taken_by UUID
);

COMMENT ON TABLE sox.access_certifications IS 
'User access certification campaigns (quarterly/annual reviews)';

-- =============================================================================
-- SECTION 6: CONTROL ATTESTATION
-- =============================================================================

CREATE TABLE IF NOT EXISTS sox.control_attestations (
    attestation_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    -- Attestation details
    attestation_period VARCHAR(50) NOT NULL, -- e.g., '2026-Q1'
    attestation_type VARCHAR(50) NOT NULL, -- CFO, CEO, PROCESS_OWNER
    
    -- Attestor
    attestor_id UUID NOT NULL,
    attestor_name VARCHAR(200) NOT NULL,
    attestor_title VARCHAR(100) NOT NULL,
    attestor_role VARCHAR(100), -- CFO, CEO, VP_FINANCE, etc.
    
    -- Scope
    control_scope TEXT[], -- Control IDs being attested
    financial_assertions TEXT[], -- EXISTENCE, COMPLETENESS, etc.
    
    -- Attestation statement
    attestation_statement TEXT NOT NULL,
    internal_control_assessment TEXT,
    material_weaknesses_identified BOOLEAN DEFAULT FALSE,
    material_weaknesses_description TEXT,
    significant_deficiencies BOOLEAN DEFAULT FALSE,
    significant_deficiencies_description TEXT,
    
    -- Documentation
    supporting_evidence_urls TEXT[],
    management_response TEXT,
    
    -- Digital attestation
    attestation_hash VARCHAR(64), -- Hash of attestation record
    digital_signature TEXT,
    signed_at TIMESTAMPTZ,
    
    -- Review
    reviewed_by_auditor UUID,
    auditor_comments TEXT,
    
    -- Status
    attestation_status VARCHAR(50) DEFAULT 'DRAFT', -- DRAFT, SUBMITTED, REVIEWED, ACCEPTED
    
    created_at TIMESTAMPTZ DEFAULT NOW(),
    created_by UUID,
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

COMMENT ON TABLE sox.control_attestations IS 
'Management control attestations (Section 302/404)';

-- =============================================================================
-- SECTION 7: FINANCIAL SCHEMA CHANGE CONTROL
-- =============================================================================

CREATE TABLE IF NOT EXISTS sox.schema_change_requests (
    change_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    -- Change details
    change_reference VARCHAR(100) UNIQUE NOT NULL,
    change_type VARCHAR(50) NOT NULL, -- DDL, DML, CONFIG, PERMISSION
    change_category VARCHAR(50), -- SCHEMA, TABLE, COLUMN, INDEX, FUNCTION
    
    -- Target
    target_schema VARCHAR(100),
    target_object VARCHAR(100),
    
    -- Change description
    change_description TEXT NOT NULL,
    business_justification TEXT,
    
    -- Risk assessment
    financial_impact VARCHAR(50), -- NONE, LOW, MEDIUM, HIGH
    control_impact VARCHAR(50), -- NONE, LOW, MEDIUM, HIGH
    requires_testing BOOLEAN DEFAULT FALSE,
    
    -- Approvals
    requested_by UUID NOT NULL,
    requested_at TIMESTAMPTZ DEFAULT NOW(),
    
    technical_approver UUID,
    technical_approved_at TIMESTAMPTZ,
    technical_approval_notes TEXT,
    
    business_approver UUID,
    business_approved_at TIMESTAMPTZ,
    business_approval_notes TEXT,
    
    sox_approver UUID,
    sox_approved_at TIMESTAMPTZ,
    sox_approval_notes TEXT,
    
    -- Implementation
    implemented_by UUID,
    implemented_at TIMESTAMPTZ,
    implementation_notes TEXT,
    rollback_plan TEXT,
    
    -- Verification
    tested_by UUID,
    tested_at TIMESTAMPTZ,
    test_results TEXT,
    
    -- Status
    change_status VARCHAR(50) DEFAULT 'DRAFT', -- DRAFT, PENDING_APPROVAL, APPROVED, IMPLEMENTED, VERIFIED, CLOSED, ROLLED_BACK
    
    created_at TIMESTAMPTZ DEFAULT NOW()
);

COMMENT ON TABLE sox.schema_change_requests IS 
'Change control for financial schema modifications';

-- =============================================================================
-- SECTION 8: FUNCTIONS - SEGREGATION OF DUTIES
-- =============================================================================

CREATE OR REPLACE FUNCTION sox.check_sod_violation(
    p_user_id UUID,
    p_new_role_id UUID,
    p_check_only BOOLEAN DEFAULT TRUE
)
RETURNS TABLE (
    violation_detected BOOLEAN,
    conflicting_roles TEXT[],
    violation_severity VARCHAR(20),
    rule_id UUID,
    violation_description TEXT
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = sox, app, pg_temp
AS $$
DECLARE
    v_user_roles TEXT[];
    v_new_role_permissions TEXT[];
    v_rule RECORD;
    v_violation BOOLEAN := FALSE;
    v_conflicting TEXT[];
    v_severity VARCHAR(20) := 'NONE';
    v_violation_rule_id UUID;
    v_description TEXT;
BEGIN
    -- Get user's current roles
    SELECT array_agg(r.role_name) INTO v_user_roles
    FROM app.role_assignments ra
    JOIN app.roles r ON ra.role_id = r.role_id
    WHERE ra.account_id = p_user_id
    AND ra.assignment_status = 'ACTIVE';
    
    -- Get new role permissions
    SELECT array_agg(p.permission_code) INTO v_new_role_permissions
    FROM app.role_permissions rp
    JOIN app.permissions p ON rp.permission_id = p.permission_id
    WHERE rp.role_id = p_new_role_id;
    
    -- Check each SOD rule
    FOR v_rule IN 
        SELECT * FROM sox.sod_rules 
        WHERE is_active = TRUE 
        AND enforcement_type IN ('PREVENT', 'WARN')
    LOOP
        -- Check if user has permissions from set A
        IF v_user_roles && v_rule.permission_set_a OR 
           v_new_role_permissions && v_rule.permission_set_a THEN
            
            -- Check if new role adds permissions from set B
            IF v_new_role_permissions && v_rule.permission_set_b THEN
                v_violation := TRUE;
                v_conflicting := array_cat(v_user_roles, v_new_role_permissions);
                v_severity := v_rule.risk_level;
                v_violation_rule_id := v_rule.rule_id;
                v_description := v_rule.risk_description;
                
                -- Log violation
                INSERT INTO sox.sod_violations (
                    rule_id, user_id, username,
                    conflicting_permission_a, conflicting_permission_b,
                    current_roles, violation_status
                )
                SELECT 
                    v_rule.rule_id, 
                    p_user_id, 
                    (SELECT primary_identifier FROM core.account_registry WHERE account_id = p_user_id),
                    v_rule.permission_set_a[1],
                    v_rule.permission_set_b[1],
                    v_conflicting,
                    CASE WHEN v_rule.enforcement_type = 'PREVENT' THEN 'BLOCKED' ELSE 'OPEN' END
                WHERE NOT p_check_only;
                
                EXIT WHEN v_violation AND v_rule.enforcement_type = 'PREVENT';
            END IF;
        END IF;
    END LOOP;
    
    violation_detected := v_violation;
    conflicting_roles := v_conflicting;
    violation_severity := v_severity;
    rule_id := v_violation_rule_id;
    violation_description := v_description;
    RETURN NEXT;
END;
$$;

COMMENT ON FUNCTION sox.check_sod_violation IS 
'Checks for Segregation of Duties violations when assigning roles';

-- =============================================================================
-- SECTION 9: FUNCTIONS - ACCESS CERTIFICATION
-- =============================================================================

CREATE OR REPLACE FUNCTION sox.initiate_access_review(
    p_review_period VARCHAR(20),
    p_certifier_id UUID,
    p_certification_type VARCHAR(50) DEFAULT 'QUARTERLY'
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = sox, app, pg_temp
AS $$
DECLARE
    v_certification_id UUID;
    v_certifier RECORD;
BEGIN
    -- Get certifier info
    SELECT primary_identifier, display_name INTO v_certifier
    FROM core.account_registry WHERE account_id = p_certifier_id;
    
    -- Create certification campaign
    INSERT INTO sox.access_certifications (
        certification_period,
        certification_type,
        reviewer_id,
        reviewer_name,
        reviewer_title,
        due_date,
        certification_scope
    ) VALUES (
        p_review_period,
        p_certification_type,
        p_certifier_id,
        v_certifier.display_name,
        'Manager', -- Could be looked up from org structure
        NOW() + INTERVAL '30 days',
        jsonb_build_object(
            'include_all_users', TRUE,
            'include_privileged_access', TRUE,
            'focus_areas', array['FINANCIAL_REPORTING', 'SOX_CONTROLS']
        )
    )
    RETURNING certification_id INTO v_certification_id;
    
    -- Populate certification items
    INSERT INTO sox.access_certification_items (
        certification_id,
        user_id,
        username,
        role_id,
        role_name
    )
    SELECT 
        v_certification_id,
        ra.account_id,
        ar.primary_identifier,
        ra.role_id,
        r.role_name
    FROM app.role_assignments ra
    JOIN core.account_registry ar ON ra.account_id = ar.account_id
    JOIN app.roles r ON ra.role_id = r.role_id
    WHERE ra.assignment_status = 'ACTIVE'
    AND r.is_system_role = FALSE;
    
    RETURN v_certification_id;
END;
$$;

COMMENT ON FUNCTION sox.initiate_access_review IS 
'Initiates quarterly/annual access certification review';

-- =============================================================================
-- SECTION 10: FUNCTIONS - CONTROL ATTESTATION
-- =============================================================================

CREATE OR REPLACE FUNCTION sox.record_control_attestation(
    p_control_id VARCHAR(50),
    p_attestor_id UUID,
    p_attestation_status VARCHAR(20),
    p_evidence_hash VARCHAR(64),
    p_attestation_notes TEXT DEFAULT NULL
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = sox, pg_temp
AS $$
DECLARE
    v_attestation_id UUID;
    v_attestor RECORD;
    v_control RECORD;
    v_attestation_hash VARCHAR(64);
BEGIN
    -- Get attestor info
    SELECT primary_identifier, display_name INTO v_attestor
    FROM core.account_registry WHERE account_id = p_attestor_id;
    
    -- Get control info
    SELECT * INTO v_control FROM sox.internal_controls WHERE control_id = p_control_id;
    
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Control not found: %', p_control_id;
    END IF;
    
    -- Generate attestation hash
    v_attestation_hash := encode(digest(
        p_control_id || p_attestor_id::TEXT || p_attestation_status || NOW()::TEXT,
        'sha256'
    ), 'hex');
    
    INSERT INTO sox.control_attestations (
        attestation_period,
        attestation_type,
        attestor_id,
        attestor_name,
        attestor_title,
        control_scope,
        attestation_statement,
        attestation_hash,
        signed_at,
        attestation_status
    ) VALUES (
        TO_CHAR(NOW(), 'YYYY') || '-Q' || EXTRACT(QUARTER FROM NOW()),
        'PROCESS_OWNER',
        p_attestor_id,
        v_attestor.display_name,
        'Control Owner',
        ARRAY[p_control_id],
        COALESCE(p_attestation_notes, 'I attest that control ' || p_control_id || ' is operating effectively.'),
        v_attestation_hash,
        NOW(),
        p_attestation_status
    )
    RETURNING attestation_id INTO v_attestation_id;
    
    -- Update control with attestation reference
    UPDATE sox.internal_controls
    SET updated_at = NOW(),
        updated_by = p_attestor_id
    WHERE control_id = p_control_id;
    
    RETURN v_attestation_id;
END;
$$;

COMMENT ON FUNCTION sox.record_control_attestation IS 
'Records management attestation for SOX controls (Section 302/404)';

-- =============================================================================
-- SECTION 11: FUNCTIONS - FINANCIAL REPORTING
-- =============================================================================

CREATE OR REPLACE FUNCTION sox.generate_404_assessment()
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = sox, pg_temp
AS $$
DECLARE
    v_assessment JSONB;
    v_control_stats RECORD;
    v_test_stats RECORD;
    v_sod_stats RECORD;
BEGIN
    -- Get control statistics
    SELECT 
        COUNT(*) as total_controls,
        COUNT(*) FILTER (WHERE control_status = 'OPERATIONAL') as operational_controls,
        COUNT(*) FILTER (WHERE effectiveness_rating = 'EFFECTIVE') as effective_controls,
        COUNT(*) FILTER (WHERE effectiveness_rating = 'INEFFECTIVE') as ineffective_controls
    INTO v_control_stats
    FROM sox.internal_controls;
    
    -- Get testing statistics
    SELECT 
        COUNT(*) as total_tests,
        COUNT(*) FILTER (WHERE test_result = 'PASS') as passed_tests,
        COUNT(*) FILTER (WHERE test_result = 'FAIL') as failed_tests,
        COUNT(*) FILTER (WHERE remediation_required = TRUE) as requiring_remediation
    INTO v_test_stats
    FROM sox.control_tests
    WHERE test_period_end > NOW() - INTERVAL '1 year';
    
    -- Get SOD statistics
    SELECT 
        COUNT(*) as total_violations,
        COUNT(*) FILTER (WHERE violation_status = 'OPEN') as open_violations
    INTO v_sod_stats
    FROM sox.sod_violations
    WHERE detected_at > NOW() - INTERVAL '1 year';
    
    -- Build assessment
    v_assessment := jsonb_build_object(
        'assessment_period', jsonb_build_object(
            'start_date', (NOW() - INTERVAL '1 year')::DATE,
            'end_date', CURRENT_DATE
        ),
        'generated_at', NOW(),
        'control_environment', jsonb_build_object(
            'total_controls', v_control_stats.total_controls,
            'operational_controls', v_control_stats.operational_controls,
            'effective_controls', v_control_stats.effective_controls,
            'ineffective_controls', v_control_stats.ineffective_controls,
            'effectiveness_rate', CASE 
                WHEN v_control_stats.total_controls > 0 
                THEN ROUND((v_control_stats.effective_controls::NUMERIC / v_control_stats.total_controls) * 100, 2)
                ELSE 0 
            END
        ),
        'testing_results', jsonb_build_object(
            'tests_conducted', v_test_stats.total_tests,
            'tests_passed', v_test_stats.passed_tests,
            'tests_failed', v_test_stats.failed_tests,
            'pass_rate', CASE 
                WHEN v_test_stats.total_tests > 0 
                THEN ROUND((v_test_stats.passed_tests::NUMERIC / v_test_stats.total_tests) * 100, 2)
                ELSE 0 
            END,
            'remediation_required', v_test_stats.requiring_remediation
        ),
        'segregation_of_duties', jsonb_build_object(
            'violations_detected', v_sod_stats.total_violations,
            'open_violations', v_sod_stats.open_violations
        ),
        'overall_assessment', CASE 
            WHEN v_control_stats.ineffective_controls = 0 
                 AND v_test_stats.failed_tests = 0 
                 AND v_sod_stats.open_violations = 0 
            THEN 'EFFECTIVE'
            WHEN v_control_stats.ineffective_controls <= 2 
                 AND v_test_stats.failed_tests <= 2 
            THEN 'PARTIALLY_EFFECTIVE'
            ELSE 'REQUIRES_ATTENTION'
        END
    );
    
    RETURN v_assessment;
END;
$$;

COMMENT ON FUNCTION sox.generate_404_assessment IS 
'Generates Section 404 Internal Control assessment report';

-- =============================================================================
-- SECTION 12: VIEWS
-- =============================================================================

-- Control Effectiveness Dashboard
CREATE OR REPLACE VIEW sox.v_control_effectiveness_dashboard AS
SELECT 
    ic.control_id,
    ic.control_name,
    ic.coso_component,
    ic.control_type,
    ic.control_status,
    ic.effectiveness_rating,
    ic.last_tested_date,
    ic.next_test_date,
    ct.test_result as latest_test_result,
    ct.tested_at as latest_test_date,
    CASE 
        WHEN ic.next_test_date < CURRENT_DATE THEN 'OVERDUE'
        WHEN ic.next_test_date < CURRENT_DATE + INTERVAL '30 days' THEN 'DUE_SOON'
        ELSE 'CURRENT'
    END as testing_status,
    CASE 
        WHEN ic.effectiveness_rating = 'EFFECTIVE' THEN 'green'
        WHEN ic.effectiveness_rating = 'PARTIALLY_EFFECTIVE' THEN 'yellow'
        WHEN ic.effectiveness_rating = 'INEFFECTIVE' THEN 'red'
        ELSE 'gray'
    END as status_color
FROM sox.internal_controls ic
LEFT JOIN LATERAL (
    SELECT * FROM sox.control_tests 
    WHERE control_id = ic.control_id 
    ORDER BY tested_at DESC 
    LIMIT 1
) ct ON TRUE
WHERE ic.control_status = 'OPERATIONAL';

COMMENT ON VIEW sox.v_control_effectiveness_dashboard IS 
'Real-time control effectiveness status for management dashboard';

-- SOD Compliance Status
CREATE OR REPLACE VIEW sox.v_sod_compliance_status AS
SELECT 
    sv.violation_id,
    sv.username,
    sv.detected_at,
    sv.violation_status,
    sr.rule_name,
    sr.risk_level,
    sv.approved_by,
    sv.approved_at,
    CASE 
        WHEN sv.violation_status = 'OPEN' AND sr.risk_level = 'CRITICAL' THEN 'IMMEDIATE_ACTION'
        WHEN sv.violation_status = 'OPEN' THEN 'REQUIRES_REVIEW'
        WHEN sv.violation_status = 'APPROVED' THEN 'EXCEPTION_GRANTED'
        ELSE 'RESOLVED'
    END as action_required
FROM sox.sod_violations sv
JOIN sox.sod_rules sr ON sv.rule_id = sr.rule_id
WHERE sv.detected_at > NOW() - INTERVAL '1 year';

COMMENT ON VIEW sox.v_sod_compliance_status IS 
'Current SOD violations requiring attention';

-- =============================================================================
-- SECTION 13: TRIGGERS
-- =============================================================================

-- Auto-update timestamp on internal_controls
CREATE OR REPLACE FUNCTION sox.update_control_timestamp()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = sox, pg_temp
AS $$
BEGIN
    NEW.updated_at = NOW();
    NEW.updated_by = current_user::UUID;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_update_control_timestamp ON sox.internal_controls;
CREATE TRIGGER trg_update_control_timestamp
    BEFORE UPDATE ON sox.internal_controls
    FOR EACH ROW
    EXECUTE FUNCTION sox.update_control_timestamp();

-- =============================================================================
-- SECTION 14: RLS POLICIES
-- =============================================================================

ALTER TABLE sox.internal_controls ENABLE ROW LEVEL SECURITY;
ALTER TABLE sox.control_tests ENABLE ROW LEVEL SECURITY;
ALTER TABLE sox.control_attestations ENABLE ROW LEVEL SECURITY;

-- SOX team can see all controls
CREATE POLICY sox_team_access ON sox.internal_controls
    FOR ALL
    USING (pg_has_role(current_user, 'ussd_audit', 'MEMBER'));

-- =============================================================================
-- SECTION 15: SAMPLE DATA - SOD RULES
-- =============================================================================

INSERT INTO sox.sod_rules (
    rule_name,
    rule_description,
    permission_set_a,
    permission_set_b,
    risk_level,
    risk_description,
    enforcement_type
) VALUES 
(
    'SOX-001: Financial Posting vs Reconciliation',
    'Users who can post financial transactions cannot perform reconciliations',
    ARRAY['TRANSACTION_POST', 'JOURNAL_ENTRY_CREATE'],
    ARRAY['RECONCILIATION_PERFORM', 'RECONCILIATION_APPROVE'],
    'CRITICAL',
    'Risk of unauthorized transactions being hidden through self-reconciliation',
    'PREVENT'
),
(
    'SOX-002: User Management vs Transaction Processing',
    'Users who manage system access cannot process transactions',
    ARRAY['USER_CREATE', 'USER_MODIFY', 'ROLE_ASSIGN'],
    ARRAY['TRANSACTION_POST', 'PAYMENT_APPROVE'],
    'HIGH',
    'Risk of creating unauthorized users to process fraudulent transactions',
    'PREVENT'
),
(
    'SOX-003: Configuration Changes vs Audit Review',
    'Users who change system configurations cannot review audit logs',
    ARRAY['CONFIG_MODIFY', 'SYSTEM_PARAMETER_CHANGE'],
    ARRAY['AUDIT_LOG_REVIEW', 'AUDIT_LOG_EXPORT'],
    'MEDIUM',
    'Risk of configuration changes being made to hide audit trails',
    'WARN'
)
ON CONFLICT DO NOTHING;

-- =============================================================================
-- SECTION 16: DOCUMENTATION
-- =============================================================================

COMMENT ON TABLE sox.internal_controls IS 
'SOX internal controls mapped to COSO framework. Review: Quarterly';

COMMENT ON TABLE sox.control_tests IS 
'Results of control testing for operating effectiveness. Retention: 7 years';

COMMENT ON TABLE sox.sod_violations IS 
'Log of segregation of duties violations. Retention: 7 years';

COMMENT ON TABLE sox.access_certifications IS 
'User access certification campaigns. Retention: 7 years';

COMMENT ON TABLE sox.control_attestations IS 
'Management attestation of control effectiveness. Retention: Permanent';

-- =============================================================================
-- SECTION 17: GRANTS
-- =============================================================================

GRANT USAGE ON SCHEMA sox TO ussd_audit;
GRANT SELECT ON sox.v_control_effectiveness_dashboard TO ussd_audit;
GRANT SELECT ON sox.v_sod_compliance_status TO ussd_audit;
GRANT EXECUTE ON FUNCTION sox.check_sod_violation TO ussd_app_user;
GRANT EXECUTE ON FUNCTION sox.initiate_access_review TO ussd_audit;
GRANT EXECUTE ON FUNCTION sox.record_control_attestation TO ussd_audit;
GRANT EXECUTE ON FUNCTION sox.generate_404_assessment TO ussd_audit;

COMMIT;

-- Verification
DO $$
BEGIN
    RAISE NOTICE '============================================';
    RAISE NOTICE 'SOX Compliance Framework Complete';
    RAISE NOTICE '============================================';
    RAISE NOTICE 'Tables created:';
    RAISE NOTICE '  - internal_controls';
    RAISE NOTICE '  - control_tests';
    RAISE NOTICE '  - sod_rules';
    RAISE NOTICE '  - sod_violations';
    RAISE NOTICE '  - access_certifications';
    RAISE NOTICE '  - control_attestations';
    RAISE NOTICE '  - schema_change_requests';
    RAISE NOTICE 'Functions created:';
    RAISE NOTICE '  - check_sod_violation';
    RAISE NOTICE '  - initiate_access_review';
    RAISE NOTICE '  - record_control_attestation';
    RAISE NOTICE '  - generate_404_assessment';
    RAISE NOTICE '============================================';
END;
$$;
