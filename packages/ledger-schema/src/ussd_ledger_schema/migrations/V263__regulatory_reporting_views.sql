-- =============================================================================
-- Migration: V263__regulatory_reporting_views
-- Description: Regulatory Reporting Views - FATCA, CRS, AML, SAR
-- Compliance: FATCA (IGA), CRS (OECD), AML Directives, BSA
-- Standards: FinCEN, OFAC, Wolfsberg Group
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = true;

BEGIN;

-- =============================================================================
-- SECTION 1: COMPLIANCE SCHEMA
-- =============================================================================

CREATE SCHEMA IF NOT EXISTS compliance;
COMMENT ON SCHEMA compliance IS 'Regulatory compliance reporting views and functions for financial regulations';

-- =============================================================================
-- SECTION 2: FATCA REPORTING (Foreign Account Tax Compliance Act)
-- =============================================================================

CREATE OR REPLACE VIEW compliance.v_fatca_reportable_accounts AS
WITH account_indicia AS (
    SELECT 
        ar.account_id,
        ar.primary_identifier,
        ar.display_name,
        ar.metadata,
        ar.created_at,
        -- US indicia detection
        CASE 
            -- US phone number
            WHEN ar.primary_identifier LIKE '+1%' OR ar.primary_identifier LIKE '1-%' 
            THEN 'US_PHONE'
            -- US address in metadata
            WHEN ar.metadata->>'address_country' = 'US' 
                 OR ar.metadata->>'address_country' = 'USA'
                 OR ar.metadata->>'address_country' = 'United States'
            THEN 'US_ADDRESS'
            -- Standing instructions to US
            WHEN ar.metadata @> '{"standing_instructions_us": true}'::jsonb
            THEN 'US_STANDING_INSTRUCTIONS'
            -- US person indicator
            WHEN ar.metadata @> '{"us_person": true}'::jsonb
            THEN 'US_PERSON_DECLARED'
            -- US place of birth
            WHEN ar.metadata->>'place_of_birth' LIKE '%, US' 
                 OR ar.metadata->>'place_of_birth' LIKE '%, USA%'
            THEN 'US_BIRTHPLACE'
            -- US tax residency
            WHEN ar.metadata->>'tax_residence' = 'US'
            THEN 'US_TAX_RESIDENCE'
            ELSE NULL
        END as us_indicia_type,
        -- Account balance
        COALESCE(ab.balance, 0) as account_balance_usd,
        ab.currency as account_currency,
        -- TIN (Taxpayer Identification Number)
        ar.metadata->>'us_tin' as us_tin,
        ar.metadata->>'tin_type' as tin_type,
        -- GIIN (Global Intermediary Identification Number)
        ar.metadata->>'giin' as giin
    FROM core.account_registry ar
    LEFT JOIN core.account_balances ab ON ar.account_id = ab.account_id
    WHERE ar.status = 'ACTIVE'
),
balance_threshold_check AS (
    SELECT 
        ai.*,
        CASE 
            -- Individual threshold: $50,000
            WHEN ai.metadata->>'account_holder_type' = 'INDIVIDUAL' 
                 AND ai.account_balance_usd > 50000 
            THEN TRUE
            -- Entity threshold: $250,000
            WHEN ai.metadata->>'account_holder_type' = 'ENTITY' 
                 AND ai.account_balance_usd > 250000 
            THEN TRUE
            -- Depository account threshold: $50,000
            WHEN ar.account_type = 'DEPOSITORY' 
                 AND ai.account_balance_usd > 50000 
            THEN TRUE
            ELSE FALSE
        END as exceeds_threshold
    FROM account_indicia ai
    JOIN core.account_registry ar ON ai.account_id = ar.account_id
)
SELECT 
    account_id,
    primary_identifier,
    display_name,
    us_indicia_type,
    account_balance_usd,
    account_currency,
    us_tin,
    tin_type,
    giin,
    created_at,
    CASE 
        WHEN us_indicia_type IS NOT NULL AND exceeds_threshold THEN 'REPORTABLE'
        WHEN us_indicia_type IS NOT NULL AND NOT exceeds_threshold THEN 'INDICIA_ONLY'
        WHEN exceeds_threshold THEN 'THRESHOLD_ONLY'
        ELSE 'NON_REPORTABLE'
    END as fatca_classification,
    CASE 
        WHEN us_indicia_type IS NOT NULL THEN 
            'US_INDICIA_DETECTED: ' || us_indicia_type
        ELSE 'NO_US_INDICIA'
    END as indicia_details,
    NOW() as report_generated_at
FROM balance_threshold_check
WHERE us_indicia_type IS NOT NULL OR exceeds_threshold;

COMMENT ON VIEW compliance.v_fatca_reportable_accounts IS 
'FATCA reportable accounts with US indicia detection (26 USC 6038D)';

-- =============================================================================
-- SECTION 3: CRS REPORTING (Common Reporting Standard - OECD)
-- =============================================================================

CREATE OR REPLACE VIEW compliance.v_crs_reportable_accounts AS
WITH account_analysis AS (
    SELECT 
        ar.account_id,
        ar.primary_identifier,
        ar.display_name,
        ar.metadata->>'tax_residence' as tax_residence,
        ar.metadata->>'tax_identification_number' as tax_identification_number,
        ar.metadata->>'date_of_birth' as date_ofbirth,
        ar.metadata->>'place_of_birth' as place_of_birth,
        ar.created_at as account_opening_date,
        -- Balance at year end
        COALESCE(ab.balance, 0) as year_end_balance,
        ab.currency as account_currency,
        -- Account closures
        CASE 
            WHEN ar.status = 'CLOSED' THEN ar.updated_at
            ELSE NULL
        END as account_closure_date,
        -- Interest earned
        COALESCE((
            SELECT SUM(amount) 
            FROM financial.interest_postings ip 
            WHERE ip.account_id = ar.account_id 
            AND ip.posted_at > DATE_TRUNC('year', NOW())
        ), 0) as total_interest_earned,
        -- Dividends
        COALESCE((
            SELECT SUM(gross_amount) 
            FROM core.movement_legs ml 
            WHERE ml.account_id = ar.account_id 
            AND ml.movement_type = 'DIVIDEND'
            AND ml.created_at > DATE_TRUNC('year', NOW())
        ), 0) as total_dividends,
        -- Gross proceeds from sales
        COALESCE((
            SELECT SUM(gross_amount) 
            FROM core.movement_legs ml 
            WHERE ml.account_id = ar.account_id 
            AND ml.movement_type = 'SALE'
            AND ml.created_at > DATE_TRUNC('year', NOW())
        ), 0) as total_gross_proceeds,
        -- Account holder type
        COALESCE(ar.metadata->>'account_holder_type', 'INDIVIDUAL') as account_holder_type,
        -- Controlling persons for entities
        ar.metadata->'controlling_persons' as controlling_persons,
        -- Reportable jurisdiction check
        CASE 
            WHEN ar.metadata->>'tax_residence' IS NOT NULL 
                 AND ar.metadata->>'tax_residence' != 'DOMESTIC'
                 AND ar.metadata->>'tax_residence' IN (
                     SELECT jurisdiction_code FROM compliance.crs_participating_jurisdictions
                 )
            THEN TRUE
            ELSE FALSE
        END as is_reportable_jurisdiction
    FROM core.account_registry ar
    LEFT JOIN core.account_balances ab ON ar.account_id = ab.account_id
    WHERE ar.status IN ('ACTIVE', 'CLOSED')
),
crs_classification AS (
    SELECT 
        aa.*,
        CASE 
            -- Individual threshold: $50,000 USD equivalent
            WHEN account_holder_type = 'INDIVIDUAL' 
                 AND year_end_balance > 50000 
            THEN TRUE
            -- Cash value insurance: $50,000
            WHEN account_holder_type = 'INDIVIDUAL' 
                 AND year_end_balance > 50000 
            THEN TRUE
            -- Entity threshold: $250,000
            WHEN account_holder_type = 'ENTITY' 
                 AND year_end_balance > 250000 
            THEN TRUE
            -- Always report if balance > 1,000,000
            WHEN year_end_balance > 1000000 
            THEN TRUE
            ELSE FALSE
        END as exceeds_crs_threshold
    FROM account_analysis aa
)
SELECT 
    account_id,
    primary_identifier,
    display_name,
    tax_residence,
    tax_identification_number,
    date_ofbirth,
    place_of_birth,
    account_opening_date,
    year_end_balance,
    account_currency,
    account_closure_date,
    total_interest_earned,
    total_dividends,
    total_gross_proceeds,
    account_holder_type,
    controlling_persons,
    CASE 
        WHEN is_reportable_jurisdiction AND exceeds_crs_threshold THEN 'REPORTABLE'
        WHEN is_reportable_jurisdiction AND NOT exceeds_crs_threshold THEN 'BELOW_THRESHOLD'
        WHEN exceeds_crs_threshold AND NOT is_reportable_jurisdiction THEN 'DOMESTIC_ONLY'
        ELSE 'NON_REPORTABLE'
    END as crs_reporting_status,
    CASE 
        WHEN total_interest_earned > 0 THEN 'INTEREST'
        WHEN total_dividends > 0 THEN 'DIVIDENDS'
        WHEN total_gross_proceeds > 0 THEN 'GROSS_PROCEEDS'
        ELSE 'BALANCE_ONLY'
    END as payment_type,
    NOW() as report_generated_at
FROM crs_classification
WHERE is_reportable_jurisdiction OR exceeds_crs_threshold;

COMMENT ON VIEW compliance.v_crs_reportable_accounts IS 
'CRS (Common Reporting Standard) reportable accounts for OECD automatic exchange';

-- CRS Participating Jurisdictions reference table
CREATE TABLE IF NOT EXISTS compliance.crs_participating_jurisdictions (
    jurisdiction_code VARCHAR(2) PRIMARY KEY,
    jurisdiction_name VARCHAR(100) NOT NULL,
    first_exchange_date DATE,
    commitment_level VARCHAR(50), -- EARLY_ADOPTER, LATE_ADOPTER
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- Insert common CRS jurisdictions
INSERT INTO compliance.crs_participating_jurisdictions (jurisdiction_code, jurisdiction_name, first_exchange_date) 
VALUES 
    ('AU', 'Australia', '2018-09-30'),
    ('AT', 'Austria', '2018-09-30'),
    ('BE', 'Belgium', '2018-09-30'),
    ('CA', 'Canada', '2018-09-30'),
    ('CL', 'Chile', '2018-09-30'),
    ('CN', 'China', '2018-09-30'),
    ('CO', 'Colombia', '2018-09-30'),
    ('CR', 'Costa Rica', '2018-09-30'),
    ('CY', 'Cyprus', '2018-09-30'),
    ('CZ', 'Czech Republic', '2018-09-30'),
    ('DK', 'Denmark', '2018-09-30'),
    ('EE', 'Estonia', '2018-09-30'),
    ('FI', 'Finland', '2018-09-30'),
    ('FR', 'France', '2018-09-30'),
    ('DE', 'Germany', '2018-09-30'),
    ('GR', 'Greece', '2018-09-30'),
    ('HU', 'Hungary', '2018-09-30'),
    ('IS', 'Iceland', '2018-09-30'),
    ('IE', 'Ireland', '2018-09-30'),
    ('IT', 'Italy', '2018-09-30'),
    ('JP', 'Japan', '2018-09-30'),
    ('KR', 'Korea', '2018-09-30'),
    ('LV', 'Latvia', '2018-09-30'),
    ('LI', 'Liechtenstein', '2018-09-30'),
    ('LT', 'Lithuania', '2018-09-30'),
    ('LU', 'Luxembourg', '2018-09-30'),
    ('MT', 'Malta', '2018-09-30'),
    ('MX', 'Mexico', '2018-09-30'),
    ('NL', 'Netherlands', '2018-09-30'),
    ('NZ', 'New Zealand', '2018-09-30'),
    ('NO', 'Norway', '2018-09-30'),
    ('PL', 'Poland', '2018-09-30'),
    ('PT', 'Portugal', '2018-09-30'),
    ('SK', 'Slovak Republic', '2018-09-30'),
    ('SI', 'Slovenia', '2018-09-30'),
    ('ZA', 'South Africa', '2018-09-30'),
    ('ES', 'Spain', '2018-09-30'),
    ('SE', 'Sweden', '2018-09-30'),
    ('CH', 'Switzerland', '2018-09-30'),
    ('TR', 'Turkey', '2018-09-30'),
    ('GB', 'United Kingdom', '2018-09-30'),
    ('US', 'United States', NULL) -- Not CRS but FATCA
ON CONFLICT (jurisdiction_code) DO NOTHING;

-- =============================================================================
-- SECTION 4: AML/SAR CANDIDATES (Suspicious Activity Reports)
-- =============================================================================

CREATE OR REPLACE VIEW compliance.v_sar_candidates AS
WITH transaction_patterns AS (
    SELECT 
        tl.initiator_account_id as account_id,
        COUNT(*) as transaction_count_30d,
        SUM(tl.amount) as total_volume_30d,
        AVG(tl.amount) as avg_transaction_amount,
        MAX(tl.amount) as max_transaction_amount,
        COUNT(DISTINCT tl.counterparty_account_id) as unique_counterparties,
        -- Structuring detection (amounts just under reporting threshold)
        COUNT(*) FILTER (WHERE tl.amount BETWEEN 9000 AND 10000) as near_threshold_count,
        -- Rapid movement
        COUNT(*) FILTER (WHERE tl.committed_at > NOW() - INTERVAL '24 hours') as txns_last_24h,
        -- High velocity
        CASE 
            WHEN COUNT(*) FILTER (WHERE tl.committed_at > NOW() - INTERVAL '24 hours') > 10 
            THEN TRUE 
            ELSE FALSE 
        END as high_velocity_flag,
        -- Round number pattern (potential structuring)
        COUNT(*) FILTER (WHERE tl.amount = ROUND(tl.amount, 0)) as round_number_count,
        -- Geographic risk
        COUNT(*) FILTER (WHERE tl.metadata->>'counterparty_country' IN (
            SELECT country_code FROM compliance.high_risk_jurisdictions
        )) as high_risk_country_txns
    FROM core.transaction_log tl
    WHERE tl.committed_at > NOW() - INTERVAL '30 days'
    AND tl.status = 'COMPLETED'
    GROUP BY tl.initiator_account_id
),
suspicious_indicators AS (
    SELECT 
        tp.*,
        ar.display_name,
        ar.primary_identifier,
        ar.metadata->>'risk_rating' as customer_risk_rating,
        ar.created_at as account_opening_date,
        -- Suspicion score calculation
        (
            CASE WHEN tp.near_threshold_count >= 3 THEN 25 ELSE 0 END +
            CASE WHEN tp.high_velocity_flag THEN 20 ELSE 0 END +
            CASE WHEN tp.unique_counterparties > 20 THEN 15 ELSE 0 END +
            CASE WHEN tp.high_risk_country_txns > 0 THEN 20 ELSE 0 END +
            CASE WHEN customer_risk_rating = 'HIGH' THEN 15 ELSE 0 END +
            CASE WHEN tp.round_number_count > tp.transaction_count_30d * 0.5 THEN 10 ELSE 0 END
        ) as suspicion_score,
        -- Build suspicion reasons array
        ARRAY_REMOVE(ARRAY[
            CASE WHEN tp.near_threshold_count >= 3 THEN 'POTENTIAL_STRUCTURING' END,
            CASE WHEN tp.high_velocity_flag THEN 'HIGH_VELOCITY' END,
            CASE WHEN tp.unique_counterparties > 20 THEN 'RAPID_COUNTERPARTY_CHANGES' END,
            CASE WHEN tp.high_risk_country_txns > 0 THEN 'HIGH_RISK_JURISDICTION' END,
            CASE WHEN customer_risk_rating = 'HIGH' THEN 'HIGH_RISK_CUSTOMER' END
        ], NULL) as suspicion_reasons
    FROM transaction_patterns tp
    JOIN core.account_registry ar ON tp.account_id = ar.account_id
)
SELECT 
    account_id,
    display_name,
    primary_identifier,
    customer_risk_rating,
    account_opening_date,
    transaction_count_30d,
    total_volume_30d,
    avg_transaction_amount,
    max_transaction_amount,
    unique_counterparties,
    near_threshold_count,
    high_velocity_flag,
    high_risk_country_txns,
    suspicion_score,
    suspicion_reasons,
    CASE 
        WHEN suspicion_score >= 70 THEN 'CRITICAL'
        WHEN suspicion_score >= 50 THEN 'HIGH'
        WHEN suspicion_score >= 30 THEN 'MEDIUM'
        ELSE 'LOW'
    END as priority_level,
    CASE 
        WHEN suspicion_score >= 50 THEN 'REQUIRES_SAR_REVIEW'
        WHEN suspicion_score >= 30 THEN 'ENHANCED_MONITORING'
        ELSE 'STANDARD_MONITORING'
    END as recommended_action,
    NOW() as analysis_timestamp
FROM suspicious_indicators
WHERE suspicion_score >= 30  -- Threshold for inclusion
ORDER BY suspicion_score DESC;

COMMENT ON VIEW compliance.v_sar_candidates IS 
'Suspicious Activity Report (SAR) candidates based on transaction patterns (BSA/FinCEN)';

-- High Risk Jurisdictions reference
CREATE TABLE IF NOT EXISTS compliance.high_risk_jurisdictions (
    country_code VARCHAR(2) PRIMARY KEY,
    country_name VARCHAR(100) NOT NULL,
    risk_category VARCHAR(50), -- FATF_BLACKLIST, FATF_GREYLIST, OFAC_SANCTIONED, HIGH_RISK
    risk_level INTEGER CHECK (risk_level BETWEEN 1 AND 5),
    effective_date DATE NOT NULL,
    source_authority VARCHAR(100), -- FATF, OFAC, EU, etc.
    listing_reason TEXT,
    is_active BOOLEAN DEFAULT TRUE,
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

-- =============================================================================
-- SECTION 5: AML MONITORING DASHBOARD
-- =============================================================================

CREATE OR REPLACE VIEW compliance.v_aml_monitoring_dashboard AS
WITH daily_stats AS (
    SELECT 
        DATE_TRUNC('day', committed_at) as report_date,
        COUNT(*) as total_transactions,
        SUM(amount) as total_volume,
        COUNT(*) FILTER (WHERE is_suspicious = TRUE) as suspicious_transactions,
        SUM(amount) FILTER (WHERE is_suspicious = TRUE) as suspicious_volume,
        COUNT(DISTINCT initiator_account_id) as active_customers,
        COUNT(*) FILTER (WHERE status = 'BLOCKED') as blocked_transactions
    FROM core.transaction_log
    WHERE committed_at > NOW() - INTERVAL '30 days'
    GROUP BY DATE_TRUNC('day', committed_at)
),
alert_stats AS (
    SELECT 
        DATE_TRUNC('day', created_at) as alert_date,
        COUNT(*) as alerts_generated,
        COUNT(*) FILTER (WHERE status = 'OPEN') as open_alerts,
        COUNT(*) FILTER (WHERE status = 'CLOSED' AND was_suspicious = TRUE) as confirmed_suspicious,
        AVG(EXTRACT(EPOCH FROM (closed_at - created_at))/3600) 
            FILTER (WHERE status = 'CLOSED') as avg_resolution_hours
    FROM compliance.aml_alerts
    WHERE created_at > NOW() - INTERVAL '30 days'
    GROUP BY DATE_TRUNC('day', created_at)
)
SELECT 
    COALESCE(ds.report_date, als.alert_date) as report_date,
    COALESCE(ds.total_transactions, 0) as total_transactions,
    COALESCE(ds.total_volume, 0) as total_volume,
    COALESCE(ds.suspicious_transactions, 0) as suspicious_transactions,
    COALESCE(ds.suspicious_volume, 0) as suspicious_volume,
    COALESCE(ds.active_customers, 0) as active_customers,
    COALESCE(ds.blocked_transactions, 0) as blocked_transactions,
    COALESCE(als.alerts_generated, 0) as alerts_generated,
    COALESCE(als.open_alerts, 0) as open_alerts,
    COALESCE(als.confirmed_suspicious, 0) as confirmed_suspicious,
    ROUND(COALESCE(als.avg_resolution_hours, 0)::NUMERIC, 2) as avg_resolution_hours,
    CASE 
        WHEN COALESCE(ds.suspicious_transactions, 0) > ds.total_transactions * 0.01 THEN 'HIGH_ALERT_RATE'
        WHEN COALESCE(als.open_alerts, 0) > 50 THEN 'BACKLOG_RISK'
        ELSE 'NORMAL'
    END as system_status
FROM daily_stats ds
FULL OUTER JOIN alert_stats als ON ds.report_date = als.alert_date
ORDER BY COALESCE(ds.report_date, als.alert_date) DESC;

COMMENT ON VIEW compliance.v_aml_monitoring_dashboard IS 
'Daily AML monitoring statistics and alert metrics';

-- AML Alerts table (if not exists)
CREATE TABLE IF NOT EXISTS compliance.aml_alerts (
    alert_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    alert_reference VARCHAR(100) UNIQUE NOT NULL,
    account_id UUID REFERENCES core.account_registry(account_id),
    alert_type VARCHAR(100) NOT NULL,
    alert_severity VARCHAR(20) NOT NULL, -- LOW, MEDIUM, HIGH, CRITICAL
    alert_description TEXT,
    triggered_rules TEXT[],
    transaction_ids UUID[],
    status VARCHAR(50) DEFAULT 'OPEN', -- OPEN, UNDER_REVIEW, CLOSED, ESCALATED
    was_suspicious BOOLEAN,
    sar_filed BOOLEAN DEFAULT FALSE,
    sar_reference VARCHAR(100),
    assigned_to UUID,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    closed_at TIMESTAMPTZ,
    closed_by UUID,
    review_notes TEXT
);

CREATE INDEX IF NOT EXISTS idx_aml_alerts_account ON compliance.aml_alerts(account_id);
CREATE INDEX IF NOT EXISTS idx_aml_alerts_status ON compliance.aml_alerts(status);
CREATE INDEX IF NOT EXISTS idx_aml_alerts_created ON compliance.aml_alerts(created_at);

-- =============================================================================
-- SECTION 6: KYC STATUS SUMMARY
-- =============================================================================

CREATE OR REPLACE VIEW compliance.v_kyc_status_summary AS
SELECT 
    ar.account_id,
    ar.display_name,
    ar.primary_identifier,
    ar.account_type,
    ar.status as account_status,
    ar.created_at as account_opening_date,
    -- KYC Verification Status
    COALESCE(kyc.verification_level, 'NONE') as kyc_verification_level,
    COALESCE(kyc.verification_status, 'PENDING') as kyc_status,
    kyc.verified_at as kyc_verified_at,
    kyc.expires_at as kyc_expires_at,
    CASE 
        WHEN kyc.expires_at < NOW() THEN 'EXPIRED'
        WHEN kyc.expires_at < NOW() + INTERVAL '30 days' THEN 'EXPIRING_SOON'
        WHEN kyc.verification_status = 'VERIFIED' THEN 'CURRENT'
        ELSE 'PENDING'
    END as kyc_compliance_status,
    -- Document Status
    kyc.document_types_verified,
    kyc.document_expiry_dates,
    -- Risk Rating
    COALESCE(ar.metadata->>'risk_rating', 'MEDIUM') as customer_risk_rating,
    -- PEP Status
    COALESCE((ar.metadata->>'is_pep')::BOOLEAN, FALSE) as is_pep,
    ar.metadata->>'pep_category' as pep_category,
    -- Sanctions Screening
    COALESCE((ar.metadata->>'sanctions_clearance')::BOOLEAN, FALSE) as sanctions_clearance,
    ar.metadata->>'last_sanctions_screening' as last_sanctions_screening,
    -- Ongoing Monitoring
    COALESCE(kyc.next_review_date, ar.created_at + INTERVAL '1 year') as next_review_date,
    CASE 
        WHEN COALESCE(kyc.next_review_date, ar.created_at + INTERVAL '1 year') < NOW() 
        THEN 'OVERDUE'
        WHEN COALESCE(kyc.next_review_date, ar.created_at + INTERVAL '1 year') < NOW() + INTERVAL '30 days' 
        THEN 'DUE_SOON'
        ELSE 'CURRENT'
    END as review_status,
    -- Enhanced Due Diligence
    COALESCE((ar.metadata->>'edd_required')::BOOLEAN, FALSE) as edd_required,
    ar.metadata->>'edd_completion_date' as edd_completion_date,
    ar.metadata->>'edd_review_notes' as edd_notes
FROM core.account_registry ar
LEFT JOIN (
    SELECT 
        account_id,
        MAX(verification_level) as verification_level,
        MAX(verification_status) as verification_status,
        MAX(verified_at) as verified_at,
        MAX(expires_at) as expires_at,
        ARRAY_AGG(DISTINCT document_type) as document_types_verified,
        JSONB_OBJECT_AGG(document_type, document_expiry) as document_expiry_dates,
        MAX(next_review_date) as next_review_date
    FROM compliance.kyc_verifications
    GROUP BY account_id
) kyc ON ar.account_id = kyc.account_id
WHERE ar.status IN ('ACTIVE', 'PENDING_VERIFICATION');

COMMENT ON VIEW compliance.v_kyc_status_summary IS 
'KYC/AML customer verification status summary';

-- KYC Verifications table (if not exists)
CREATE TABLE IF NOT EXISTS compliance.kyc_verifications (
    verification_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id UUID NOT NULL REFERENCES core.account_registry(account_id),
    verification_level INTEGER NOT NULL, -- 1, 2, 3 (basic, standard, enhanced)
    verification_status VARCHAR(50) NOT NULL, -- PENDING, IN_PROGRESS, VERIFIED, REJECTED, EXPIRED
    verified_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ,
    document_type VARCHAR(50), -- ID, PROOF_OF_ADDRESS, INCOME, etc.
    document_expiry DATE,
    next_review_date DATE,
    verified_by UUID,
    verification_notes TEXT,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_kyc_account ON compliance.kyc_verifications(account_id);
CREATE INDEX IF NOT EXISTS idx_kyc_status ON compliance.kyc_verifications(verification_status);

-- =============================================================================
-- SECTION 7: OFAC/SANCTIONS SCREENING
-- =============================================================================

CREATE OR REPLACE VIEW compliance.v_sanctions_screening_results AS
SELECT 
    ssr.screening_id,
    ssr.account_id,
    ar.display_name,
    ar.primary_identifier,
    ssr.screening_list, -- OFAC_SDN, OFAC_CONS, UN, EU, HMT
    ssr.match_type, -- EXACT, PARTIAL, PHONETIC, FUZZY
    ssr.match_score,
    ssr.matched_name,
    ssr.matched_aliases,
    ssr.matched_address,
    ssr.listed_date,
    ssr.screening_status, -- CLEARED, POTENTIAL_MATCH, CONFIRMED_MATCH
    ssr.reviewed_by,
    ssr.reviewed_at,
    ssr.review_notes,
    ssr.screened_at,
    CASE 
        WHEN ssr.screening_status = 'CONFIRMED_MATCH' THEN 'BLOCK_ACCOUNT'
        WHEN ssr.screening_status = 'POTENTIAL_MATCH' THEN 'REQUIRES_REVIEW'
        WHEN ssr.match_score >= 90 THEN 'HIGH_CONFIDENCE_REVIEW'
        WHEN ssr.match_score >= 70 THEN 'MEDIUM_CONFIDENCE_REVIEW'
        ELSE 'CLEARED'
    END as recommended_action
FROM compliance.sanctions_screening ssr
JOIN core.account_registry ar ON ssr.account_id = ar.account_id
WHERE ssr.screened_at > NOW() - INTERVAL '90 days'
ORDER BY ssr.match_score DESC, ssr.screened_at DESC;

COMMENT ON VIEW compliance.v_sanctions_screening_results IS 
'OFAC and international sanctions screening results';

-- Sanctions Screening table
CREATE TABLE IF NOT EXISTS compliance.sanctions_screening (
    screening_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id UUID NOT NULL REFERENCES core.account_registry(account_id),
    screening_list VARCHAR(50) NOT NULL, -- OFAC_SDN, OFAC_CONS, UN, EU, HMT, DFAT
    match_type VARCHAR(50),
    match_score INTEGER CHECK (match_score BETWEEN 0 AND 100),
    matched_name TEXT,
    matched_aliases TEXT[],
    matched_address TEXT,
    listed_date DATE,
    screening_status VARCHAR(50) DEFAULT 'PENDING', -- PENDING, CLEARED, POTENTIAL_MATCH, CONFIRMED_MATCH
    reviewed_by UUID,
    reviewed_at TIMESTAMPTZ,
    review_notes TEXT,
    screened_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_sanctions_account ON compliance.sanctions_screening(account_id);
CREATE INDEX IF NOT EXISTS idx_sanctions_status ON compliance.sanctions_screening(screening_status);
CREATE INDEX IF NOT EXISTS idx_sanctions_score ON compliance.sanctions_screening(match_score) WHERE screening_status = 'PENDING';

-- =============================================================================
-- SECTION 8: REGULATORY REPORTING FUNCTIONS
-- =============================================================================

-- Generate FATCA Report
CREATE OR REPLACE FUNCTION compliance.generate_fatca_report(
    p_reporting_period VARCHAR(20),
    p_report_format VARCHAR(10) DEFAULT 'XML'
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = compliance, pg_temp
AS $$
DECLARE
    v_report JSONB;
    v_reportable_count INTEGER;
    v_total_value NUMERIC;
BEGIN
    SELECT 
        COUNT(*),
        SUM(account_balance_usd)
    INTO v_reportable_count, v_total_value
    FROM compliance.v_fatca_reportable_accounts
    WHERE fatca_classification = 'REPORTABLE';
    
    v_report := jsonb_build_object(
        'report_metadata', jsonb_build_object(
            'report_type', 'FATCA',
            'reporting_period', p_reporting_period,
            'generation_date', NOW(),
            'format', p_report_format,
            'fi_gid', 'XXXXXX.XXXXXX.XXXXXX.XXX' -- Placeholder
        ),
        'summary', jsonb_build_object(
            'total_accounts', v_reportable_count,
            'total_value_usd', COALESCE(v_total_value, 0),
            'account_breakdown', (
                SELECT jsonb_object_agg(fatca_classification, cnt)
                FROM (
                    SELECT fatca_classification, COUNT(*) as cnt
                    FROM compliance.v_fatca_reportable_accounts
                    GROUP BY fatca_classification
                ) sub
            )
        ),
        'accounts', (
            SELECT jsonb_agg(jsonb_build_object(
                'account_id', account_id,
                'account_holder', display_name,
                'us_indicia', us_indicia_type,
                'balance', account_balance_usd,
                'tin', us_tin
            ))
            FROM compliance.v_fatca_reportable_accounts
            WHERE fatca_classification = 'REPORTABLE'
        )
    );
    
    -- Log report generation
    INSERT INTO audit_comprehensive.permanent_access_log (
        operation_type, operation_subtype, additional_context
    ) VALUES (
        'REPORT_GENERATION',
        'FATCA',
        jsonb_build_object(
            'period', p_reporting_period,
            'accounts_reported', v_reportable_count
        )
    );
    
    RETURN v_report;
END;
$$;

COMMENT ON FUNCTION compliance.generate_fatca_report IS 
'Generates FATCA report for IRS/IGA partner jurisdiction';

-- Generate CRS Report
CREATE OR REPLACE FUNCTION compliance.generate_crs_report(
    p_reporting_year INTEGER,
    p_jurisdiction_code VARCHAR(2)
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = compliance, pg_temp
AS $$
DECLARE
    v_report JSONB;
    v_reportable_count INTEGER;
BEGIN
    SELECT COUNT(*) INTO v_reportable_count
    FROM compliance.v_crs_reportable_accounts
    WHERE crs_reporting_status = 'REPORTABLE'
    AND tax_residence = p_jurisdiction_code;
    
    v_report := jsonb_build_object(
        'message_type', 'CRS_PERSONAL_ACCOUNT_REPORT',
        'reporting_period', p_reporting_year::TEXT,
        'reporting_jurisdiction', p_jurisdiction_code,
        'timestamp', NOW(),
        'account_count', v_reportable_count,
        'accounts', (
            SELECT jsonb_agg(jsonb_build_object(
                'account_number', account_id,
                'account_holder', jsonb_build_object(
                    'name', display_name,
                    'tax_residence', tax_residence,
                    'tin', tax_identification_number,
                    'date_of_birth', date_ofbirth,
                    'place_of_birth', place_of_birth
                ),
                'account_balance', year_end_balance,
                'currency', account_currency,
                'payments', jsonb_build_object(
                    'interest', total_interest_earned,
                    'dividends', total_dividends,
                    'gross_proceeds', total_gross_proceeds
                )
            ))
            FROM compliance.v_crs_reportable_accounts
            WHERE crs_reporting_status = 'REPORTABLE'
            AND tax_residence = p_jurisdiction_code
        )
    );
    
    RETURN v_report;
END;
$$;

COMMENT ON FUNCTION compliance.generate_crs_report IS 
'Generates CRS report for OECD automatic exchange';

-- Create SAR Filing Record
CREATE OR REPLACE FUNCTION compliance.create_sar_filing(
    p_alert_id UUID,
    p_filing_officer_id UUID,
    p_suspicion_narrative TEXT
)
RETURNS VARCHAR(100)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = compliance, pg_temp
AS $$
DECLARE
    v_sar_reference VARCHAR(100);
    v_alert RECORD;
BEGIN
    -- Get alert details
    SELECT * INTO v_alert FROM compliance.aml_alerts WHERE alert_id = p_alert_id;
    
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Alert not found: %', p_alert_id;
    END IF;
    
    -- Generate SAR reference
    v_sar_reference := 'SAR-' || TO_CHAR(NOW(), 'YYYY') || '-' || 
                       LPAD(NEXTVAL('compliance.sar_sequence')::TEXT, 6, '0');
    
    -- Update alert with SAR info
    UPDATE compliance.aml_alerts
    SET sar_filed = TRUE,
        sar_reference = v_sar_reference,
        status = 'CLOSED',
        was_suspicious = TRUE,
        closed_at = NOW(),
        closed_by = p_filing_officer_id
    WHERE alert_id = p_alert_id;
    
    -- Log SAR filing
    INSERT INTO compliance.sar_filings (
        sar_reference,
        alert_id,
        account_id,
        suspicion_narrative,
        filed_by,
        filed_at,
        fincen_submitted
    ) VALUES (
        v_sar_reference,
        p_alert_id,
        v_alert.account_id,
        p_suspicion_narrative,
        p_filing_officer_id,
        NOW(),
        FALSE
    );
    
    RETURN v_sar_reference;
END;
$$;

COMMENT ON FUNCTION compliance.create_sar_filing IS 
'Creates Suspicious Activity Report filing record (FinCEN Form 111)';

-- SAR Filings table
CREATE TABLE IF NOT EXISTS compliance.sar_filings (
    filing_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    sar_reference VARCHAR(100) UNIQUE NOT NULL,
    alert_id UUID REFERENCES compliance.aml_alerts(alert_id),
    account_id UUID,
    suspicion_narrative TEXT,
    filed_by UUID,
    filed_at TIMESTAMPTZ DEFAULT NOW(),
    fincen_submitted BOOLEAN DEFAULT FALSE,
    fincen_confirmation VARCHAR(100),
    fincen_submitted_at TIMESTAMPTZ
);

-- Sequence for SAR numbers
CREATE SEQUENCE IF NOT EXISTS compliance.sar_sequence START 1;

-- =============================================================================
-- SECTION 9: GRANTS
-- =============================================================================

GRANT USAGE ON SCHEMA compliance TO ussd_audit;
GRANT SELECT ON compliance.v_fatca_reportable_accounts TO ussd_audit;
GRANT SELECT ON compliance.v_crs_reportable_accounts TO ussd_audit;
GRANT SELECT ON compliance.v_sar_candidates TO ussd_audit;
GRANT SELECT ON compliance.v_aml_monitoring_dashboard TO ussd_audit;
GRANT SELECT ON compliance.v_kyc_status_summary TO ussd_audit;
GRANT SELECT ON compliance.v_sanctions_screening_results TO ussd_audit;
GRANT EXECUTE ON FUNCTION compliance.generate_fatca_report TO ussd_audit;
GRANT EXECUTE ON FUNCTION compliance.generate_crs_report TO ussd_audit;
GRANT EXECUTE ON FUNCTION compliance.create_sar_filing TO ussd_audit;

COMMIT;

-- Verification
DO $$
BEGIN
    RAISE NOTICE '============================================';
    RAISE NOTICE 'Regulatory Reporting Views Complete';
    RAISE NOTICE '============================================';
    RAISE NOTICE 'Views created:';
    RAISE NOTICE '  - v_fatca_reportable_accounts (FATCA)';
    RAISE NOTICE '  - v_crs_reportable_accounts (CRS)';
    RAISE NOTICE '  - v_sar_candidates (AML/SAR)';
    RAISE NOTICE '  - v_aml_monitoring_dashboard';
    RAISE NOTICE '  - v_kyc_status_summary';
    RAISE NOTICE '  - v_sanctions_screening_results';
    RAISE NOTICE 'Functions created:';
    RAISE NOTICE '  - generate_fatca_report';
    RAISE NOTICE '  - generate_crs_report';
    RAISE NOTICE '  - create_sar_filing';
    RAISE NOTICE '============================================';
END;
$$;
