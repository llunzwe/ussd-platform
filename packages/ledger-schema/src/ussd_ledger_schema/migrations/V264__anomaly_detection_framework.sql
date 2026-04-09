-- =============================================================================
-- Migration: V264__anomaly_detection_framework
-- Description: Advanced Anomaly Detection Framework with ML-based patterns
-- Compliance: PCI DSS 11.4, ISO 27001 A.12.2
-- Standards: NIST SP 800-53 SI-4, OWASP Fraud Prevention
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = true;

BEGIN;

-- =============================================================================
-- SECTION 1: FRAUD DETECTION SCHEMA
-- =============================================================================

CREATE SCHEMA IF NOT EXISTS fraud;
COMMENT ON SCHEMA fraud IS 'Advanced fraud detection and anomaly detection framework';

-- =============================================================================
-- SECTION 2: BEHAVIORAL BASELINE PROFILES
-- =============================================================================

CREATE TABLE IF NOT EXISTS fraud.behavioral_profiles (
    profile_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id UUID NOT NULL REFERENCES core.account_registry(account_id),
    
    -- Profile metadata
    profile_type VARCHAR(50) NOT NULL DEFAULT 'TRANSACTIONAL', -- TRANSACTIONAL, GEOGRAPHIC, TEMPORAL
    profile_period VARCHAR(20) NOT NULL, -- e.g., '2026-Q1'
    
    -- Transaction behavior
    avg_transaction_amount NUMERIC(20, 8),
    stddev_transaction_amount NUMERIC(20, 8),
    median_transaction_amount NUMERIC(20, 8),
    max_transaction_amount NUMERIC(20, 8),
    min_transaction_amount NUMERIC(20, 8),
    
    -- Frequency metrics
    avg_daily_transactions NUMERIC(10, 2),
    avg_weekly_transactions NUMERIC(10, 2),
    peak_hours INTEGER[], -- Hours of day with highest activity
    preferred_days INTEGER[], -- Days of week (0=Sunday)
    
    -- Geographic patterns
    typical_countries TEXT[],
    typical_regions TEXT[],
    typical_ip_ranges INET[],
    
    -- Counterparty patterns
    regular_counterparties UUID[],
    counterparties_count INTEGER,
    
    -- Device patterns
    typical_device_fingerprints TEXT[],
    typical_user_agents TEXT[],
    
    -- Anomaly thresholds (computed from historical data)
    amount_threshold_high NUMERIC(20, 8),
    amount_threshold_critical NUMERIC(20, 8),
    velocity_threshold_hourly INTEGER,
    velocity_threshold_daily INTEGER,
    
    -- Profile status
    is_active BOOLEAN DEFAULT TRUE,
    sample_size INTEGER, -- Number of transactions used to build profile
    confidence_score NUMERIC(5, 4), -- 0-1 confidence in profile accuracy
    
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW(),
    
    UNIQUE(account_id, profile_type, profile_period)
);

CREATE INDEX IF NOT EXISTS idx_fraud_profiles_account ON fraud.behavioral_profiles(account_id);
CREATE INDEX IF NOT EXISTS idx_fraud_profiles_active ON fraud.behavioral_profiles(is_active) WHERE is_active = TRUE;

COMMENT ON TABLE fraud.behavioral_profiles IS 
'Behavioral baseline profiles for anomaly detection';

-- =============================================================================
-- SECTION 3: ANOMALY DETECTION RULES
-- =============================================================================

CREATE TABLE IF NOT EXISTS fraud.anomaly_rules (
    rule_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    -- Rule definition
    rule_name VARCHAR(200) NOT NULL,
    rule_description TEXT,
    rule_category VARCHAR(50), -- VELOCITY, AMOUNT, GEOGRAPHIC, TEMPORAL, DEVICE, PATTERN
    rule_type VARCHAR(50), -- THRESHOLD, DEVIATION, PATTERN_MATCH, ML_MODEL
    
    -- Detection logic
    detection_sql TEXT, -- SQL condition for detection
    detection_threshold NUMERIC(20, 8),
    comparison_operator VARCHAR(10), -- >, <, =, >=, <=, !=
    lookback_period INTERVAL DEFAULT INTERVAL '30 days',
    
    -- Scoring
    base_risk_score INTEGER CHECK (base_risk_score BETWEEN 0 AND 100),
    score_multiplier NUMERIC(3, 2) DEFAULT 1.0,
    
    -- Response
    auto_action VARCHAR(50), -- BLOCK, CHALLENGE, ALERT, NONE
    alert_recipients TEXT[],
    
    -- Status
    is_active BOOLEAN DEFAULT TRUE,
    effective_date DATE DEFAULT CURRENT_DATE,
    expiry_date DATE,
    
    -- Performance
    execution_count BIGINT DEFAULT 0,
    detection_count BIGINT DEFAULT 0,
    avg_execution_time_ms NUMERIC(10, 2),
    
    created_at TIMESTAMPTZ DEFAULT NOW(),
    created_by UUID,
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

COMMENT ON TABLE fraud.anomaly_rules IS 
'Rules for anomaly and fraud detection';

-- Insert default anomaly rules
INSERT INTO fraud.anomaly_rules (
    rule_name, rule_description, rule_category, rule_type,
    detection_threshold, comparison_operator, base_risk_score,
    auto_action, is_active
) VALUES 
(
    'VELOCITY-001: Transaction Spike',
    'Detects sudden spike in transaction frequency',
    'VELOCITY', 'DEVIATION',
    3.0, '>', 60,
    'CHALLENGE', TRUE
),
(
    'AMOUNT-001: Unusually Large Transaction',
    'Transaction amount exceeds 3 standard deviations from mean',
    'AMOUNT', 'DEVIATION',
    3.0, '>', 70,
    'CHALLENGE', TRUE
),
(
    'GEO-001: Impossible Travel',
    'Transactions from geographically distant locations within short time',
    'GEOGRAPHIC', 'PATTERN_MATCH',
    500, '>', 90,
    'BLOCK', TRUE
),
(
    'TIME-001: Unusual Hour Activity',
    'Activity outside normal hours for account',
    'TEMPORAL', 'DEVIATION',
    2.0, '>', 40,
    'ALERT', TRUE
),
(
    'DEVICE-001: New Device',
    'First-time access from unrecognized device',
    'DEVICE', 'PATTERN_MATCH',
    1, '=', 30,
    'CHALLENGE', TRUE
)
ON CONFLICT DO NOTHING;

-- =============================================================================
-- SECTION 4: ANOMALY DETECTION RESULTS
-- =============================================================================

CREATE TABLE IF NOT EXISTS fraud.anomaly_detections (
    detection_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    -- Detection context
    account_id UUID REFERENCES core.account_registry(account_id),
    transaction_id UUID,  -- References core.transaction_log (composite PK prevents direct FK)
    rule_id UUID REFERENCES fraud.anomaly_rules(rule_id),
    
    -- Detection details
    detection_type VARCHAR(50), -- VELOCITY, AMOUNT, GEOGRAPHIC, TEMPORAL, DEVICE
    detection_subtype VARCHAR(100),
    risk_score INTEGER CHECK (risk_score BETWEEN 0 AND 100),
    severity VARCHAR(20), -- LOW, MEDIUM, HIGH, CRITICAL
    
    -- Detection data
    expected_value NUMERIC(20, 8),
    actual_value NUMERIC(20, 8),
    deviation_percentage NUMERIC(10, 2),
    
    -- Context
    detection_context JSONB, -- Full context of the detection
    related_detections UUID[], -- Other detections for same transaction/account
    
    -- Status
    detection_status VARCHAR(50) DEFAULT 'OPEN', -- OPEN, REVIEWING, CONFIRMED_FRAUD, FALSE_POSITIVE, CLOSED
    reviewed_by UUID,
    reviewed_at TIMESTAMPTZ,
    review_notes TEXT,
    
    -- Actions taken
    action_taken VARCHAR(50), -- BLOCKED, CHALLENGED, ALLOWED, ESCALATED
    action_timestamp TIMESTAMPTZ,
    
    created_at TIMESTAMPTZ DEFAULT NOW(),
    
    CONSTRAINT valid_severity CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL'))
);

CREATE INDEX IF NOT EXISTS idx_fraud_detections_account ON fraud.anomaly_detections(account_id);
CREATE INDEX IF NOT EXISTS idx_fraud_detections_transaction ON fraud.anomaly_detections(transaction_id);
CREATE INDEX IF NOT EXISTS idx_fraud_detections_status ON fraud.anomaly_detections(detection_status);
CREATE INDEX IF NOT EXISTS idx_fraud_detections_score ON fraud.anomaly_detections(risk_score);
CREATE INDEX IF NOT EXISTS idx_fraud_detections_created ON fraud.anomaly_detections(created_at);

COMMENT ON TABLE fraud.anomaly_detections IS 
'Record of all anomaly detections and their disposition';

-- =============================================================================
-- SECTION 5: BEHAVIORAL ANOMALIES VIEW
-- =============================================================================

CREATE OR REPLACE VIEW fraud.v_behavioral_anomalies AS
WITH user_behavior AS (
    SELECT 
        tl.initiator_account_id as account_id,
        ar.display_name,
        COUNT(*) as txn_count_24h,
        SUM(tl.amount) as total_volume_24h,
        AVG(tl.amount) as avg_amount_24h,
        MAX(tl.amount) as max_amount_24h,
        MIN(tl.amount) as min_amount_24h,
        SUM(CASE WHEN tl.status = 'FAILED' THEN 1 ELSE 0 END) as failed_count,
        COUNT(DISTINCT tl.counterparty_account_id) as unique_counterparties,
        COUNT(DISTINCT date_trunc('hour', tl.committed_at)) as active_hours,
        MODE() WITHIN GROUP (ORDER BY date_part('hour', tl.committed_at)) as preferred_hour,
        -- Velocity metrics
        MAX(hourly_count.cnt) as peak_hourly_volume
    FROM core.transaction_log tl
    JOIN core.account_registry ar ON tl.initiator_account_id = ar.account_id
    LEFT JOIN LATERAL (
        SELECT date_trunc('hour', committed_at) as hr, COUNT(*) as cnt
        FROM core.transaction_log tl2
        WHERE tl2.initiator_account_id = tl.initiator_account_id
        AND tl2.committed_at > NOW() - INTERVAL '24 hours'
        GROUP BY date_trunc('hour', committed_at)
    ) hourly_count ON TRUE
    WHERE tl.committed_at > NOW() - INTERVAL '24 hours'
    GROUP BY tl.initiator_account_id, ar.display_name
),
historical_behavior AS (
    SELECT 
        bp.account_id,
        bp.avg_daily_transactions as hist_avg_daily,
        bp.avg_transaction_amount as hist_avg_amount,
        bp.amount_threshold_high as hist_threshold_high,
        bp.velocity_threshold_daily as hist_velocity_daily
    FROM fraud.behavioral_profiles bp
    WHERE bp.is_active = TRUE
),
comparisons AS (
    SELECT 
        ub.*,
        COALESCE(hb.hist_avg_daily, 5) as baseline_daily,
        COALESCE(hb.hist_avg_amount, ub.avg_amount_24h) as baseline_amount,
        COALESCE(hb.hist_threshold_high, ub.avg_amount_24h * 3) as baseline_threshold,
        COALESCE(hb.hist_velocity_daily, 20) as baseline_velocity
    FROM user_behavior ub
    LEFT JOIN historical_behavior hb ON ub.account_id = hb.account_id
),
anomaly_calc AS (
    SELECT 
        c.*,
        -- Calculate deviations
        CASE 
            WHEN c.baseline_daily > 0 
            THEN (c.txn_count_24h - c.baseline_daily) / c.baseline_daily * 100
            ELSE 0 
        END as volume_deviation_pct,
        CASE 
            WHEN c.baseline_amount > 0 
            THEN (c.avg_amount_24h - c.baseline_amount) / c.baseline_amount * 100
            ELSE 0 
        END as amount_deviation_pct,
        -- Risk scoring
        CASE 
            WHEN c.txn_count_24h > c.baseline_velocity * 5 THEN 40
            WHEN c.txn_count_24h > c.baseline_velocity * 3 THEN 25
            WHEN c.txn_count_24h > c.baseline_velocity * 2 THEN 15
            ELSE 0
        END +
        CASE 
            WHEN c.max_amount_24h > c.baseline_threshold * 2 THEN 30
            WHEN c.max_amount_24h > c.baseline_threshold THEN 20
            ELSE 0
        END +
        CASE 
            WHEN c.failed_count > c.txn_count_24h * 0.5 THEN 20
            WHEN c.failed_count > c.txn_count_24h * 0.3 THEN 10
            ELSE 0
        END +
        CASE 
            WHEN c.unique_counterparties > 20 THEN 10
            WHEN c.unique_counterparties > 10 THEN 5
            ELSE 0
        END as calculated_risk_score
    FROM comparisons c
)
SELECT 
    account_id,
    display_name,
    txn_count_24h,
    total_volume_24h,
    avg_amount_24h,
    max_amount_24h,
    failed_count,
    unique_counterparties,
    active_hours,
    preferred_hour,
    peak_hourly_volume,
    baseline_daily,
    baseline_amount,
    baseline_threshold,
    ROUND(volume_deviation_pct::NUMERIC, 2) as volume_deviation_pct,
    ROUND(amount_deviation_pct::NUMERIC, 2) as amount_deviation_pct,
    calculated_risk_score,
    CASE 
        WHEN calculated_risk_score >= 70 THEN 'HIGH_RISK_ANOMALY'
        WHEN calculated_risk_score >= 50 THEN 'MEDIUM_RISK_ANOMALY'
        WHEN calculated_risk_score >= 30 THEN 'LOW_RISK_ANOMALY'
        ELSE 'NORMAL'
    END as anomaly_classification,
    CASE 
        WHEN calculated_risk_score >= 70 THEN 'CRITICAL'
        WHEN calculated_risk_score >= 50 THEN 'HIGH'
        WHEN calculated_risk_score >= 30 THEN 'MEDIUM'
        ELSE 'LOW'
    END as severity,
    NOW() as detected_at,
    ARRAY_REMOVE(ARRAY[
        CASE WHEN txn_count_24h > baseline_velocity * 3 THEN 'VELOCITY_ANOMALY' END,
        CASE WHEN max_amount_24h > baseline_threshold THEN 'AMOUNT_ANOMALY' END,
        CASE WHEN failed_count > txn_count_24h * 0.3 THEN 'HIGH_FAILURE_RATE' END,
        CASE WHEN unique_counterparties > 10 THEN 'COUNTERPARTY_ANOMALY' END
    ], NULL) as anomaly_indicators
FROM anomaly_calc
WHERE calculated_risk_score >= 30  -- Only show anomalous accounts
ORDER BY calculated_risk_score DESC;

COMMENT ON VIEW fraud.v_behavioral_anomalies IS 
'Real-time behavioral anomaly detection based on deviation from historical patterns';

-- =============================================================================
-- SECTION 6: VELOCITY ANOMALY DETECTION FUNCTION
-- =============================================================================

CREATE OR REPLACE FUNCTION fraud.detect_velocity_anomalies(
    p_lookback_hours INTEGER DEFAULT 1,
    p_threshold_multiplier NUMERIC DEFAULT 3.0
)
RETURNS TABLE (
    account_id UUID,
    account_name TEXT,
    current_velocity INTEGER,
    historical_avg_velocity NUMERIC,
    deviation_multiplier NUMERIC,
    risk_score INTEGER,
    detection_timestamp TIMESTAMPTZ
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = fraud, core, pg_temp
AS $$
BEGIN
    RETURN QUERY
    WITH current_velocity AS (
        SELECT 
            tl.initiator_account_id,
            COUNT(*) as txn_count
        FROM core.transaction_log tl
        WHERE tl.committed_at > NOW() - (p_lookback_hours || ' hours')::INTERVAL
        AND tl.status = 'COMPLETED'
        GROUP BY tl.initiator_account_id
    ),
    historical_velocity AS (
        SELECT 
            tl.initiator_account_id,
            AVG(hourly_counts.cnt) as avg_hourly_velocity
        FROM core.transaction_log tl
        JOIN LATERAL (
            SELECT date_trunc('hour', committed_at) as hr, COUNT(*) as cnt
            FROM core.transaction_log tl2
            WHERE tl2.initiator_account_id = tl.initiator_account_id
            AND tl2.committed_at > NOW() - INTERVAL '30 days'
            GROUP BY date_trunc('hour', committed_at)
        ) hourly_counts ON TRUE
        WHERE tl.committed_at > NOW() - INTERVAL '30 days'
        GROUP BY tl.initiator_account_id
    )
    SELECT 
        cv.initiator_account_id,
        ar.display_name::TEXT,
        cv.txn_count::INTEGER,
        ROUND(hv.avg_hourly_velocity::NUMERIC, 2),
        CASE 
            WHEN hv.avg_hourly_velocity > 0 
            THEN ROUND((cv.txn_count / hv.avg_hourly_velocity)::NUMERIC, 2)
            ELSE 999.99
        END,
        CASE 
            WHEN hv.avg_hourly_velocity > 0 AND cv.txn_count > hv.avg_hourly_velocity * p_threshold_multiplier * 2 THEN 90
            WHEN hv.avg_hourly_velocity > 0 AND cv.txn_count > hv.avg_hourly_velocity * p_threshold_multiplier THEN 70
            WHEN hv.avg_hourly_velocity > 0 AND cv.txn_count > hv.avg_hourly_velocity * 2 THEN 50
            ELSE 20
        END::INTEGER,
        NOW()
    FROM current_velocity cv
    JOIN historical_velocity hv ON cv.initiator_account_id = hv.initiator_account_id
    JOIN core.account_registry ar ON cv.initiator_account_id = ar.account_id
    WHERE cv.txn_count > GREATEST(hv.avg_hourly_velocity * p_threshold_multiplier, 5)
    ORDER BY cv.txn_count DESC;
END;
$$;

COMMENT ON FUNCTION fraud.detect_velocity_anomalies IS 
'Detects accounts with unusual transaction velocity compared to historical patterns';

-- =============================================================================
-- SECTION 7: GEOLOCATION ANOMALY DETECTION
-- =============================================================================

CREATE OR REPLACE VIEW fraud.v_geolocation_anomalies AS
WITH session_locations AS (
    SELECT 
        us.session_id,
        us.account_id,
        us.msisdn_hash,
        us.session_start_time,
        us.session_end_time,
        us.ip_address,
        us.device_fingerprint,
        -- Extract location from IP or metadata
        COALESCE(
            us.session_context->>'geo_country',
            us.device_fingerprint->>'country'
        ) as country_code,
        COALESCE(
            (us.session_context->>'geo_lat')::NUMERIC,
            0
        ) as latitude,
        COALESCE(
            (us.session_context->>'geo_lon')::NUMERIC,
            0
        ) as longitude,
        LAG(us.session_start_time) OVER (
            PARTITION BY us.account_id 
            ORDER BY us.session_start_time
        ) as prev_session_time,
        LAG(latitude) OVER (
            PARTITION BY us.account_id 
            ORDER BY us.session_start_time
        ) as prev_latitude,
        LAG(longitude) OVER (
            PARTITION BY us.account_id 
            ORDER BY us.session_start_time
        ) as prev_longitude
    FROM ussd.ussd_sessions us
    WHERE us.session_start_time > NOW() - INTERVAL '24 hours'
),
impossible_travel AS (
    SELECT 
        sl.*,
        -- Calculate distance using Haversine formula approximation
        CASE 
            WHEN sl.prev_latitude IS NOT NULL AND sl.latitude IS NOT NULL
            THEN 6371 * 2 * ASIN(SQRT(
                POWER(SIN(RADIANS(sl.latitude - sl.prev_latitude) / 2), 2) +
                COS(RADIANS(sl.prev_latitude)) * COS(RADIANS(sl.latitude)) *
                POWER(SIN(RADIANS(sl.longitude - sl.prev_longitude) / 2), 2)
            ))
            ELSE NULL
        END as distance_km,
        -- Calculate time difference in hours
        EXTRACT(EPOCH FROM (sl.session_start_time - sl.prev_session_time)) / 3600 as hours_diff
    FROM session_locations sl
)
SELECT 
    it.account_id,
    ar.display_name,
    it.session_id,
    it.session_start_time,
    it.country_code as current_country,
    it.latitude as current_lat,
    it.longitude as current_lon,
    it.prev_session_time,
    it.distance_km,
    it.hours_diff,
    CASE 
        WHEN it.hours_diff > 0 THEN ROUND((it.distance_km / it.hours_diff)::NUMERIC, 2)
        ELSE NULL
    END as implied_speed_kmh,
    CASE 
        WHEN it.distance_km > 500 AND it.hours_diff < 1 THEN 'IMPOSSIBLE_TRAVEL'
        WHEN it.distance_km > 1000 AND it.hours_diff < 3 THEN 'SUSPICIOUS_TRAVEL'
        WHEN it.distance_km > 500 AND it.hours_diff < 2 THEN 'RAPID_TRAVEL'
        ELSE 'NORMAL'
    END as travel_classification,
    CASE 
        WHEN it.distance_km > 500 AND it.hours_diff < 1 THEN 95
        WHEN it.distance_km > 1000 AND it.hours_diff < 3 THEN 80
        WHEN it.distance_km > 500 AND it.hours_diff < 2 THEN 60
        ELSE 10
    END as risk_score,
    NOW() as detected_at
FROM impossible_travel it
JOIN core.account_registry ar ON it.account_id = ar.account_id
WHERE it.distance_km > 100  -- Only flag significant distances
AND it.hours_diff < 24  -- Within reasonable time window
ORDER BY 
    CASE 
        WHEN it.distance_km > 500 AND it.hours_diff < 1 THEN 1
        WHEN it.distance_km > 1000 AND it.hours_diff < 3 THEN 2
        ELSE 3
    END,
    it.distance_km DESC;

COMMENT ON VIEW fraud.v_geolocation_anomalies IS 
'Detects impossible or suspicious travel patterns based on geolocation data';

-- =============================================================================
-- SECTION 8: AUTOMATED ALERTING FUNCTION
-- =============================================================================

CREATE OR REPLACE FUNCTION fraud.check_anomalies_and_alert()
RETURNS INTEGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = fraud, observability, pg_temp
AS $$
DECLARE
    v_anomaly RECORD;
    v_alert_id BIGINT;
    v_alert_count INTEGER := 0;
BEGIN
    -- Check behavioral anomalies
    FOR v_anomaly IN 
        SELECT * FROM fraud.v_behavioral_anomalies 
        WHERE severity IN ('HIGH', 'CRITICAL')
        AND account_id NOT IN (
            SELECT account_id FROM fraud.anomaly_detections 
            WHERE created_at > NOW() - INTERVAL '1 hour'
            AND detection_status = 'OPEN'
        )
    LOOP
        -- Create detection record
        INSERT INTO fraud.anomaly_detections (
            account_id,
            detection_type,
            detection_subtype,
            risk_score,
            severity,
            actual_value,
            detection_context,
            detection_status
        ) VALUES (
            v_anomaly.account_id,
            'BEHAVIORAL',
            v_anomaly.anomaly_classification,
            v_anomaly.calculated_risk_score,
            v_anomaly.severity,
            v_anomaly.txn_count_24h,
            jsonb_build_object(
                'volume_24h', v_anomaly.total_volume_24h,
                'max_amount', v_anomaly.max_amount_24h,
                'failed_count', v_anomaly.failed_count,
                'indicators', v_anomaly.anomaly_indicators
            ),
            'OPEN'
        );
        
        -- Create observability alert
        INSERT INTO observability.alerts (
            rule_id,
            severity,
            alert_state,
            alert_summary,
            labels,
            fired_at
        )
        SELECT 
            rule_id,
            v_anomaly.severity::VARCHAR(20),
            'FIRING',
            'Behavioral anomaly detected for account: ' || v_anomaly.display_name,
            jsonb_build_object(
                'account_id', v_anomaly.account_id,
                'anomaly_type', v_anomaly.anomaly_classification,
                'risk_score', v_anomaly.calculated_risk_score,
                'detection_view', 'fraud.v_behavioral_anomalies'
            ),
            NOW()
        FROM observability.alert_rules
        WHERE rule_name = 'BEHAVIORAL_ANOMALY'
        ON CONFLICT DO NOTHING
        RETURNING alert_id INTO v_alert_id;
        
        v_alert_count := v_alert_count + 1;
    END LOOP;
    
    -- Check geolocation anomalies
    FOR v_anomaly IN 
        SELECT * FROM fraud.v_geolocation_anomalies 
        WHERE travel_classification = 'IMPOSSIBLE_TRAVEL'
        AND account_id NOT IN (
            SELECT account_id FROM fraud.anomaly_detections 
            WHERE created_at > NOW() - INTERVAL '1 hour'
            AND detection_type = 'GEOGRAPHIC'
        )
    LOOP
        INSERT INTO fraud.anomaly_detections (
            account_id,
            detection_type,
            detection_subtype,
            risk_score,
            severity,
            actual_value,
            detection_context
        ) VALUES (
            v_anomaly.account_id,
            'GEOGRAPHIC',
            v_anomaly.travel_classification,
            v_anomaly.risk_score,
            'CRITICAL',
            v_anomaly.implied_speed_kmh,
            jsonb_build_object(
                'distance_km', v_anomaly.distance_km,
                'hours_diff', v_anomaly.hours_diff,
                'countries', ARRAY[v_anomaly.current_country]
            )
        );
        
        v_alert_count := v_alert_count + 1;
    END LOOP;
    
    RETURN v_alert_count;
END;
$$;

COMMENT ON FUNCTION fraud.check_anomalies_and_alert IS 
'Automated anomaly detection and alerting job function';

-- =============================================================================
-- SECTION 9: PROFILE BUILDING FUNCTION
-- =============================================================================

CREATE OR REPLACE FUNCTION fraud.build_behavioral_profile(
    p_account_id UUID,
    p_profile_period VARCHAR(20) DEFAULT TO_CHAR(NOW(), 'YYYY-Q')
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = fraud, core, pg_temp
AS $$
DECLARE
    v_profile_id UUID;
    v_stats RECORD;
BEGIN
    -- Calculate statistics from transaction history
    SELECT 
        COUNT(*) as txn_count,
        AVG(amount) as avg_amount,
        STDDEV(amount) as stddev_amount,
        PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY amount) as median_amount,
        MAX(amount) as max_amount,
        MIN(amount) as min_amount,
        AVG(daily_counts.cnt) as avg_daily_txns,
        MODE() WITHIN GROUP (ORDER BY date_part('hour', committed_at)) as preferred_hour,
        ARRAY_AGG(DISTINCT counterparty_account_id) FILTER (WHERE counterparty_account_id IS NOT NULL) as counterparties
    INTO v_stats
    FROM core.transaction_log tl
    JOIN LATERAL (
        SELECT date_trunc('day', committed_at) as day, COUNT(*) as cnt
        FROM core.transaction_log tl2
        WHERE tl2.initiator_account_id = p_account_id
        AND tl2.committed_at > NOW() - INTERVAL '90 days'
        GROUP BY date_trunc('day', committed_at)
    ) daily_counts ON TRUE
    WHERE tl.initiator_account_id = p_account_id
    AND tl.committed_at > NOW() - INTERVAL '90 days'
    AND tl.status = 'COMPLETED';
    
    -- Insert or update profile
    INSERT INTO fraud.behavioral_profiles (
        account_id,
        profile_type,
        profile_period,
        avg_transaction_amount,
        stddev_transaction_amount,
        median_transaction_amount,
        max_transaction_amount,
        min_transaction_amount,
        avg_daily_transactions,
        preferred_hours,
        regular_counterparties,
        counterparties_count,
        amount_threshold_high,
        amount_threshold_critical,
        velocity_threshold_daily,
        is_active,
        sample_size,
        confidence_score
    ) VALUES (
        p_account_id,
        'TRANSACTIONAL',
        p_profile_period,
        v_stats.avg_amount,
        v_stats.stddev_amount,
        v_stats.median_amount,
        v_stats.max_amount,
        v_stats.min_amount,
        v_stats.avg_daily_txns,
        ARRAY[v_stats.preferred_hour::INTEGER],
        v_stats.counterparties,
        COALESCE(array_length(v_stats.counterparties, 1), 0),
        COALESCE(v_stats.avg_amount + (2 * v_stats.stddev_amount), v_stats.avg_amount * 2),
        COALESCE(v_stats.avg_amount + (3 * v_stats.stddev_amount), v_stats.avg_amount * 3),
        GREATEST(v_stats.avg_daily_txns * 2, 10),
        TRUE,
        v_stats.txn_count,
        CASE 
            WHEN v_stats.txn_count >= 30 THEN 0.95
            WHEN v_stats.txn_count >= 10 THEN 0.75
            ELSE 0.50
        END
    )
    ON CONFLICT (account_id, profile_type, profile_period) DO UPDATE SET
        avg_transaction_amount = EXCLUDED.avg_transaction_amount,
        stddev_transaction_amount = EXCLUDED.stddev_transaction_amount,
        median_transaction_amount = EXCLUDED.median_transaction_amount,
        max_transaction_amount = EXCLUDED.max_transaction_amount,
        min_transaction_amount = EXCLUDED.min_transaction_amount,
        avg_daily_transactions = EXCLUDED.avg_daily_transactions,
        amount_threshold_high = EXCLUDED.amount_threshold_high,
        amount_threshold_critical = EXCLUDED.amount_threshold_critical,
        sample_size = EXCLUDED.sample_size,
        confidence_score = EXCLUDED.confidence_score,
        updated_at = NOW()
    RETURNING profile_id INTO v_profile_id;
    
    RETURN v_profile_id;
END;
$$;

COMMENT ON FUNCTION fraud.build_behavioral_profile IS 
'Builds behavioral profile for an account based on historical transaction patterns';

-- =============================================================================
-- SECTION 10: GRANTS AND PERMISSIONS
-- =============================================================================

GRANT USAGE ON SCHEMA fraud TO ussd_app_user, ussd_audit;
GRANT SELECT ON fraud.v_behavioral_anomalies TO ussd_audit;
GRANT SELECT ON fraud.v_geolocation_anomalies TO ussd_audit;
GRANT EXECUTE ON FUNCTION fraud.detect_velocity_anomalies TO ussd_audit;
GRANT EXECUTE ON FUNCTION fraud.check_anomalies_and_alert TO ussd_app_user;
GRANT EXECUTE ON FUNCTION fraud.build_behavioral_profile TO ussd_app_user;

-- Row-level security
ALTER TABLE fraud.anomaly_detections ENABLE ROW LEVEL SECURITY;

CREATE POLICY fraud_detection_access ON fraud.anomaly_detections
    FOR ALL
    USING (pg_has_role(current_user, 'ussd_audit', 'MEMBER'));

COMMIT;

-- Verification
DO $$
BEGIN
    RAISE NOTICE '============================================';
    RAISE NOTICE 'Anomaly Detection Framework Complete';
    RAISE NOTICE '============================================';
    RAISE NOTICE 'Tables created:';
    RAISE NOTICE '  - behavioral_profiles';
    RAISE NOTICE '  - anomaly_rules';
    RAISE NOTICE '  - anomaly_detections';
    RAISE NOTICE 'Views created:';
    RAISE NOTICE '  - v_behavioral_anomalies';
    RAISE NOTICE '  - v_geolocation_anomalies';
    RAISE NOTICE 'Functions created:';
    RAISE NOTICE '  - detect_velocity_anomalies';
    RAISE NOTICE '  - check_anomalies_and_alert';
    RAISE NOTICE '  - build_behavioral_profile';
    RAISE NOTICE '============================================';
    RAISE NOTICE 'Schedule: SELECT fraud.check_anomalies_and_alert();';
    RAISE NOTICE 'Run every 5 minutes for real-time detection';
    RAISE NOTICE '============================================';
END;
$$;
