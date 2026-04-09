-- =============================================================================
-- Migration: V266__data_lineage_quality_framework
-- Description: Data Lineage Tracking and Data Quality Framework
-- Compliance: GDPR Article 30, ISO 27001 A.12.1, SOX 404
-- Standards: Data Management Body of Knowledge (DMBOK)
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = true;

BEGIN;

-- =============================================================================
-- SECTION 1: DATA LINEAGE SCHEMA
-- =============================================================================

CREATE SCHEMA IF NOT EXISTS lineage;
COMMENT ON SCHEMA lineage IS 'Data lineage tracking and impact analysis framework';

-- =============================================================================
-- SECTION 2: FIELD-LEVEL DATA LINEAGE
-- =============================================================================

CREATE TABLE IF NOT EXISTS lineage.field_lineage (
    lineage_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    -- Source field
    source_schema VARCHAR(100) NOT NULL,
    source_table VARCHAR(100) NOT NULL,
    source_column VARCHAR(100) NOT NULL,
    source_data_type VARCHAR(100),
    
    -- Target field
    target_schema VARCHAR(100) NOT NULL,
    target_table VARCHAR(100) NOT NULL,
    target_column VARCHAR(100) NOT NULL,
    target_data_type VARCHAR(100),
    
    -- Transformation details
    transformation_type VARCHAR(50), -- DIRECT_COPY, AGGREGATION, DERIVATION, CALCULATION, LOOKUP
    transformation_logic TEXT, -- SQL expression or description
    transformation_function VARCHAR(100),
    
    -- Business context
    business_term VARCHAR(200), -- Business glossary term
    business_definition TEXT,
    data_owner_id UUID, -- Reference to account_registry
    steward_id UUID,
    
    -- Data classification
    pii_classification VARCHAR(50), -- NONE, INDIRECT, DIRECT, SENSITIVE
    sensitivity_level INTEGER CHECK (sensitivity_level BETWEEN 1 AND 5),
    retention_classification VARCHAR(50),
    
    -- Quality rules
    quality_rules JSONB, -- Array of quality check rules
    quality_score NUMERIC(5, 2),
    
    -- Verification
    verified BOOLEAN DEFAULT FALSE,
    verified_at TIMESTAMPTZ,
    verified_by UUID,
    
    -- Metadata
    created_at TIMESTAMPTZ DEFAULT NOW(),
    created_by UUID,
    updated_at TIMESTAMPTZ DEFAULT NOW(),
    
    UNIQUE(source_schema, source_table, source_column, target_schema, target_table, target_column)
);

CREATE INDEX IF NOT EXISTS idx_lineage_source ON lineage.field_lineage(source_schema, source_table, source_column);
CREATE INDEX IF NOT EXISTS idx_lineage_target ON lineage.field_lineage(target_schema, target_table, target_column);
CREATE INDEX IF NOT EXISTS idx_lineage_term ON lineage.field_lineage(business_term);
CREATE INDEX IF NOT EXISTS idx_lineage_owner ON lineage.field_lineage(data_owner_id);
CREATE INDEX IF NOT EXISTS idx_lineage_pii ON lineage.field_lineage(pii_classification) WHERE pii_classification != 'NONE';

COMMENT ON TABLE lineage.field_lineage IS 
'Field-level data lineage tracking (GDPR Article 30 - Record of Processing)';

-- =============================================================================
-- SECTION 3: DATA FLOW TRACKING
-- =============================================================================

CREATE TABLE IF NOT EXISTS lineage.data_flows (
    flow_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    -- Flow identification
    flow_name VARCHAR(200) NOT NULL,
    flow_description TEXT,
    flow_type VARCHAR(50), -- ETL, ELT, STREAMING, API, MANUAL
    
    -- Source and target systems
    source_system VARCHAR(100) NOT NULL,
    source_connection_details JSONB,
    target_system VARCHAR(100) NOT NULL,
    target_connection_details JSONB,
    
    -- Processing details
    processing_logic TEXT,
    schedule_cron VARCHAR(100),
    frequency VARCHAR(50), -- REALTIME, HOURLY, DAILY, WEEKLY, MONTHLY
    
    -- Data volume
    avg_records_processed BIGINT,
    avg_processing_time_seconds INTEGER,
    
    -- Status
    is_active BOOLEAN DEFAULT TRUE,
    last_run_at TIMESTAMPTZ,
    last_run_status VARCHAR(50), -- SUCCESS, FAILED, RUNNING
    last_run_records INTEGER,
    
    -- Compliance
    gdpr_purpose VARCHAR(100),
    legal_basis VARCHAR(50),
    data_retention_days INTEGER,
    
    created_at TIMESTAMPTZ DEFAULT NOW(),
    created_by UUID,
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_lineage_flows_active ON lineage.data_flows(is_active) WHERE is_active = TRUE;
CREATE INDEX IF NOT EXISTS idx_lineage_flows_source ON lineage.data_flows(source_system);

COMMENT ON TABLE lineage.data_flows IS 
'Data flow definitions for ETL/ELT processes';

-- Flow execution log
CREATE TABLE IF NOT EXISTS lineage.flow_executions (
    execution_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    flow_id UUID NOT NULL REFERENCES lineage.data_flows(flow_id),
    
    execution_start TIMESTAMPTZ DEFAULT NOW(),
    execution_end TIMESTAMPTZ,
    execution_status VARCHAR(50), -- SUCCESS, FAILED, PARTIAL
    
    records_read BIGINT,
    records_written BIGINT,
    records_rejected BIGINT,
    
    error_message TEXT,
    error_details JSONB,
    
    execution_metadata JSONB -- Additional execution context
);

CREATE INDEX IF NOT EXISTS idx_lineage_exec_flow ON lineage.flow_executions(flow_id, execution_start DESC);

-- =============================================================================
-- SECTION 4: DATA QUALITY FRAMEWORK SCHEMA
-- =============================================================================

-- Data quality rules
CREATE TABLE IF NOT EXISTS data_quality.rules (
    rule_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    -- Rule identification
    rule_name VARCHAR(200) NOT NULL,
    rule_description TEXT,
    rule_category VARCHAR(50), -- COMPLETENESS, ACCURACY, CONSISTENCY, VALIDITY, TIMELINESS, UNIQUENESS
    rule_severity VARCHAR(20), -- INFO, WARNING, ERROR, CRITICAL
    
    -- Target
    target_schema VARCHAR(100) NOT NULL,
    target_table VARCHAR(100) NOT NULL,
    target_column VARCHAR(100),
    
    -- Rule logic
    rule_type VARCHAR(50), -- SQL, REGEX, RANGE, LOOKUP, CUSTOM
    rule_logic TEXT NOT NULL, -- SQL condition or expression
    rule_parameters JSONB, -- Parameters for dynamic rules
    
    -- Thresholds
    warning_threshold NUMERIC(5, 2), -- Percentage
    error_threshold NUMERIC(5, 2),
    
    -- Schedule
    is_scheduled BOOLEAN DEFAULT FALSE,
    schedule_expression VARCHAR(100), -- Cron expression
    
    -- Status
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    created_by UUID,
    
    UNIQUE(target_schema, target_table, rule_name)
);

CREATE INDEX IF NOT EXISTS idx_dq_rules_target ON data_quality.rules(target_schema, target_table);
CREATE INDEX IF NOT EXISTS idx_dq_rules_active ON data_quality.rules(is_active) WHERE is_active = TRUE;

COMMENT ON TABLE data_quality.rules IS 
'Data quality rules and validation logic';

-- Data quality check results
CREATE TABLE IF NOT EXISTS data_quality.check_results (
    result_id UUID NOT NULL DEFAULT gen_random_uuid(),
    rule_id UUID NOT NULL REFERENCES data_quality.rules(rule_id),
    
    -- Execution context
    check_timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (result_id, check_timestamp),
    check_batch_id UUID, -- Groups multiple checks together
    
    -- Results
    total_records BIGINT,
    passed_records BIGINT,
    failed_records BIGINT,
    
    pass_rate NUMERIC(5, 2),
    quality_score NUMERIC(5, 2),
    
    -- Failed samples (limited to prevent data explosion)
    failed_samples JSONB, -- Array of up to 100 failed record samples
    
    -- Status
    check_status VARCHAR(50), -- PASSED, WARNING, FAILED, ERROR
    error_message TEXT,
    
    execution_time_ms INTEGER,
    
    created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_dq_results_rule ON data_quality.check_results(rule_id, check_timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_dq_results_status ON data_quality.check_results(check_status);
CREATE INDEX IF NOT EXISTS idx_dq_results_timestamp ON data_quality.check_results(check_timestamp);

-- Convert to hypertable
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'timescaledb') THEN
        PERFORM create_hypertable(
            'data_quality.check_results',
            'check_timestamp',
            chunk_time_interval => INTERVAL '7 days',
            if_not_exists => TRUE
        );
    END IF;
EXCEPTION WHEN OTHERS THEN
    RAISE NOTICE 'TimescaleDB hypertable creation skipped: %', SQLERRM;
END;
$$;

COMMENT ON TABLE data_quality.check_results IS 
'Data quality check execution results (time-series)';

-- =============================================================================
-- SECTION 5: LINEAGE TRACKING FUNCTION
-- =============================================================================

CREATE OR REPLACE FUNCTION lineage.track_field_lineage(
    p_source_schema VARCHAR(100),
    p_source_table VARCHAR(100),
    p_source_column VARCHAR(100),
    p_target_schema VARCHAR(100),
    p_target_table VARCHAR(100),
    p_target_column VARCHAR(100),
    p_transformation_type VARCHAR(50),
    p_transformation_logic TEXT DEFAULT NULL,
    p_business_term VARCHAR(200) DEFAULT NULL,
    p_data_owner_id UUID DEFAULT NULL,
    p_pii_classification VARCHAR(50) DEFAULT 'NONE'
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = lineage, pg_temp
AS $$
DECLARE
    v_lineage_id UUID;
    v_source_datatype VARCHAR(100);
    v_target_datatype VARCHAR(100);
BEGIN
    -- Get source column data type
    SELECT data_type INTO v_source_datatype
    FROM information_schema.columns
    WHERE table_schema = p_source_schema
    AND table_name = p_source_table
    AND column_name = p_source_column;
    
    -- Get target column data type
    SELECT data_type INTO v_target_datatype
    FROM information_schema.columns
    WHERE table_schema = p_target_schema
    AND table_name = p_target_table
    AND column_name = p_target_column;
    
    INSERT INTO lineage.field_lineage (
        source_schema,
        source_table,
        source_column,
        source_data_type,
        target_schema,
        target_table,
        target_column,
        target_data_type,
        transformation_type,
        transformation_logic,
        business_term,
        data_owner_id,
        pii_classification,
        sensitivity_level,
        created_by
    ) VALUES (
        p_source_schema,
        p_source_table,
        p_source_column,
        v_source_datatype,
        p_target_schema,
        p_target_table,
        p_target_column,
        v_target_datatype,
        p_transformation_type,
        COALESCE(p_transformation_logic, p_transformation_type || ' from ' || p_source_table || '.' || p_source_column),
        p_business_term,
        p_data_owner_id,
        p_pii_classification,
        CASE p_pii_classification
            WHEN 'DIRECT' THEN 5
            WHEN 'INDIRECT' THEN 3
            WHEN 'SENSITIVE' THEN 4
            ELSE 1
        END,
        current_user::UUID
    )
    ON CONFLICT (source_schema, source_table, source_column, target_schema, target_table, target_column)
    DO UPDATE SET
        transformation_type = EXCLUDED.transformation_type,
        transformation_logic = EXCLUDED.transformation_logic,
        updated_at = NOW()
    RETURNING lineage_id INTO v_lineage_id;
    
    RETURN v_lineage_id;
END;
$$;

COMMENT ON FUNCTION lineage.track_field_lineage IS 
'Tracks field-level data lineage for impact analysis';

-- =============================================================================
-- SECTION 6: LINEAGE IMPACT ANALYSIS FUNCTION
-- =============================================================================

CREATE OR REPLACE FUNCTION lineage.get_downstream_impact(
    p_schema VARCHAR(100),
    p_table VARCHAR(100),
    p_column VARCHAR(100) DEFAULT NULL
)
RETURNS TABLE (
    impact_level INTEGER,
    target_schema VARCHAR(100),
    target_table VARCHAR(100),
    target_column VARCHAR(100),
    transformation_type VARCHAR(50),
    business_term VARCHAR(200),
    path TEXT[]
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = lineage, pg_temp
AS $$
BEGIN
    RETURN QUERY
    WITH RECURSIVE impact_tree AS (
        -- Base case: direct dependencies
        SELECT 
            1 as level,
            fl.target_schema,
            fl.target_table,
            fl.target_column,
            fl.transformation_type,
            fl.business_term,
            ARRAY[fl.source_schema || '.' || fl.source_table || '.' || fl.source_column] as path
        FROM lineage.field_lineage fl
        WHERE fl.source_schema = p_schema
        AND fl.source_table = p_table
        AND (p_column IS NULL OR fl.source_column = p_column)
        
        UNION ALL
        
        -- Recursive: downstream dependencies
        SELECT 
            it.level + 1,
            fl.target_schema,
            fl.target_table,
            fl.target_column,
            fl.transformation_type,
            fl.business_term,
            it.path || (fl.source_schema || '.' || fl.source_table || '.' || fl.source_column)
        FROM lineage.field_lineage fl
        JOIN impact_tree it ON (
            fl.source_schema = it.target_schema
            AND fl.source_table = it.target_table
            AND fl.source_column = it.target_column
        )
        WHERE it.level < 10  -- Prevent infinite recursion
        AND NOT (fl.target_schema || '.' || fl.target_table || '.' || fl.target_column) = ANY(it.path)  -- Prevent cycles
    )
    SELECT 
        it.level,
        it.target_schema,
        it.target_table,
        it.target_column,
        it.transformation_type,
        it.business_term,
        it.path
    FROM impact_tree it
    ORDER BY it.level, it.target_schema, it.target_table;
END;
$$;

COMMENT ON FUNCTION lineage.get_downstream_impact IS 
'Analyzes downstream impact of changes to a field';

-- =============================================================================
-- SECTION 7: DATA QUALITY CHECK FUNCTION
-- =============================================================================

CREATE OR REPLACE FUNCTION data_quality.run_quality_check(
    p_rule_id UUID,
    p_sample_limit INTEGER DEFAULT 1000
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = data_quality, pg_temp
AS $$
DECLARE
    v_rule RECORD;
    v_result_id UUID;
    v_total BIGINT;
    v_passed BIGINT;
    v_failed BIGINT;
    v_pass_rate NUMERIC(5, 2);
    v_quality_score NUMERIC(5, 2);
    v_status VARCHAR(50);
    v_start_time TIMESTAMPTZ;
    v_failed_samples JSONB;
BEGIN
    v_start_time := clock_timestamp();
    
    -- Get rule details
    SELECT * INTO v_rule FROM data_quality.rules WHERE rule_id = p_rule_id;
    
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Quality rule not found: %', p_rule_id;
    END IF;
    
    -- Execute dynamic quality check
    EXECUTE format('
        WITH check_result AS (
            SELECT 
                COUNT(*) as total,
                COUNT(*) FILTER (%s) as passed,
                COUNT(*) FILTER (NOT (%s)) as failed
            FROM %I.%I
        ),
        failed_samples AS (
            SELECT jsonb_agg(row_to_json(t)) 
            FROM (
                SELECT *
                FROM %I.%I
                WHERE NOT (%s)
                LIMIT %s
            ) t
        )
        SELECT 
            cr.total,
            cr.passed,
            cr.failed,
            CASE WHEN cr.total > 0 THEN (cr.passed::NUMERIC / cr.total * 100) ELSE 100 END,
            fs.jsonb_agg
        FROM check_result cr
        CROSS JOIN failed_samples fs
    ', v_rule.rule_logic, v_rule.rule_logic,
       v_rule.target_schema, v_rule.target_table,
       v_rule.target_schema, v_rule.target_table,
       v_rule.rule_logic, p_sample_limit)
    INTO v_total, v_passed, v_failed, v_pass_rate, v_failed_samples;
    
    -- Calculate quality score
    v_quality_score := v_pass_rate;
    
    -- Determine status
    v_status := CASE 
        WHEN v_pass_rate >= COALESCE(v_rule.error_threshold, 95) THEN 'PASSED'
        WHEN v_pass_rate >= COALESCE(v_rule.warning_threshold, 80) THEN 'WARNING'
        ELSE 'FAILED'
    END;
    
    -- Record result
    INSERT INTO data_quality.check_results (
        rule_id,
        total_records,
        passed_records,
        failed_records,
        pass_rate,
        quality_score,
        failed_samples,
        check_status,
        execution_time_ms
    ) VALUES (
        p_rule_id,
        v_total,
        v_passed,
        v_failed,
        v_pass_rate,
        v_quality_score,
        v_failed_samples,
        v_status,
        EXTRACT(MILLISECOND FROM clock_timestamp() - v_start_time)::INTEGER
    )
    RETURNING result_id INTO v_result_id;
    
    RETURN v_result_id;
END;
$$;

COMMENT ON FUNCTION data_quality.run_quality_check IS 
'Executes a data quality rule and records results';

-- =============================================================================
-- SECTION 8: TABLE-LEVEL QUALITY CHECKS
-- =============================================================================

CREATE OR REPLACE FUNCTION data_quality.run_table_quality_checks(
    p_schema VARCHAR(100),
    p_table VARCHAR(100)
)
RETURNS TABLE (
    rule_name VARCHAR(200),
    check_status VARCHAR(50),
    total_records BIGINT,
    failed_records BIGINT,
    pass_rate NUMERIC(5, 2),
    execution_time_ms INTEGER
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = data_quality, pg_temp
AS $$
DECLARE
    v_rule RECORD;
    v_result_id UUID;
    v_result RECORD;
BEGIN
    FOR v_rule IN 
        SELECT * FROM data_quality.rules 
        WHERE target_schema = p_schema 
        AND target_table = p_table
        AND is_active = TRUE
    LOOP
        v_result_id := data_quality.run_quality_check(v_rule.rule_id);
        
        SELECT 
            cr.check_status,
            cr.total_records,
            cr.failed_records,
            cr.pass_rate,
            cr.execution_time_ms
        INTO v_result
        FROM data_quality.check_results cr
        WHERE cr.result_id = v_result_id;
        
        rule_name := v_rule.rule_name;
        check_status := v_result.check_status;
        total_records := v_result.total_records;
        failed_records := v_result.failed_records;
        pass_rate := v_result.pass_rate;
        execution_time_ms := v_result.execution_time_ms;
        
        RETURN NEXT;
    END LOOP;
END;
$$;

COMMENT ON FUNCTION data_quality.run_table_quality_checks IS 
'Runs all quality checks for a specific table';

-- =============================================================================
-- SECTION 9: QUALITY DASHBOARD VIEW
-- =============================================================================

CREATE OR REPLACE VIEW data_quality.v_quality_dashboard AS
WITH recent_checks AS (
    SELECT DISTINCT ON (rule_id)
        rule_id,
        check_timestamp,
        pass_rate,
        quality_score,
        check_status,
        total_records,
        failed_records
    FROM data_quality.check_results
    ORDER BY rule_id, check_timestamp DESC
),
rule_info AS (
    SELECT 
        r.rule_id,
        r.rule_name,
        r.rule_category,
        r.target_schema,
        r.target_table,
        r.target_column,
        r.rule_severity,
        r.is_active
    FROM data_quality.rules r
)
SELECT 
    ri.rule_id,
    ri.rule_name,
    ri.rule_category,
    ri.rule_severity,
    ri.target_schema,
    ri.target_table,
    COALESCE(ri.target_column, '*') as target_column,
    ri.is_active as rule_active,
    rc.check_timestamp as last_check,
    rc.pass_rate as last_pass_rate,
    rc.quality_score as last_quality_score,
    rc.check_status as last_status,
    rc.total_records as records_checked,
    rc.failed_records,
    CASE 
        WHEN rc.check_status = 'FAILED' THEN 'CRITICAL'
        WHEN rc.check_status = 'WARNING' THEN 'WARNING'
        WHEN rc.check_status = 'PASSED' THEN 'HEALTHY'
        ELSE 'NOT_CHECKED'
    END as overall_status,
    -- Trend (compare to previous check)
    CASE 
        WHEN prev.pass_rate IS NULL THEN 'NO_HISTORY'
        WHEN rc.pass_rate > prev.pass_rate THEN 'IMPROVING'
        WHEN rc.pass_rate < prev.pass_rate THEN 'DEGRADING'
        ELSE 'STABLE'
    END as trend
FROM rule_info ri
LEFT JOIN recent_checks rc ON ri.rule_id = rc.rule_id
LEFT JOIN LATERAL (
    SELECT pass_rate
    FROM data_quality.check_results cr2
    WHERE cr2.rule_id = ri.rule_id
    AND cr2.check_timestamp < rc.check_timestamp
    ORDER BY cr2.check_timestamp DESC
    LIMIT 1
) prev ON TRUE
ORDER BY 
    CASE rc.check_status 
        WHEN 'FAILED' THEN 1 
        WHEN 'WARNING' THEN 2 
        WHEN 'PASSED' THEN 3 
        ELSE 4 
    END,
    ri.target_schema,
    ri.target_table;

COMMENT ON VIEW data_quality.v_quality_dashboard IS 
'Quality dashboard showing latest check results for all rules';

-- =============================================================================
-- SECTION 10: LINEAGE VIEWS
-- =============================================================================

-- PII data flow view
CREATE OR REPLACE VIEW lineage.v_pii_data_flows AS
SELECT 
    fl.source_schema || '.' || fl.source_table || '.' || fl.source_column as source_field,
    fl.target_schema || '.' || fl.target_table || '.' || fl.target_column as target_field,
    fl.pii_classification,
    fl.sensitivity_level,
    fl.transformation_type,
    fl.business_term,
    ar.display_name as data_owner,
    fl.verified,
    fl.created_at as lineage_created
FROM lineage.field_lineage fl
LEFT JOIN core.account_registry ar ON fl.data_owner_id = ar.account_id
WHERE fl.pii_classification IN ('DIRECT', 'INDIRECT', 'SENSITIVE')
ORDER BY fl.sensitivity_level DESC, fl.created_at DESC;

COMMENT ON VIEW lineage.v_pii_data_flows IS 
'Tracks flow of PII data through the system';

-- Data lineage graph view (for visualization)
CREATE OR REPLACE VIEW lineage.v_lineage_graph AS
SELECT 
    fl.lineage_id,
    jsonb_build_object(
        'id', fl.source_schema || '.' || fl.source_table || '.' || fl.source_column,
        'type', 'field',
        'schema', fl.source_schema,
        'table', fl.source_table,
        'column', fl.source_column
    ) as source_node,
    jsonb_build_object(
        'id', fl.target_schema || '.' || fl.target_table || '.' || fl.target_column,
        'type', 'field',
        'schema', fl.target_schema,
        'table', fl.target_table,
        'column', fl.target_column
    ) as target_node,
    jsonb_build_object(
        'type', fl.transformation_type,
        'verified', fl.verified,
        'pii', fl.pii_classification
    ) as edge_properties
FROM lineage.field_lineage fl
WHERE fl.verified = TRUE OR fl.created_at > NOW() - INTERVAL '7 days';

COMMENT ON VIEW lineage.v_lineage_graph IS 
'Graph representation of data lineage for visualization tools';

-- =============================================================================
-- SECTION 11: GRANTS
-- =============================================================================

GRANT USAGE ON SCHEMA lineage TO ussd_audit, ussd_app_user;
GRANT USAGE ON SCHEMA data_quality TO ussd_audit, ussd_app_user;
GRANT SELECT ON lineage.field_lineage TO ussd_audit;
GRANT SELECT ON lineage.data_flows TO ussd_audit;
GRANT SELECT ON lineage.flow_executions TO ussd_audit;
GRANT SELECT ON data_quality.rules TO ussd_audit;
GRANT SELECT ON data_quality.check_results TO ussd_audit;
GRANT SELECT ON lineage.v_pii_data_flows TO ussd_audit;
GRANT SELECT ON lineage.v_lineage_graph TO ussd_audit;
GRANT SELECT ON data_quality.v_quality_dashboard TO ussd_audit;
GRANT EXECUTE ON FUNCTION lineage.track_field_lineage TO ussd_app_user;
GRANT EXECUTE ON FUNCTION lineage.get_downstream_impact TO ussd_audit;
GRANT EXECUTE ON FUNCTION data_quality.run_quality_check TO ussd_app_user;
GRANT EXECUTE ON FUNCTION data_quality.run_table_quality_checks TO ussd_app_user;

COMMIT;

-- Verification
DO $$
BEGIN
    RAISE NOTICE '============================================';
    RAISE NOTICE 'Data Lineage & Quality Framework Complete';
    RAISE NOTICE '============================================';
    RAISE NOTICE 'Tables created:';
    RAISE NOTICE '  - lineage.field_lineage';
    RAISE NOTICE '  - lineage.data_flows';
    RAISE NOTICE '  - lineage.flow_executions';
    RAISE NOTICE '  - data_quality.rules';
    RAISE NOTICE '  - data_quality.check_results';
    RAISE NOTICE 'Views created:';
    RAISE NOTICE '  - v_pii_data_flows';
    RAISE NOTICE '  - v_lineage_graph';
    RAISE NOTICE '  - v_quality_dashboard';
    RAISE NOTICE 'Functions created:';
    RAISE NOTICE '  - track_field_lineage';
    RAISE NOTICE '  - get_downstream_impact';
    RAISE NOTICE '  - run_quality_check';
    RAISE NOTICE '  - run_table_quality_checks';
    RAISE NOTICE '============================================';
END;
$$;
