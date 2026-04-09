-- =============================================================================
-- Migration: V156__views_audit_views
-- Description: views: audit_views
-- Dependencies: V155
-- Generated: 2026-04-02 16:56:47 UTC
-- FIXED: Removed references to non-existent tables and columns
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- ============================================================================
-- AUDIT FRAMEWORK VIEWS
-- Compliance: ISO 27001, SOC 2 Type II, GDPR
-- ============================================================================

-- =============================================================================
-- VIEW: Application Audit Trail
-- ISO 27001 A.8.15: Security event logging
-- =============================================================================

CREATE OR REPLACE VIEW app.v_application_audit AS
SELECT 
    at.audit_id,
    at.table_name,
    at.record_id,
    at.action,
    at.audit_event AS action_type,
    
    -- Change tracking
    at.old_data AS old_values,
    at.new_data AS new_values,
    
    -- Audit context
    at.audit_category AS category,
    at.audit_level AS severity,
    at.actor_account_id AS performed_by,
    at.actor_name AS performer_name,
    at.actor_type AS performer_type,
    at.session_id,
    
    -- Timestamp
    at.created_at AS performed_at,
    at.created_at AS recorded_at,
    
    -- Application context
    at.application_id,
    ar.app_code,
    
    -- Classification based on sensitivity
    CASE 
        WHEN at.table_name LIKE '%model_registry%' THEN 'confidential'
        WHEN at.table_name LIKE '%inference%' THEN 'restricted'
        WHEN at.audit_level = 'CRITICAL' THEN 'restricted'
        ELSE 'internal'
    END as data_classification

FROM core.audit_trail at
LEFT JOIN app.application_registry ar ON at.application_id = ar.application_id
WHERE at.table_name LIKE 'app.%' 
   OR at.table_name LIKE 'core.audit%'
ORDER BY at.created_at DESC;

COMMENT ON VIEW app.v_application_audit IS 'Application audit trail with change tracking. ISO 27001 A.8.15: Security event logging';

-- =============================================================================
-- VIEW: Security Events (simplified)
-- =============================================================================

CREATE OR REPLACE VIEW app.v_security_events AS
SELECT 
    at.audit_id AS event_id,
    at.action AS event_type,
    at.audit_category AS category,
    at.audit_level AS severity,
    at.audit_event AS description,
    at.actor_account_id AS user_id,
    at.actor_name AS user_name,
    at.client_ip AS source_ip,
    at.session_id,
    at.table_name AS target_table,
    at.record_id AS target_record,
    at.error_code,
    at.error_message,
    at.created_at AS event_time
FROM core.audit_trail at
WHERE at.audit_category = 'SECURITY'
   OR at.audit_level IN ('WARNING', 'ERROR', 'CRITICAL')
ORDER BY at.created_at DESC;

COMMENT ON VIEW app.v_security_events IS 'Security events and alerts';

COMMIT;
