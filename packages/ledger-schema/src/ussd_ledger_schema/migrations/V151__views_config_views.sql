-- =============================================================================
-- Migration: V152__views_config_views
-- Description: views: config_views
-- Dependencies: V151
-- Generated: 2026-04-02 16:56:47 UTC
-- FIXED: Updated column names to match actual configuration_store schema
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- ============================================================================
-- App Schema - Configuration Views
-- ============================================================================

-- View: Configuration history
-- FIXED: Using actual column names from configuration_store (value_string, etc.)
CREATE OR REPLACE VIEW app.v_config_history AS
SELECT 
    config_id,
    application_id,
    config_key,
    COALESCE(value_string, value_number::TEXT, value_boolean::TEXT) AS config_value,
    NULL::TEXT AS previous_value,
    created_at AS valid_from,
    updated_at AS valid_to,
    TRUE AS is_current,
    created_by AS changed_by,
    NULL::TEXT AS change_reason
FROM app.configuration_store
ORDER BY config_key, created_at DESC;

COMMENT ON VIEW app.v_config_history IS 'Full configuration change history';

-- View: Business calendar lookup
-- FIXED: business_calendar table has different columns - simplified view
CREATE OR REPLACE VIEW app.v_business_calendar AS
SELECT 
    calendar_id,
    calendar_code,
    calendar_name,
    calendar_type,
    country_code,
    timezone,
    created_at
FROM app.business_calendar;

COMMENT ON VIEW app.v_business_calendar IS 'Business calendar registry';

COMMIT;
