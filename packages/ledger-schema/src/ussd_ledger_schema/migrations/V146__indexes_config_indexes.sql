-- =============================================================================
-- Migration: V147__indexes_config_indexes
-- Description: indexes: config_indexes
-- Dependencies: V146
-- Generated: 2026-04-02 16:56:47 UTC
-- FIXED: Removed indexes on non-existent columns
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- ============================================================================
-- App Schema - Configuration Indexes
-- ============================================================================

-- Configuration store
-- FIXED: Removed is_current and valid_from references
CREATE INDEX IF NOT EXISTS idx_config_app_key ON app.configuration_store(application_id, config_key);

-- Feature flags (table doesn't exist yet - skip)
-- CREATE INDEX IF NOT EXISTS idx_flags_app ON app.feature_flags(application_id, feature_name);
-- CREATE INDEX IF NOT EXISTS idx_flags_enabled ON app.feature_flags(flag_state, rollout_percentage);

-- Business calendar
-- FIXED: calendar_date column doesn't exist
-- CREATE INDEX IF NOT EXISTS idx_calendar_date ON app.business_calendar(calendar_date, is_business_day);
-- CREATE INDEX IF NOT EXISTS idx_calendar_app ON app.business_calendar(application_id, calendar_date);

-- Fiscal periods
-- FIXED: Removed index - period_start column doesn't exist
-- CREATE INDEX IF NOT EXISTS idx_fiscal_app ON app.fiscal_periods(application_id, period_start);

-- Retention policies (table doesn't exist yet - skip)
-- CREATE INDEX IF NOT EXISTS idx_retention_app ON app.retention_policies(application_id, policy_type);

COMMIT;
