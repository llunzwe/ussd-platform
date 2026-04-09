-- =============================================================================
-- Migration: V207__operational_error_localization
-- Description: operational: error_localization
-- Dependencies: V206
-- Generated: 2026-04-02 16:56:48 UTC
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- =============================================================================
-- USSD KERNEL OPERATIONAL SCHEMA - Error Localization
-- Enterprise-Grade Immutable Ledger System
-- =============================================================================
-- FILENAME:    000_error_localization.sql
-- SCHEMA:      app
-- TABLES:      error_codes, error_localizations
-- DESCRIPTION: Multi-language error message support for USSD responses
-- 
-- COMPLIANCE:  Accessibility, Internationalization (i18n)
-- =============================================================================

-- =============================================================================
-- TABLE: error_codes - Master Error Code Registry
-- =============================================================================

CREATE TABLE IF NOT EXISTS app.error_codes (
    error_code VARCHAR(20) PRIMARY KEY,
    error_category VARCHAR(50) NOT NULL CHECK (error_category IN (
        'VALIDATION', 'AUTHORIZATION', 'AUTHENTICATION', 'BUSINESS_RULE', 
        'SYSTEM', 'NETWORK', 'TIMEOUT', 'INSUFFICIENT_FUNDS', 'LIMIT_EXCEEDED',
        'ACCOUNT_BLOCKED', 'INVALID_PIN', 'SESSION_EXPIRED', 'SERVICE_UNAVAILABLE'
    )),
    severity VARCHAR(20) DEFAULT 'ERROR' CHECK (severity IN ('DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL')),
    http_status_code INTEGER CHECK (http_status_code BETWEEN 100 AND 599),
    
    -- Default message (English fallback)
    default_message TEXT NOT NULL,
    default_message_detail TEXT,
    
    -- Error handling instructions
    retry_allowed BOOLEAN DEFAULT FALSE,
    retry_after_seconds INTEGER,
    suggested_action VARCHAR(200),
    
    -- Logging and alerting
    log_level VARCHAR(20) DEFAULT 'ERROR',
    alert_on_occurrence BOOLEAN DEFAULT FALSE,
    alert_threshold_count INTEGER,
    alert_threshold_window_minutes INTEGER,
    
    -- Metadata
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW(),
    created_by UUID,
    
    CONSTRAINT chk_retry_config CHECK (
        retry_allowed = FALSE OR 
        (retry_allowed = TRUE AND retry_after_seconds IS NOT NULL)
    )
);

COMMENT ON TABLE app.error_codes IS 'Master registry of all system error codes with categorization';

-- =============================================================================
-- TABLE: error_localizations - Multi-Language Error Messages
-- =============================================================================

CREATE TABLE IF NOT EXISTS app.error_localizations (
    localization_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    error_code VARCHAR(20) NOT NULL REFERENCES app.error_codes(error_code) ON DELETE CASCADE,
    
    -- Language and region
    language_code VARCHAR(5) NOT NULL, -- ISO 639-1 (e.g., 'en', 'sw', 'fr')
    region_code VARCHAR(2),            -- ISO 3166-1 (e.g., 'KE', 'TZ', 'UG')
    locale VARCHAR(10) GENERATED ALWAYS AS (
        CASE 
            WHEN region_code IS NOT NULL THEN language_code || '_' || region_code
            ELSE language_code
        END
    ) STORED,
    
    -- Localized content
    message TEXT NOT NULL,
    message_detail TEXT,
    user_friendly_description TEXT,    -- Simplified explanation for end users
    suggested_action_localized TEXT,   -- Localized action guidance
    
    -- USSD-specific formatting
    max_length_short INTEGER DEFAULT 160,  -- Short SMS/USSD limit
    max_length_long INTEGER DEFAULT 320,   -- Long message limit
    
    -- Localization metadata
    translated_by VARCHAR(100),
    reviewed_by VARCHAR(100),
    translation_date DATE,
    approved BOOLEAN DEFAULT FALSE,
    
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW(),
    
    UNIQUE(error_code, locale)
);

COMMENT ON TABLE app.error_localizations IS 'Localized error messages for multi-language USSD support';

CREATE INDEX IF NOT EXISTS idx_error_localizations_lookup ON app.error_localizations(error_code, locale, is_active);
CREATE INDEX IF NOT EXISTS idx_error_localizations_language ON app.error_localizations(language_code, is_active);

-- =============================================================================
-- FUNCTION: Get Localized Error Message
-- =============================================================================

CREATE OR REPLACE FUNCTION app.get_localized_error(
    p_error_code VARCHAR(20),
    p_locale VARCHAR(10) DEFAULT 'en',
    p_variables JSONB DEFAULT '{}'
) RETURNS TABLE (
    error_code VARCHAR(20),
    message TEXT,
    message_detail TEXT,
    severity VARCHAR(20),
    retry_allowed BOOLEAN,
    retry_after_seconds INTEGER,
    suggested_action TEXT
) AS $$
DECLARE
    v_language VARCHAR(2);
    v_region VARCHAR(2);
    v_localization RECORD;
    v_message TEXT;
    v_detail TEXT;
BEGIN
    -- Parse locale (e.g., 'en_KE' -> 'en', 'KE')
    v_language := SPLIT_PART(p_locale, '_', 1);
    v_region := NULLIF(SPLIT_PART(p_locale, '_', 2), '');
    
    -- Try exact locale match first
    SELECT * INTO v_localization
    FROM app.error_localizations
    WHERE error_code = p_error_code
    AND locale = p_locale
    AND is_active = TRUE
    AND approved = TRUE;
    
    -- Fallback to language-only match
    IF NOT FOUND THEN
        SELECT * INTO v_localization
        FROM app.error_localizations
        WHERE error_code = p_error_code
        AND language_code = v_language
        AND region_code IS NULL
        AND is_active = TRUE
        AND approved = TRUE;
    END IF;
    
    -- Fallback to default message from error_codes
    IF FOUND THEN
        v_message := v_localization.message;
        v_detail := v_localization.message_detail;
    ELSE
        SELECT default_message, default_message_detail 
        INTO v_message, v_detail
        FROM app.error_codes
        WHERE error_code = p_error_code;
    END IF;
    
    -- Variable substitution (simple template: {{variable_name}})
    IF p_variables IS NOT NULL THEN
        FOR var_key, var_value IN SELECT * FROM jsonb_each_text(p_variables)
        LOOP
            v_message := REPLACE(v_message, '{{' || var_key || '}}', COALESCE(var_value, ''));
            v_detail := REPLACE(v_detail, '{{' || var_key || '}}', COALESCE(var_value, ''));
        END LOOP;
    END IF;
    
    RETURN QUERY
    SELECT 
        ec.error_code,
        COALESCE(v_message, ec.default_message),
        COALESCE(v_detail, ec.default_message_detail),
        ec.severity,
        ec.retry_allowed,
        ec.retry_after_seconds,
        COALESCE(v_localization.suggested_action_localized, ec.suggested_action)
    FROM app.error_codes ec
    WHERE ec.error_code = p_error_code;
END;
$$ LANGUAGE plpgsql STABLE;

COMMENT ON FUNCTION app.get_localized_error IS 'Retrieves localized error message with variable substitution';

-- =============================================================================
-- SEED DATA: Common Error Codes
-- =============================================================================

INSERT INTO app.error_codes (error_code, error_category, severity, http_status_code, default_message, default_message_detail, retry_allowed, suggested_action, log_level) VALUES
('INSUFFICIENT_FUNDS', 'INSUFFICIENT_FUNDS', 'ERROR', 422, 'Insufficient funds for this transaction.', 'Your account balance is too low to complete this transaction.', FALSE, 'Please deposit funds or use a different account.', 'INFO'),
('INVALID_PIN', 'AUTHENTICATION', 'WARNING', 401, 'Invalid PIN entered.', 'The PIN you entered is incorrect. Please try again.', TRUE, 30, 'Please enter your correct PIN.', 'WARNING'),
('ACCOUNT_BLOCKED', 'ACCOUNT_BLOCKED', 'ERROR', 403, 'Your account is blocked.', 'Your account has been blocked due to security concerns.', FALSE, 'Please contact customer support.', 'ERROR'),
('SESSION_EXPIRED', 'TIMEOUT', 'ERROR', 440, 'Your session has expired.', 'Your session timed out due to inactivity.', TRUE, 0, 'Please start a new session.', 'INFO'),
('INVALID_AMOUNT', 'VALIDATION', 'ERROR', 400, 'Invalid amount entered.', 'The amount you entered is not valid.', TRUE, 0, 'Please enter a valid amount.', 'INFO'),
('DAILY_LIMIT_EXCEEDED', 'LIMIT_EXCEEDED', 'ERROR', 429, 'Daily transaction limit exceeded.', 'You have reached your daily transaction limit.', FALSE, 'Please try again tomorrow or contact support to increase your limit.', 'WARNING'),
('SERVICE_UNAVAILABLE', 'SERVICE_UNAVAILABLE', 'ERROR', 503, 'Service temporarily unavailable.', 'The service is currently unavailable. Please try again later.', TRUE, 60, 'Please try again in a few minutes.', 'ERROR'),
('INVALID_ACCOUNT', 'VALIDATION', 'ERROR', 404, 'Account not found.', 'The account number you entered does not exist.', TRUE, 'Please check the account number and try again.', 'INFO'),
('TRANSACTION_FAILED', 'SYSTEM', 'ERROR', 500, 'Transaction failed.', 'An error occurred while processing your transaction.', TRUE, 'Please try again or contact support if the problem persists.', 'ERROR'),
('NETWORK_ERROR', 'NETWORK', 'ERROR', 502, 'Network error.', 'Unable to connect to the network. Please try again.', TRUE, 30, 'Please check your connection and try again.', 'WARNING')
ON CONFLICT (error_code) DO NOTHING;

-- =============================================================================
-- SEED DATA: Localizations (Swahili examples)
-- =============================================================================

INSERT INTO app.error_localizations (error_code, language_code, region_code, message, message_detail, user_friendly_description, suggested_action_localized, approved) VALUES
('INSUFFICIENT_FUNDS', 'sw', 'KE', 'Pesa hazitoshi kwa muamala huu.', 'Salio la akaunti yako ni dogo kukamilisha muamala.', 'Huna pesa za kutosha.', 'Tafadhali weka pesa au tumia akaunti nyingine.', TRUE),
('INVALID_PIN', 'sw', 'KE', 'PIN uliyoingiza si sahihi.', 'PIN uliyoingiza haikubaliki.', 'PIN imekosewa.', 'Tafadhali ingiza PIN yako sahihi.', TRUE),
('SESSION_EXPIRED', 'sw', 'KE', 'Kipindi chako kimekwisha.', 'Kipindi chako kimekwisha kwa kutofanya chochote.', 'Muda umekwisha.', 'Tafadhali anza kipindi kipya.', TRUE)
ON CONFLICT (error_code, locale) DO NOTHING;

-- =============================================================================
-- RLS
-- =============================================================================

ALTER TABLE app.error_codes ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.error_localizations ENABLE ROW LEVEL SECURITY;

CREATE POLICY error_codes_read ON app.error_codes FOR SELECT TO ussd_kernel_role USING (true);
CREATE POLICY error_codes_write ON app.error_codes FOR ALL TO ussd_admin_role USING (true);

CREATE POLICY error_localizations_read ON app.error_localizations FOR SELECT TO ussd_kernel_role USING (true);
CREATE POLICY error_localizations_write ON app.error_localizations FOR ALL TO ussd_admin_role USING (true);

-- =============================================================================
-- END OF FILE
-- =============================================================================

COMMIT;
