-- =============================================================================
-- Migration: V199__triggers_compliance_triggers
-- Description: triggers: compliance_triggers
-- Dependencies: V198
-- Generated: 2026-04-02 16:56:48 UTC
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- ============================================================================
-- Compliance Triggers
-- ============================================================================

-- Trigger: Validate transaction limits
CREATE OR REPLACE FUNCTION core.validate_transaction_limit()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = core, public
AS $$
DECLARE
    v_limit DECIMAL(19,4);
    v_daily_total DECIMAL(19,4);
BEGIN
    -- Get account limit (simplified - would check entitlement limits)
    v_limit := 1000000; -- Default limit

    -- Calculate daily total
    SELECT COALESCE(SUM(amount), 0) INTO v_daily_total
    FROM core.movement_postings
    WHERE (debit_account_id = NEW.debit_account_id OR credit_account_id = NEW.credit_account_id)
    AND created_at >= CURRENT_DATE;

    IF (v_daily_total + NEW.amount) > v_limit THEN
        RAISE EXCEPTION 'Transaction would exceed daily limit: % > %', 
            (v_daily_total + NEW.amount), v_limit;
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_movements_validate_limit ON core.movement_postings;
CREATE TRIGGER trg_movements_validate_limit
    BEFORE INSERT ON core.movement_postings
    FOR EACH ROW
    EXECUTE FUNCTION core.validate_transaction_limit();

-- Trigger: Validate business hours
-- CRITICAL FIX: Aligned with actual app.business_calendar schema.
-- The table stores calendar rules (business_days array), not daily rows.
CREATE OR REPLACE FUNCTION core.validate_business_hours()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = core, app, public
AS $$
DECLARE
    v_is_business_day BOOLEAN := TRUE;
    v_today_iso_dow SMALLINT := EXTRACT(ISODOW FROM CURRENT_DATE)::SMALLINT;
    v_calendar_id UUID;
BEGIN
    -- Find default business calendar
    SELECT calendar_id INTO v_calendar_id
    FROM app.business_calendar
    WHERE is_default = TRUE
    LIMIT 1;
    
    IF v_calendar_id IS NOT NULL THEN
        -- Check if today is in business_days array
        IF NOT EXISTS (
            SELECT 1 FROM app.business_calendar
            WHERE calendar_id = v_calendar_id
            AND v_today_iso_dow = ANY(business_days)
        ) THEN
            v_is_business_day := FALSE;
        END IF;
        
        -- Check if today is a holiday
        IF EXISTS (
            SELECT 1 FROM app.business_holidays
            WHERE calendar_id = v_calendar_id
            AND holiday_date = CURRENT_DATE
        ) THEN
            v_is_business_day := FALSE;
        END IF;
    END IF;

    IF v_is_business_day = FALSE THEN
        -- Allow but flag in payload (transaction_log has no metadata column)
        NEW.payload := COALESCE(NEW.payload, '{}'::jsonb) || 
            jsonb_build_object('non_business_day', TRUE);
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_transactions_business_hours ON core.transaction_log;
CREATE TRIGGER trg_transactions_business_hours
    BEFORE INSERT ON core.transaction_log
    FOR EACH ROW
    EXECUTE FUNCTION core.validate_business_hours();

-- Trigger: Verify digital signature on document
CREATE OR REPLACE FUNCTION core.verify_document_signature()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = core, public
AS $$
BEGIN
    -- In production, would verify signature cryptographically
    -- For now, just ensure signature exists if required
    IF NEW.requires_signature AND NEW.signature_id IS NULL THEN
        RAISE EXCEPTION 'Document requires signature before approval';
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_documents_verify_signature ON core.document_registry;
CREATE TRIGGER trg_documents_verify_signature
    BEFORE UPDATE ON core.document_registry
    FOR EACH ROW
    WHEN (NEW.status = 'APPROVED')
    EXECUTE FUNCTION core.verify_document_signature();

COMMIT;
