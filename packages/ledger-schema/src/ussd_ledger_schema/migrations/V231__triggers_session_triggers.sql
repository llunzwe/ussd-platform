-- =============================================================================
-- Migration: V232__triggers_session_triggers
-- Description: triggers: session_triggers
-- Dependencies: V231
-- Generated: 2026-04-02 16:56:49 UTC
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- ============================================================================
-- USSD Session Triggers
-- ============================================================================

-- Trigger: Update session hash on change
CREATE OR REPLACE FUNCTION ussd.update_session_hash()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = ussd_gateway, public
AS $$
BEGIN
    NEW.session_hash := encode(
        digest(
            NEW.internal_session_id::text || 
            NEW.menu_state || 
            NEW.last_activity_at::text,
            'sha256'
        ),
        'hex'
    );
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_session_hash ON ussd.session_data;
CREATE TRIGGER trg_session_hash
    BEFORE UPDATE ON ussd.session_data
    FOR EACH ROW
    EXECUTE FUNCTION ussd.update_session_hash();

-- Trigger: Audit session creation
CREATE OR REPLACE FUNCTION ussd.audit_session()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = ussd_gateway, public
AS $$
BEGIN
    INSERT INTO core.audit_trail (
        audit_reference,
        audit_event,
        audit_category,
        audit_level,
        action,
        action_status,
        table_name,
        record_id,
        old_data,
        new_data,
        actor_name,
        audit_description
    ) VALUES (
        'AUTO-' || substr(md5(random()::text), 1, 16),
        CASE TG_OP WHEN 'INSERT' THEN 'SESSION_CREATED' ELSE 'SESSION_UPDATED' END,
        'DATA_CHANGE',
        'INFO',
        CASE TG_OP WHEN 'INSERT' THEN 'INSERT' ELSE 'UPDATE' END,
        'SUCCESS',
        'session_state',
        NEW.internal_session_id::text,
        '{}'::jsonb,
        jsonb_build_object(
            'session_id', NEW.external_session_id,
            'shortcode', NEW.shortcode,
            'application_id', NEW.application_id
        ),
        current_user,
        jsonb_build_object('txid', txid_current())::text
    );
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_session_audit ON ussd.session_data;
CREATE TRIGGER trg_session_audit
    AFTER INSERT OR UPDATE ON ussd.session_data
    FOR EACH ROW
    EXECUTE FUNCTION ussd.audit_session();

COMMIT;
