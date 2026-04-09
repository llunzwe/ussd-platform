-- =============================================================================
-- Migration: V234__triggers_security_triggers
-- Description: triggers: security_triggers
-- Dependencies: V233
-- Generated: 2026-04-02 16:56:49 UTC
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- ============================================================================
-- USSD Security Triggers
-- ============================================================================

-- Trigger: Check for suspicious activity
CREATE OR REPLACE FUNCTION ussd.check_suspicious_activity()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = ussd_gateway, public
AS $$
DECLARE
    v_recent_attempts INTEGER;
BEGIN
    -- Count recent PIN attempts
    SELECT COUNT(*) INTO v_recent_attempts
    FROM ussd.session_data
    WHERE msisdn_hash = NEW.msisdn_hash
    AND created_at > now() - interval '1 hour';

    IF v_recent_attempts > 10 THEN
        -- Flag for review
        NEW.metadata := COALESCE(NEW.metadata, '{}'::jsonb) || 
            jsonb_build_object('suspicious_activity', TRUE);
        
        -- Log security event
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
            'SECURITY_ALERT',
            'SECURITY',
            'WARNING',
            'SECURITY_CHECK',
            'SUCCESS',
            'session_state',
            NEW.internal_session_id::text,
            '{}'::jsonb,
            jsonb_build_object(
                'reason', 'High volume of sessions',
                'count', v_recent_attempts
            ),
            current_user,
            jsonb_build_object('txid', txid_current())::text
        );
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_security_check ON ussd.session_data;
CREATE TRIGGER trg_security_check
    BEFORE INSERT ON ussd.session_data
    FOR EACH ROW
    EXECUTE FUNCTION ussd.check_suspicious_activity();

-- Trigger: Update device fingerprint on session
CREATE OR REPLACE FUNCTION ussd.update_device_fingerprint()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = ussd_gateway, public
AS $$
BEGIN
    -- Check for SIM swap
    IF NEW.sim_swap_fingerprint IS DISTINCT FROM OLD.sim_swap_fingerprint THEN
        NEW.metadata := COALESCE(NEW.metadata, '{}'::jsonb) || 
            jsonb_build_object('sim_swap_detected', TRUE);
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_device_fingerprint ON ussd.session_data;
CREATE TRIGGER trg_device_fingerprint
    BEFORE UPDATE ON ussd.session_data
    FOR EACH ROW
    EXECUTE FUNCTION ussd.update_device_fingerprint();

COMMIT;
