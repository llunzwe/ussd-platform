-- =============================================================================
-- Migration: V198__triggers_audit_triggers
-- Description: triggers: audit_triggers
-- Dependencies: V197
-- Generated: 2026-04-02 16:56:48 UTC
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- ============================================================================
-- Audit Trail Triggers
-- ============================================================================

-- Trigger: Prevent audit trail modification
CREATE OR REPLACE FUNCTION core.prevent_audit_modification()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = core, public
AS $$
BEGIN
    RAISE EXCEPTION 'Audit trail records are immutable';
END;
$$;

DROP TRIGGER IF EXISTS trg_audit_trail_immutable ON core.audit_trail;
CREATE TRIGGER trg_audit_trail_immutable
    BEFORE UPDATE ON core.audit_trail
    FOR EACH ROW
    EXECUTE FUNCTION core.prevent_audit_modification();

DROP TRIGGER IF EXISTS trg_audit_trail_no_delete ON core.audit_trail;
CREATE TRIGGER trg_audit_trail_no_delete
    BEFORE DELETE ON core.audit_trail
    FOR EACH ROW
    EXECUTE FUNCTION core.prevent_audit_modification();

-- Trigger: Calculate audit record hash
CREATE OR REPLACE FUNCTION core.calculate_audit_hash()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = core, public
AS $$
DECLARE
    v_prev_hash VARCHAR(64);
BEGIN
    -- Get previous audit record hash
    SELECT record_hash INTO v_prev_hash
    FROM core.audit_trail
    ORDER BY created_at DESC
    LIMIT 1;

    v_prev_hash := COALESCE(v_prev_hash, '0' || repeat('0', 63));

    NEW.previous_audit_hash := v_prev_hash;
    NEW.record_hash := encode(
        digest(
            v_prev_hash || 
            COALESCE(NEW.table_name, '') || 
            COALESCE(NEW.record_id::text, '') || 
            COALESCE(NEW.action, '') || 
            COALESCE(NEW.created_at::text, ''),
            'sha256'
        ),
        'hex'
    );

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_audit_trail_hash ON core.audit_trail;
CREATE TRIGGER trg_audit_trail_hash
    BEFORE INSERT ON core.audit_trail
    FOR EACH ROW
    EXECUTE FUNCTION core.calculate_audit_hash();

COMMIT;
