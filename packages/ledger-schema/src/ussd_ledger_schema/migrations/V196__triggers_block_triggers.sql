-- =============================================================================
-- Migration: V197__triggers_block_triggers
-- Description: triggers: block_triggers
-- Dependencies: V196
-- Generated: 2026-04-02 16:56:48 UTC
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- ============================================================================
-- Block Triggers
-- ============================================================================

-- Trigger: Calculate block hash
-- CRITICAL FIX: Align with core.blocks schema (V008). Uses chain_sequence 
-- instead of non-existent block_number, and record_hash instead of current_hash.
CREATE OR REPLACE FUNCTION core.calculate_block_hash()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = core, public
AS $$
BEGIN
    NEW.record_hash := core.generate_hash(
        COALESCE(NEW.previous_block_hash, '') || 
        NEW.chain_sequence::text || 
        COALESCE(NEW.merkle_root, '') || 
        COALESCE(NEW.block_hash, '') ||
        NEW.created_at::text
    );
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_blocks_calculate_hash ON core.blocks;
CREATE TRIGGER trg_blocks_calculate_hash
    BEFORE INSERT ON core.blocks
    FOR EACH ROW
    EXECUTE FUNCTION core.calculate_block_hash();

-- Trigger: Prevent block modification
-- CRITICAL FIX: Align with V008 block immutability logic. Updates are permitted
-- while the block is OPEN or SEALING; only SEALED/ANCHORED blocks are immutable.
CREATE OR REPLACE FUNCTION core.prevent_block_modification()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = core, public
AS $$
BEGIN
    -- Allow updates to OPEN or SEALING blocks (needed for sealing workflow)
    IF TG_OP = 'UPDATE' AND OLD.status IN ('OPEN', 'SEALING') THEN
        RETURN NEW;
    END IF;
    
    RAISE EXCEPTION 'BLOCK_IMMUTABILITY_VIOLATION: % are not permitted on block % with status %',
        TG_OP, OLD.block_id, OLD.status
        USING HINT = 'Blocks may only be modified while OPEN or SEALING.',
              ERRCODE = 'P0001';
END;
$$;

DROP TRIGGER IF EXISTS trg_blocks_immutable ON core.blocks;
CREATE TRIGGER trg_blocks_immutable
    BEFORE UPDATE ON core.blocks
    FOR EACH ROW
    EXECUTE FUNCTION core.prevent_block_modification();

DROP TRIGGER IF EXISTS trg_blocks_no_delete ON core.blocks;
CREATE TRIGGER trg_blocks_no_delete
    BEFORE DELETE ON core.blocks
    FOR EACH ROW
    EXECUTE FUNCTION core.prevent_block_modification();

-- Trigger: Audit block creation
CREATE OR REPLACE FUNCTION core.audit_block_create()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = core, public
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
        'BLOCK_CREATED',
        'DATA_CHANGE',
        'INFO',
        'CREATE',
        'SUCCESS',
        'blocks',
        NEW.block_id::text,
        '{}'::jsonb,
        jsonb_build_object(
            'chain_sequence', NEW.chain_sequence,
            'transaction_count', NEW.transaction_count,
            'hash', NEW.block_hash
        ),
        current_user,
        jsonb_build_object(
            'txid', txid_current()
        )::text
    );
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_blocks_audit ON core.blocks;
CREATE TRIGGER trg_blocks_audit
    AFTER INSERT ON core.blocks
    FOR EACH ROW
    EXECUTE FUNCTION core.audit_block_create();

COMMIT;
