-- =============================================================================
-- Migration: V161__functions_block_ops
-- Description: functions: block_ops
-- Dependencies: V160
-- Generated: 2026-04-02 16:56:48 UTC
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- ============================================================================
-- Block Operations for Immutable Ledger
-- ============================================================================

-- Function: Create new block
DROP FUNCTION IF EXISTS core.create_block(BIGINT);

DROP FUNCTION IF EXISTS core.create_block CASCADE;
CREATE OR REPLACE FUNCTION core.create_block(
    p_chain_sequence BIGINT DEFAULT NULL
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = core, public
AS $$
DECLARE
    v_block_id UUID;
    v_previous_hash VARCHAR(64);
    v_previous_sequence BIGINT;
    v_merkle_root VARCHAR(64);
    v_transaction_hashes TEXT[];
    v_transaction_count INTEGER;
BEGIN
    -- Get previous block info
    SELECT chain_sequence, block_hash 
    INTO v_previous_sequence, v_previous_hash
    FROM core.blocks
    ORDER BY chain_sequence DESC
    LIMIT 1;

    v_previous_sequence := COALESCE(v_previous_sequence, 0);
    v_previous_hash := COALESCE(v_previous_hash, '0' || repeat('0', 63));

    -- Determine chain sequence
    IF p_chain_sequence IS NULL THEN
        p_chain_sequence := v_previous_sequence + 1;
    END IF;

    -- Get unblocked transaction hashes
    SELECT array_agg(t.transaction_hash)
    INTO v_transaction_hashes
    FROM core.transaction_log t
    WHERE t.block_id IS NULL
    AND t.committed_at < now() - interval '5 minutes';

    v_transaction_count := COALESCE(array_length(v_transaction_hashes, 1), 0);

    -- Calculate Merkle root (simplified)
    IF v_transaction_count > 0 THEN
        v_merkle_root := encode(
            digest(array_to_string(v_transaction_hashes, ''), 'sha256'),
            'hex'
        );
    ELSE
        v_merkle_root := encode(digest('empty', 'sha256'), 'hex');
    END IF;

    -- Create block
    v_block_id := gen_random_uuid();
    
    INSERT INTO core.blocks (
        block_id,
        chain_sequence,
        previous_block_hash,
        block_hash,
        merkle_root,
        transaction_count,
        opened_at,
        created_at,
        status
    ) VALUES (
        v_block_id,
        p_chain_sequence,
        v_previous_hash,
        encode(
            digest(
                v_previous_hash || p_chain_sequence::text || v_merkle_root || now()::text,
                'sha256'
            ),
            'hex'
        ),
        v_merkle_root,
        v_transaction_count,
        now(),
        now(),
        'OPEN'
    );

    -- Link transactions to block
    UPDATE core.transaction_log
    SET block_id = v_block_id,
        block_sequence = p_chain_sequence
    WHERE block_id IS NULL
    AND committed_at < now() - interval '5 minutes';

    RETURN v_block_id;
END;
$$;

COMMENT ON FUNCTION core.create_block IS 'Creates a new block with unconfirmed transactions';

-- Function: Verify block integrity
DROP FUNCTION IF EXISTS core.verify_block(UUID);

DROP FUNCTION IF EXISTS core.verify_block CASCADE;
CREATE OR REPLACE FUNCTION core.verify_block(
    p_block_id UUID
)
RETURNS TABLE (
    is_valid BOOLEAN,
    error_message TEXT
)
LANGUAGE plpgsql
STABLE
SET search_path = core, public
AS $$
DECLARE
    v_block RECORD;
    v_prev_block RECORD;
    v_calculated_hash VARCHAR(64);
BEGIN
    -- Get block
    SELECT * INTO v_block
    FROM core.blocks
    WHERE block_id = p_block_id;

    IF v_block IS NULL THEN
        RETURN QUERY SELECT FALSE, 'Block not found'::TEXT;
        RETURN;
    END IF;

    -- Verify previous hash chain
    IF v_block.chain_sequence > 1 THEN
        SELECT * INTO v_prev_block
        FROM core.blocks
        WHERE chain_sequence = v_block.chain_sequence - 1;

        IF v_prev_block IS NULL THEN
            RETURN QUERY SELECT FALSE, 'Previous block not found'::TEXT;
            RETURN;
        END IF;

        IF COALESCE(v_block.previous_block_hash, '') != COALESCE(v_prev_block.block_hash, '') THEN
            RETURN QUERY SELECT FALSE, 'Previous hash mismatch'::TEXT;
            RETURN;
        END IF;
    END IF;

    -- Recalculate hash
    v_calculated_hash := encode(
        digest(
            COALESCE(v_block.previous_block_hash, '') || 
            v_block.chain_sequence::text || 
            COALESCE(v_block.merkle_root, '') || 
            v_block.opened_at::text,
            'sha256'
        ),
        'hex'
    );

    IF v_calculated_hash != COALESCE(v_block.block_hash, '') THEN
        RETURN QUERY SELECT FALSE, 'Hash verification failed'::TEXT;
        RETURN;
    END IF;

    RETURN QUERY SELECT TRUE, 'Block verified'::TEXT;
END;
$$;

COMMENT ON FUNCTION core.verify_block IS 'Verifies integrity of a specific block';

-- Function: Get block by sequence
DROP FUNCTION IF EXISTS core.get_block(BIGINT);

DROP FUNCTION IF EXISTS core.get_block CASCADE;
CREATE OR REPLACE FUNCTION core.get_block(
    p_chain_sequence BIGINT
)
RETURNS TABLE (
    block_id UUID,
    chain_sequence BIGINT,
    block_hash VARCHAR(64),
    merkle_root VARCHAR(64),
    transaction_count INTEGER,
    opened_at TIMESTAMPTZ
)
LANGUAGE plpgsql
STABLE
SET search_path = core, public
AS $$
BEGIN
    RETURN QUERY
    SELECT 
        b.block_id,
        b.chain_sequence,
        b.block_hash,
        b.merkle_root,
        b.transaction_count,
        b.opened_at
    FROM core.blocks b
    WHERE b.chain_sequence = p_chain_sequence;
END;
$$;

COMMENT ON FUNCTION core.get_block IS 'Retrieves block by its chain sequence';

COMMIT;
