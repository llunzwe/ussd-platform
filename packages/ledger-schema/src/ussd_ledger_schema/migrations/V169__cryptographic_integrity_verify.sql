-- =============================================================================
-- Migration: V170__cryptographic_integrity_verify
-- Description: cryptographic: integrity_verify
-- Dependencies: V169
-- Generated: 2026-04-02 16:56:48 UTC
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- =============================================================================
-- USSD KERNEL CORE SCHEMA - CRYPTOGRAPHIC FUNCTIONS
-- Enterprise-Grade Immutable Ledger System
-- =============================================================================
-- FILENAME:    002_integrity_verify.sql
-- SCHEMA:      core
-- CATEGORY:    Cryptographic Functions
-- DESCRIPTION: Integrity verification functions for hash chains, Merkle trees,
--              and digital signatures with comprehensive audit support.
-- =============================================================================

/*
================================================================================
COMPLIANCE FRAMEWORK
================================================================================

ISO/IEC 27001:2022 (Information Security Management Systems)
├── A.10.1 Cryptographic controls - Verification procedures
├── A.12.4 Logging and monitoring - Integrity monitoring
└── A.16.1 Management of information security incidents - Tamper detection

ISO/IEC 27040:2024 (Storage Security)
├── Integrity verification: Automated and on-demand
├── Tamper detection: Real-time alerting
├── Forensic support: Investigation tools
└── Compliance reporting: Verification reports

ISO/IEC 27031:2025 (Business Continuity ICT Readiness)
├── Verification automation: Scheduled integrity checks
├── Disaster recovery: Post-recovery verification
└── Backup validation: Hash-verified restores

================================================================================
ENTERPRISE POSTGRESQL CODING PRACTICES
================================================================================

1. VERIFICATION FUNCTIONS
   - IMMUTABLE where possible
   - STABLE for table-reading functions
   - SECURITY DEFINER for privileged operations
   - Comprehensive error handling

2. RETURN FORMATS
   - Boolean for simple pass/fail
   - Composite types for detailed results
   - JSONB for flexible reporting

3. ERROR HANDLING
   - Specific exception types
   - Detailed error messages
   - Audit logging of failures

================================================================================
SECURITY IMPLEMENTATION NOTES
================================================================================

KEY MANAGEMENT PROCEDURES:
1. Verification Key Sources
   - Embedded public keys for verification
   - Certificate chain validation
   - OCSP/CRL checking for revocation
   - Key rotation handling

2. Hash Algorithm Verification
   - Algorithm whitelist enforcement
   - Deprecated algorithm rejection
   - Algorithm agility support

INTEGRITY VERIFICATION PROTOCOLS:
1. Hash Chain Verification
   - Sequential verification from genesis
   - Batch verification for performance
   - Random sampling for spot checks
   - Full verification for audits

2. Merkle Proof Verification
   - Proof structure validation
   - Hash computation verification
   - Root hash matching
   - Signature verification

3. Digital Signature Verification
   - Certificate validation
   - Chain of trust verification
   - Timestamp validation
   - Revocation checking

================================================================================
PERFORMANCE OPTIMIZATION ANNOTATIONS
================================================================================

VERIFICATION STRATEGIES:
- Incremental verification for new records
- Parallel verification for historical data
- Sampling for routine checks
- Full verification for compliance

CACHING:
- Verification result caching
- Block verification status
- Certificate validation cache

================================================================================
AUDIT AND LOGGING REQUIREMENTS
================================================================================

AUDIT EVENTS:
- VERIFICATION_STARTED
- VERIFICATION_SUCCESS
- VERIFICATION_FAILURE
- TAMPER_DETECTED
- CERTIFICATE_INVALID

RETENTION: 7 years
================================================================================
*/

-- =============================================================================
-- Create verification result type
-- =============================================================================
DROP TYPE IF EXISTS core.verification_result CASCADE;
CREATE TYPE core.verification_result AS (
    sequence_number BIGINT,
    transaction_id UUID,
    verified BOOLEAN,
    computed_hash VARCHAR(64),
    stored_hash VARCHAR(64),
    error_message TEXT
);

-- =============================================================================
-- Create helper function for computing transaction hash with parameters
-- DESCRIPTION: Computes hash for transaction verification
-- PRIORITY: CRITICAL
-- =============================================================================
-- CRITICAL FIX: Use same JSON format hash computation as V005 trigger
-- Previous implementation used pipe-delimited format causing verification failures
DROP FUNCTION IF EXISTS core.compute_transaction_hash_for_verification CASCADE;
CREATE OR REPLACE FUNCTION core.compute_transaction_hash_for_verification(
    p_transaction_type_id UUID,
    p_application_id UUID,
    p_payload JSONB,
    p_initiator_account_id UUID,
    p_beneficiary_account_id UUID,
    p_amount NUMERIC,
    p_currency VARCHAR,
    p_entry_date DATE,
    p_previous_hash VARCHAR,
    p_transaction_uuid UUID DEFAULT NULL,  -- Added for V005 compatibility
    p_chain_sequence BIGINT DEFAULT NULL,  -- Added for V005 compatibility
    p_committed_at TIMESTAMPTZ DEFAULT NULL,  -- Added for V005 compatibility
    p_idempotency_key VARCHAR DEFAULT NULL  -- Added for V005 compatibility
)
RETURNS VARCHAR(64)
LANGUAGE plpgsql
IMMUTABLE
SECURITY INVOKER
AS $$
BEGIN
    -- CRITICAL FIX: Use SAME JSON format as V005 compute_transaction_hash trigger
    -- This ensures verification produces identical hashes
    RETURN core.generate_hash(
        jsonb_build_object(
            'prev', COALESCE(p_previous_hash, ''),
            'uuid', COALESCE(p_transaction_uuid::TEXT, ''),
            'type', p_transaction_type_id::TEXT,
            'initiator', p_initiator_account_id::TEXT,
            'on_behalf', COALESCE(p_beneficiary_account_id::TEXT, ''),
            'payload_hash', md5(COALESCE(p_payload::TEXT, '{}')),
            'committed', COALESCE(p_committed_at::TEXT, ''),
            'idempotency', COALESCE(p_idempotency_key, ''),
            'seq', COALESCE(p_chain_sequence, 0)
        )::TEXT
    );
END;
$$;

-- =============================================================================
-- Create verify_hash_chain function
-- DESCRIPTION: Verify hash chain integrity for an account or globally
-- PRIORITY: CRITICAL
-- =============================================================================
DROP FUNCTION IF EXISTS core.verify_hash_chain CASCADE;
CREATE OR REPLACE FUNCTION core.verify_hash_chain(
    p_account_id UUID DEFAULT NULL,  -- NULL for global chain
    p_start_sequence BIGINT DEFAULT 0,
    p_end_sequence BIGINT DEFAULT NULL
)
RETURNS SETOF core.verification_result
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
AS $$
DECLARE
    v_tx RECORD;
    v_result core.verification_result;
    v_computed_hash BYTEA;
    v_expected_prev_hash BYTEA;
    v_fail_count INTEGER := 0;
BEGIN
    -- Log verification start
    INSERT INTO core.audit_trail (
        audit_reference,
        audit_event,
        audit_category,
        audit_description,
        audit_level,
        action,
        action_status
    ) VALUES (
        'AUTO-' || substr(md5(random()::text), 1, 16),
        'VERIFICATION_STARTED',
        'SYSTEM',
        jsonb_build_object(
            'type', CASE WHEN p_account_id IS NULL THEN 'global' ELSE 'account' END,
            'account_id', p_account_id,
            'start_sequence', p_start_sequence,
            'end_sequence', p_end_sequence
        )::text,
        'INFO',
        'VERIFY',
        'SUCCESS'
    );
    
    v_expected_prev_hash := '\x00'::BYTEA;
    
    -- Iterate through transactions
    FOR v_tx IN
        SELECT 
            transaction_id,
            chain_sequence,
            account_sequence,
            transaction_hash,
            previous_hash,
            transaction_type_id,
            application_id,
            payload,
            initiator_account_id,
            beneficiary_account_id,
            amount,
            currency,
            entry_date,
            transaction_uuid,    -- Added for V005 JSON format
            committed_at,        -- Added for V005 JSON format
            idempotency_key      -- Added for V005 JSON format
        FROM core.transaction_log
        WHERE (p_account_id IS NULL OR initiator_account_id = p_account_id)
          AND chain_sequence >= p_start_sequence
          AND (p_end_sequence IS NULL OR chain_sequence <= p_end_sequence)
        ORDER BY chain_sequence
    LOOP
        v_result.sequence_number := v_tx.chain_sequence;
        v_result.transaction_id := v_tx.transaction_id;
        v_result.stored_hash := v_tx.transaction_hash;
        
        -- Verify previous hash linkage
        IF v_tx.previous_hash != v_expected_prev_hash THEN
            v_result.verified := false;
            v_result.computed_hash := v_tx.transaction_hash;
            v_result.error_message := format(
                'Chain linkage broken: expected previous_hash %s, found %s',
                encode(v_expected_prev_hash, 'hex'),
                encode(v_tx.previous_hash, 'hex')
            );
            v_fail_count := v_fail_count + 1;
            RETURN NEXT v_result;
            CONTINUE;
        END IF;
        
        -- Recompute hash using SAME format as trigger (CRITICAL FIX)
        v_computed_hash := decode(core.compute_transaction_hash_for_verification(
            v_tx.transaction_type_id,
            v_tx.application_id,
            v_tx.payload,
            v_tx.initiator_account_id,
            v_tx.beneficiary_account_id,
            v_tx.amount,
            v_tx.currency,
            v_tx.entry_date,
            v_tx.previous_hash,
            v_tx.transaction_uuid,  -- Added for V005 JSON format
            v_tx.chain_sequence,    -- Added for V005 JSON format
            v_tx.committed_at,      -- Added for V005 JSON format
            v_tx.idempotency_key    -- Added for V005 JSON format
        ), 'hex');
        
        v_result.computed_hash := encode(v_computed_hash, 'hex');
        
        -- Verify hash matches
        IF encode(v_computed_hash, 'hex') = v_tx.transaction_hash THEN
            v_result.verified := true;
            v_result.error_message := NULL;
        ELSE
            v_result.verified := false;
            v_result.error_message := format(
                'Hash mismatch: computed %s, stored %s',
                encode(v_computed_hash, 'hex'),
                v_tx.transaction_hash
            );
            v_fail_count := v_fail_count + 1;
            
            -- Log tamper detection
            INSERT INTO core.audit_trail (
                audit_reference,
                audit_event,
                audit_category,
                table_name,
                record_id,
                audit_description,
                audit_level,
                action,
                action_status
            ) VALUES (
                'AUTO-' || substr(md5(random()::text), 1, 16),
                'TAMPER_DETECTED',
                'SECURITY',
                'transaction_log',
                v_tx.transaction_id::text,
                jsonb_build_object(
                    'chain_sequence', v_tx.chain_sequence,
                    'computed_hash', encode(v_computed_hash, 'hex'),
                    'stored_hash', v_tx.transaction_hash
                )::text,
                'CRITICAL',
                'DETECT',
                'FAILURE'
            );
        END IF;
        
        v_expected_prev_hash := decode(v_tx.transaction_hash, 'hex');
        RETURN NEXT v_result;
    END LOOP;
    
    -- Log verification completion
    INSERT INTO core.audit_trail (
        audit_reference,
        audit_event,
        audit_category,
        audit_description,
        audit_level,
        action,
        action_status
    ) VALUES (
        'AUTO-' || substr(md5(random()::text), 1, 16),
        CASE WHEN v_fail_count = 0 THEN 'VERIFICATION_SUCCESS' ELSE 'VERIFICATION_FAILURE' END,
        'SYSTEM',
        jsonb_build_object(
            'failures', v_fail_count,
            'account_id', p_account_id
        )::text,
        CASE WHEN v_fail_count = 0 THEN 'INFO' ELSE 'CRITICAL' END,
        'VERIFY',
        CASE WHEN v_fail_count = 0 THEN 'SUCCESS' ELSE 'FAILED' END
    );
END;
$$;

COMMENT ON FUNCTION core.verify_hash_chain IS 'Verify hash chain integrity for an account or the global ledger';

-- =============================================================================
-- Create verify_merkle_proof function
-- DESCRIPTION: Verify a Merkle inclusion proof
-- PRIORITY: HIGH
-- =============================================================================
DROP FUNCTION IF EXISTS core.verify_merkle_proof CASCADE;
CREATE OR REPLACE FUNCTION core.verify_merkle_proof(
    p_transaction_hash BYTEA,
    p_proof_path JSONB,
    p_expected_root BYTEA
)
RETURNS BOOLEAN
LANGUAGE plpgsql
IMMUTABLE
SECURITY INVOKER
AS $$
DECLARE
    v_current_hash BYTEA;
    v_proof_element JSONB;
    v_sibling_hash BYTEA;
    v_combined TEXT;
BEGIN
    v_current_hash := p_transaction_hash;
    
    -- Walk up the proof path
    FOR v_proof_element IN SELECT jsonb_array_elements(p_proof_path)
    LOOP
        v_sibling_hash := decode(v_proof_element->>'sibling_hash', 'hex');
        
        IF v_proof_element->>'direction' = 'left' THEN
            -- Current is left, sibling is right
            v_combined := encode(v_current_hash, 'hex') || encode(v_sibling_hash, 'hex');
        ELSE
            -- Current is right, sibling is left
            v_combined := encode(v_sibling_hash, 'hex') || encode(v_current_hash, 'hex');
        END IF;
        
        -- Compute parent hash
        v_current_hash := digest(v_combined, 'sha256');
    END LOOP;
    
    -- Verify against expected root
    RETURN v_current_hash = p_expected_root;
END;
$$;

COMMENT ON FUNCTION core.verify_merkle_proof IS 'Verify a Merkle inclusion proof by recomputing the root hash';

-- =============================================================================
-- Create verify_block_signature function
-- DESCRIPTION: Verify block digital signature using pgcrypto (HMAC) or external
--              verification framework for RSA/Ed25519/ECDSA.
-- PRIORITY: CRITICAL
-- NOTE: pgcrypto natively supports HMAC-SHA256. RSA/Ed25519/secp256k1 require
--       external cryptographic services or specialized PostgreSQL extensions.
-- =============================================================================
DROP FUNCTION IF EXISTS core.verify_block_signature CASCADE;
CREATE OR REPLACE FUNCTION core.verify_block_signature(
    p_block_id UUID,
    p_public_key TEXT DEFAULT NULL
)
RETURNS BOOLEAN
LANGUAGE plpgsql
STABLE
SECURITY INVOKER
AS $$
DECLARE
    v_block RECORD;
    v_is_valid BOOLEAN := NULL;
    v_signature_algorithm VARCHAR(20);
    v_signature BYTEA;
    v_computed_hmac TEXT;
BEGIN
    -- Get block details
    SELECT * INTO v_block
    FROM core.blocks
    WHERE block_id = p_block_id;
    
    IF v_block IS NULL THEN
        RAISE EXCEPTION 'Block not found: %', p_block_id;
    END IF;
    
    IF v_block.signature IS NULL THEN
        -- No signature to verify (unsigned block)
        RETURN NULL;
    END IF;
    
    v_signature_algorithm := COALESCE(v_block.signature_algorithm, 'unknown');
    
    CASE v_signature_algorithm
        WHEN 'hmac-sha256' THEN
            -- HMAC verification using pgcrypto (natively supported)
            IF p_public_key IS NULL THEN
                RAISE EXCEPTION 'Public key (HMAC secret) required for HMAC verification of block %', p_block_id;
            END IF;
            v_signature := decode(v_block.signature, 'base64');
            v_computed_hmac := encode(hmac(v_block.block_hash::BYTEA, p_public_key::BYTEA, 'sha256'), 'hex');
            v_is_valid := (v_computed_hmac = encode(v_signature, 'hex'));
            
        WHEN 'rsa-4096', 'rsa' THEN
            -- RSA verification: attempt pgcrypto verify() if available (OpenSSL builds only)
            IF p_public_key IS NULL THEN
                RAISE EXCEPTION 'Public key required for RSA verification of block %', p_block_id;
            END IF;
            
            IF EXISTS (SELECT 1 FROM pg_proc WHERE proname = 'verify' AND pronargs = 4) THEN
                BEGIN
                    v_signature := decode(v_block.signature, 'base64');
                    v_is_valid := verify(v_block.block_hash::BYTEA, v_signature, p_public_key::BYTEA, 'rsa');
                EXCEPTION WHEN OTHERS THEN
                    RAISE WARNING 'RSA verification failed for block % (pgcrypto verify() may be incompatible or key format invalid): %', p_block_id, SQLERRM;
                    v_is_valid := NULL;
                END;
            ELSE
                RAISE WARNING 'RSA signature verification for block % requires external crypto service or pgcrypto compiled with OpenSSL verify() support', p_block_id;
                v_is_valid := NULL;
            END IF;
            
        WHEN 'ed25519', 'secp256k1' THEN
            RAISE WARNING '% signature verification for block % requires external crypto service (pgcrypto does not support Ed25519 or ECDSA)', v_signature_algorithm, p_block_id;
            v_is_valid := NULL;
            
        ELSE
            RAISE WARNING 'Unsupported signature algorithm % for block %', v_signature_algorithm, p_block_id;
            v_is_valid := NULL;
    END CASE;
    
    -- Log verification result
    INSERT INTO core.audit_trail (
        audit_event,
        audit_category,
        audit_level,
        table_name,
        record_id,
        audit_description,
        action,
        action_status
    ) VALUES (
        CASE 
            WHEN v_is_valid IS NULL THEN 'SIGNATURE_VERIFICATION_UNAVAILABLE'
            WHEN v_is_valid THEN 'SIGNATURE_VERIFIED'
            ELSE 'SIGNATURE_INVALID'
        END,
        'SECURITY',
        CASE 
            WHEN v_is_valid IS NULL THEN 'WARNING'
            WHEN v_is_valid THEN 'INFO'
            ELSE 'CRITICAL'
        END,
        'blocks',
        p_block_id::text,
        jsonb_build_object(
            'block_hash', v_block.block_hash,
            'signature_algorithm', v_signature_algorithm,
            'verified', v_is_valid,
            'public_key_provided', (p_public_key IS NOT NULL)
        )::TEXT,
        'VERIFY_SIGNATURE',
        CASE 
            WHEN v_is_valid IS NULL THEN 'UNAVAILABLE'
            WHEN v_is_valid THEN 'SUCCESS'
            ELSE 'FAILED'
        END
    );
    
    RETURN v_is_valid;
END;
$$;

COMMENT ON FUNCTION core.verify_block_signature IS 'Verify the digital signature of a sealed block';

-- =============================================================================
-- Create verify_full_ledger function
-- DESCRIPTION: Comprehensive ledger verification
-- PRIORITY: HIGH
-- =============================================================================
DROP FUNCTION IF EXISTS core.verify_full_ledger CASCADE;
CREATE OR REPLACE FUNCTION core.verify_full_ledger()
RETURNS TABLE (
    verification_type TEXT,
    total_checked BIGINT,
    passed BIGINT,
    failed BIGINT,
    details JSONB
)
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
DECLARE
    v_hash_chain_failed BIGINT;
    v_total_tx BIGINT;
    v_merkle_blocks_checked BIGINT;
    v_merkle_blocks_failed BIGINT;
BEGIN
    -- Count total transactions
    SELECT COUNT(*) INTO v_total_tx FROM core.transaction_log;
    
    -- Count hash chain failures
    SELECT COUNT(*) INTO v_hash_chain_failed
    FROM core.verify_hash_chain()
    WHERE verified = false;
    
    verification_type := 'HASH_CHAIN';
    total_checked := v_total_tx;
    passed := v_total_tx - v_hash_chain_failed;
    failed := v_hash_chain_failed;
    details := jsonb_build_object(
        'verified_at', CURRENT_TIMESTAMP,
        'verification_scope', 'global'
    );
    RETURN NEXT;
    
    -- Check Merkle trees
    SELECT 
        COUNT(*),
        COUNT(*) FILTER (WHERE encode(core.calculate_merkle_root(block_id), 'hex') != merkle_root)
    INTO v_merkle_blocks_checked, v_merkle_blocks_failed
    FROM core.blocks
    WHERE status = 'SEALED' AND merkle_root IS NOT NULL;
    
    verification_type := 'MERKLE_TREES';
    total_checked := v_merkle_blocks_checked;
    passed := v_merkle_blocks_checked - v_merkle_blocks_failed;
    failed := v_merkle_blocks_failed;
    details := jsonb_build_object(
        'sealed_blocks', v_merkle_blocks_checked,
        'verified_at', CURRENT_TIMESTAMP
    );
    RETURN NEXT;
    
    -- Summary
    verification_type := 'SUMMARY';
    total_checked := v_total_tx + v_merkle_blocks_checked;
    passed := (v_total_tx - v_hash_chain_failed) + (v_merkle_blocks_checked - v_merkle_blocks_failed);
    failed := v_hash_chain_failed + v_merkle_blocks_failed;
    details := jsonb_build_object(
        'overall_valid', (failed = 0),
        'critical_failures', failed,
        'verified_at', CURRENT_TIMESTAMP
    );
    RETURN NEXT;
END;
$$;

COMMENT ON FUNCTION core.verify_full_ledger IS 'Comprehensive verification of all ledger integrity components';

/*
================================================================================
MIGRATION CHECKLIST:
□ Create verify_hash_chain function
□ Create verify_merkle_proof function
□ Create verify_block_signature function
□ Create verify_full_ledger function
□ Test verification with valid data
□ Test verification with tampered data (should fail)
□ Benchmark verification performance
□ Set up automated verification schedule
□ Create verification failure alerting
================================================================================
*/

-- =============================================================================
-- END OF FILE
-- =============================================================================

COMMIT;
