-- =============================================================================
-- Migration: V211__security_encryption_setup
-- Description: security: encryption_setup
-- Dependencies: V210
-- Generated: 2026-04-02 16:56:48 UTC
-- =============================================================================
-- SECURITY NOTICE: This migration has been refactored to remove redundant 
-- and insecure encryption implementations.
--
-- REMOVED:
--   1. security.encryption_keys table - Use encryption.key_hierarchy (V092)
--   2. security.encrypt_value() - Use encrypt_field() from V092 (AES-256-CBC+HMAC)
--   3. security.decrypt_value() - Use decrypt_field() from V092
--
-- IMPORTANT: Do NOT use pgp_sym_encrypt/pgp_sym_decrypt with session variables.
-- Session variables can be logged, exposing encryption keys!
--
-- USE INSTEAD:
--   - encrypt_field()/decrypt_field() from V092 for field-level encryption
--   - crypto_encrypt()/crypto_decrypt() from V241 for general encryption
--   - encryption.key_hierarchy from V092 for key management
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- ============================================================================
-- DEPRECATION NOTICE
-- ============================================================================
-- This migration previously contained basic encryption functions that have
-- been superseded by more secure implementations in later migrations.

-- Create a view that redirects to the proper key hierarchy
CREATE OR REPLACE VIEW security.encryption_keys_deprecated AS
SELECT 
    key_id,
    key_name,
    key_level as key_version,
    key_status,
    key_algorithm,
    created_at,
    rotated_at as expires_at,
    CASE WHEN key_status = 'active' THEN TRUE ELSE FALSE END as is_active
FROM encryption.key_hierarchy;

COMMENT ON VIEW security.encryption_keys_deprecated IS 
    'DEPRECATED: Use encryption.key_hierarchy (V092) instead. This view is for backward compatibility only.';

-- ============================================================================
-- DEPRECATED FUNCTION STUBS
-- These functions raise exceptions directing users to the proper implementations
-- ============================================================================

CREATE OR REPLACE FUNCTION security.encrypt_value(
    p_plaintext TEXT,
    p_key_name VARCHAR(100) DEFAULT 'default'
)
RETURNS BYTEA
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
BEGIN
    RAISE EXCEPTION 'DEPRECATED: security.encrypt_value() is insecure and has been removed. Use encrypt_field() from V092 (AES-256-CBC + HMAC-SHA256) instead.'
        USING HINT = 'Use SELECT encrypt_field(plaintext, key_id) FROM V092__security_encryption_pii_field_encryption.sql';
END;
$$;

COMMENT ON FUNCTION security.encrypt_value IS 'DEPRECATED: Use encrypt_field() from V092 instead';

CREATE OR REPLACE FUNCTION security.decrypt_value(
    p_ciphertext BYTEA,
    p_key_name VARCHAR(100) DEFAULT 'default'
)
RETURNS TEXT
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
BEGIN
    RAISE EXCEPTION 'DEPRECATED: security.decrypt_value() is insecure and has been removed. Use decrypt_field() from V092 (AES-256-CBC + HMAC-SHA256) instead.'
        USING HINT = 'Use SELECT decrypt_field(ciphertext, key_id) FROM V092__security_encryption_pii_field_encryption.sql';
END;
$$;

COMMENT ON FUNCTION security.decrypt_value IS 'DEPRECATED: Use decrypt_field() from V092 instead';

-- ============================================================================
-- SECURITY ADVISORY
-- ============================================================================
-- Log a notice about the security improvements
DO $$
BEGIN
    RAISE NOTICE '============================================================';
    RAISE NOTICE 'SECURITY NOTICE: V210 encryption functions have been updated';
    RAISE NOTICE '============================================================';
    RAISE NOTICE 'Removed insecure pgp_sym_encrypt/pgp_sym_decrypt usage';
    RAISE NOTICE 'Removed redundant security.encryption_keys table';
    RAISE NOTICE '';
    RAISE NOTICE 'USE THESE INSTEAD:';
    RAISE NOTICE '  - encrypt_field()/decrypt_field() from V092';
    RAISE NOTICE '  - encryption.key_hierarchy from V092';
    RAISE NOTICE '  - crypto_configuration from V241';
    RAISE NOTICE '============================================================';
END;
$$;

COMMIT;
