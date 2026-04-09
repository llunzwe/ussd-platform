-- =============================================================================
-- Migration: V070__infrastructure_security_encryption_setup
-- Description: Infrastructure Security: encryption_setup
-- Dependencies: V069
-- Generated: 2026-04-02 16:56:46 UTC
-- =============================================================================
-- SECURITY NOTICE: This file has been cleaned to remove:
--   1. Broken AES-GCM functions (were using PGP instead of AES-GCM)
--   2. Redundant encryption configuration table
--   3. Duplicate password hashing functions (use V241 crypto functions)
--   4. Wrapper functions (random_bytes, gen_uuid - use pgcrypto directly)
--   5. Insecure derive_key function
--
-- USE V092 encrypt_field()/decrypt_field() for AES-256-CBC + HMAC-SHA256
-- USE V241 crypto_hash_password()/crypto_verify_password() for passwords
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- =============================================================================
-- ENABLE EXTENSIONS
-- =============================================================================
-- pgcrypto is essential for all cryptographic operations
CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION IF NOT EXISTS pg_stat_statements;

-- Verify pgcrypto is available
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_extension WHERE extname = 'pgcrypto'
    ) THEN
        RAISE EXCEPTION 'pgcrypto extension is required but not available';
    END IF;
END $$;

-- =============================================================================
-- NOTE: Schema 'encryption' is created in V001__extensions_and_schemas.sql
-- Do NOT create it here to avoid redundancy.
-- =============================================================================

-- =============================================================================
-- ENCRYPTED DATA TYPES (domains with validation)
-- =============================================================================

-- Encrypted text type with validation
-- NOTE: Use encrypt_field() from V092 for actual encryption
CREATE DOMAIN encryption.encrypted_text AS BYTEA
CHECK (LENGTH(VALUE) >= 32); -- Minimum length for encrypted data with IV

COMMENT ON DOMAIN encryption.encrypted_text IS 'Domain for encrypted text data - use encrypt_field()/decrypt_field() from V092';

-- Hash type with validation
CREATE DOMAIN encryption.hash_value AS BYTEA
CHECK (LENGTH(VALUE) IN (32, 48, 64)); -- SHA-256, SHA-384, SHA-512

COMMENT ON DOMAIN encryption.hash_value IS 'Domain for hash values';

-- =============================================================================
-- FUNCTION: Get config value
-- DEPRECATED: Use crypto_configuration table from V241 instead
-- =============================================================================
CREATE OR REPLACE FUNCTION encryption.get_config(p_key VARCHAR)
RETURNS TEXT
LANGUAGE plpgsql
AS $$
DECLARE
    v_value TEXT;
BEGIN
    -- Redirect to V241 crypto_configuration
    SELECT config_value INTO v_value
    FROM crypto_configuration
    WHERE config_key = p_key;
    
    RETURN v_value;
END;
$$;

COMMENT ON FUNCTION encryption.get_config IS 'DEPRECATED: Use V241 crypto_configuration table directly';

-- =============================================================================
-- FUNCTION: Set config value  
-- DEPRECATED: Use crypto_configuration table from V241 instead
-- =============================================================================
CREATE OR REPLACE FUNCTION encryption.set_config(
    p_key VARCHAR,
    p_value TEXT,
    p_type VARCHAR DEFAULT 'TEXT'
)
RETURNS TEXT
LANGUAGE plpgsql
AS $$
BEGIN
    -- Redirect to V241 crypto_configuration
    INSERT INTO crypto_configuration (config_key, config_value, config_type)
    VALUES (p_key, p_value, p_type)
    ON CONFLICT (config_key) DO UPDATE SET
        config_value = EXCLUDED.config_value,
        config_type = EXCLUDED.config_type,
        updated_at = NOW();
    
    RETURN format('Set %s = %s', p_key, p_value);
END;
$$;

COMMENT ON FUNCTION encryption.set_config IS 'DEPRECATED: Use V241 crypto_configuration table directly';

-- =============================================================================
-- FUNCTION: Generate HMAC
-- NOTE: Wrapper around pgcrypto hmac function
-- =============================================================================
CREATE OR REPLACE FUNCTION encryption.hmac(
    p_data TEXT,
    p_key BYTEA,
    p_algorithm TEXT DEFAULT 'sha256'
)
RETURNS BYTEA
LANGUAGE plpgsql
AS $$
BEGIN
    RETURN hmac(convert_to(p_data, 'UTF8'), p_key, p_algorithm);
END;
$$;

COMMENT ON FUNCTION encryption.hmac IS 'Generate HMAC using pgcrypto - FIPS 198-1 compliant';

-- =============================================================================
-- FUNCTION: Compute SHA-256 hash
-- =============================================================================
CREATE OR REPLACE FUNCTION encryption.sha256(p_data TEXT)
RETURNS BYTEA
LANGUAGE plpgsql
AS $$
BEGIN
    RETURN digest(p_data, 'sha256');
END;
$$;

CREATE OR REPLACE FUNCTION encryption.sha256(p_data BYTEA)
RETURNS BYTEA
LANGUAGE plpgsql
AS $$
BEGIN
    RETURN digest(p_data, 'sha256');
END;
$$;

COMMENT ON FUNCTION encryption.sha256 IS 'Compute SHA-256 hash - FIPS 180-4 compliant';

-- =============================================================================
-- FUNCTION: Compute SHA-512 hash
-- =============================================================================
CREATE OR REPLACE FUNCTION encryption.sha512(p_data TEXT)
RETURNS BYTEA
LANGUAGE plpgsql
AS $$
BEGIN
    RETURN digest(p_data, 'sha512');
END;
$$;

COMMENT ON FUNCTION encryption.sha512 IS 'Compute SHA-512 hash - FIPS 180-4 compliant';

-- =============================================================================
-- FUNCTION: Constant time comparison (timing attack safe)
-- =============================================================================
CREATE OR REPLACE FUNCTION encryption.constant_time_compare(
    p_a BYTEA,
    p_b BYTEA
)
RETURNS BOOLEAN
LANGUAGE plpgsql
AS $$
DECLARE
    v_result INTEGER := 0;
    v_i INTEGER;
BEGIN
    IF length(p_a) != length(p_b) THEN
        RETURN FALSE;
    END IF;
    
    FOR v_i IN 1..length(p_a) LOOP
        v_result := v_result | (get_byte(p_a, v_i-1) # get_byte(p_b, v_i-1));
    END LOOP;
    
    RETURN v_result = 0;
END;
$$;

COMMENT ON FUNCTION encryption.constant_time_compare IS 'Timing attack safe comparison for secrets';

-- =============================================================================
-- VIEW: Encryption status (redirects to V241)
-- =============================================================================
CREATE OR REPLACE VIEW encryption.encryption_status AS
SELECT 
    config_key,
    CASE 
        WHEN is_sensitive THEN '***ENCRYPTED***'
        ELSE config_value
    END as config_value,
    config_type,
    description,
    created_at,
    updated_at
FROM crypto_configuration;

COMMENT ON VIEW encryption.encryption_status IS 'Encryption configuration status - reads from V241 crypto_configuration';

-- =============================================================================
-- GRANTS
-- =============================================================================
GRANT USAGE ON SCHEMA encryption TO encryption_admin;
GRANT SELECT ON encryption.encryption_status TO encryption_admin;
GRANT EXECUTE ON FUNCTION encryption.hmac TO encryption_admin;
GRANT EXECUTE ON FUNCTION encryption.sha256 TO encryption_admin;
GRANT EXECUTE ON FUNCTION encryption.sha512 TO encryption_admin;
GRANT EXECUTE ON FUNCTION encryption.constant_time_compare TO encryption_admin;

COMMIT;
