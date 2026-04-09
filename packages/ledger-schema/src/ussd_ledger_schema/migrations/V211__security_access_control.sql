-- =============================================================================
-- Migration: V212__security_access_control
-- Description: security: access_control
-- Dependencies: V211
-- Generated: 2026-04-02 16:56:48 UTC
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- ============================================================================
-- Access Control Setup
-- ============================================================================

-- Roles
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'readonly') THEN
        CREATE ROLE readonly;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'readwrite') THEN
        CREATE ROLE readwrite;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_admin') THEN
        CREATE ROLE app_admin;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'auditor') THEN
        CREATE ROLE auditor;
    END IF;
END $$;

-- Grant schema usage
GRANT USAGE ON SCHEMA core TO readonly, readwrite, app_admin, auditor;
GRANT USAGE ON SCHEMA app TO readonly, readwrite, app_admin, auditor;
GRANT USAGE ON SCHEMA ussd_gateway TO readonly, readwrite, app_admin, auditor;

-- Readonly permissions
GRANT SELECT ON ALL TABLES IN SCHEMA core TO readonly;
GRANT SELECT ON ALL TABLES IN SCHEMA app TO readonly;

-- Readwrite permissions
GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA core TO readwrite;
GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA app TO readwrite;
GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA ussd_gateway TO readwrite;

-- Admin permissions
GRANT ALL ON ALL TABLES IN SCHEMA core TO app_admin;
GRANT ALL ON ALL TABLES IN SCHEMA app TO app_admin;
GRANT ALL ON ALL TABLES IN SCHEMA ussd_gateway TO app_admin;
GRANT ALL ON ALL TABLES IN SCHEMA ussd_security TO app_admin;

-- Auditor permissions (read-only on audit tables)
GRANT SELECT ON ALL TABLES IN SCHEMA core TO auditor;
GRANT SELECT ON ALL TABLES IN SCHEMA app TO auditor;

-- Row Level Security policies are defined in individual schema policy files

COMMIT;
