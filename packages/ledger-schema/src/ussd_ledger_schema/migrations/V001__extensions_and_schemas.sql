-- =============================================================================
-- Migration: V001__extensions_and_schemas
-- Description: Extensions and Schemas
-- Dependencies: None
-- Generated: 2026-04-02 16:56:45 UTC
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- =============================================================================
-- CREATE EXTENSIONS
-- =============================================================================

-- Cryptographic functions
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- UUID generation
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- Text search and fuzzy matching
CREATE EXTENSION IF NOT EXISTS pg_trgm;

-- Time-series optimization (if available)
DO $$
BEGIN
    CREATE EXTENSION IF NOT EXISTS timescaledb;
EXCEPTION WHEN OTHERS THEN
    RAISE NOTICE 'TimescaleDB extension not available: %', SQLERRM;
END $$;

-- JSON schema validation (if available)
DO $$
BEGIN
    CREATE EXTENSION IF NOT EXISTS pg_jsonschema;
EXCEPTION WHEN OTHERS THEN
    RAISE NOTICE 'pg_jsonschema extension not available: %', SQLERRM;
END $$;

-- =============================================================================
-- CREATE SCHEMAS
-- =============================================================================

-- Core schema for immutable ledger tables
CREATE SCHEMA IF NOT EXISTS core;
COMMENT ON SCHEMA core IS 'Core immutable ledger tables and functions';

-- Application schema for app-related data
CREATE SCHEMA IF NOT EXISTS app;
COMMENT ON SCHEMA app IS 'Application configuration and membership data';

-- Audit schema
CREATE SCHEMA IF NOT EXISTS audit;
COMMENT ON SCHEMA audit IS 'Audit trail and compliance logging';

-- USSD session schema
CREATE SCHEMA IF NOT EXISTS ussd;
COMMENT ON SCHEMA ussd IS 'USSD session and routing data';

-- High availability schema
CREATE SCHEMA IF NOT EXISTS ha;
COMMENT ON SCHEMA ha IS 'High availability and cluster management';

-- Compliance schemas
CREATE SCHEMA IF NOT EXISTS compliance;
COMMENT ON SCHEMA compliance IS 'Compliance-related tables and functions';

CREATE SCHEMA IF NOT EXISTS financial;
COMMENT ON SCHEMA financial IS 'Financial and regulatory reporting';

-- Infrastructure schema
CREATE SCHEMA IF NOT EXISTS infrastructure;
COMMENT ON SCHEMA infrastructure IS 'Infrastructure and operational data';

-- Security schema
CREATE SCHEMA IF NOT EXISTS security;
COMMENT ON SCHEMA security IS 'Security-related tables and functions';

-- Fraud detection schema
CREATE SCHEMA IF NOT EXISTS fraud;
COMMENT ON SCHEMA fraud IS 'Fraud detection and prevention';

-- Business continuity schema
CREATE SCHEMA IF NOT EXISTS business_continuity;
COMMENT ON SCHEMA business_continuity IS 'Business continuity and disaster recovery';

-- Data governance schema
CREATE SCHEMA IF NOT EXISTS data_governance;
COMMENT ON SCHEMA data_governance IS 'Data governance and quality management';

-- DAM (Database Activity Monitoring) schema
CREATE SCHEMA IF NOT EXISTS dam;
COMMENT ON SCHEMA dam IS 'Database activity monitoring';

-- Ledger schema (for jobs, background workers)
CREATE SCHEMA IF NOT EXISTS ledger;
COMMENT ON SCHEMA ledger IS 'Ledger job queue and background worker tables';

-- Utils schema (for utility functions)
CREATE SCHEMA IF NOT EXISTS utils;
COMMENT ON SCHEMA utils IS 'Utility functions and helpers';

-- USSD Gateway schema
CREATE SCHEMA IF NOT EXISTS ussd_gateway;
COMMENT ON SCHEMA ussd_gateway IS 'USSD gateway and routing';

-- USSD Security schema
CREATE SCHEMA IF NOT EXISTS ussd_security;
COMMENT ON SCHEMA ussd_security IS 'USSD security and access control';

-- Operational schema
CREATE SCHEMA IF NOT EXISTS operational;
COMMENT ON SCHEMA operational IS 'Operational monitoring and metrics';

-- Observability schema
CREATE SCHEMA IF NOT EXISTS observability;
COMMENT ON SCHEMA observability IS 'Observability and monitoring data';

-- Data quality schema
CREATE SCHEMA IF NOT EXISTS data_quality;
COMMENT ON SCHEMA data_quality IS 'Data quality rules and validations';

-- Encryption schema
CREATE SCHEMA IF NOT EXISTS encryption;
COMMENT ON SCHEMA encryption IS 'Encryption and key management';

-- Certificate management schema
CREATE SCHEMA IF NOT EXISTS cert_mgmt;
COMMENT ON SCHEMA cert_mgmt IS 'Certificate management';

-- TLS configuration schema
CREATE SCHEMA IF NOT EXISTS tls_config;
COMMENT ON SCHEMA tls_config IS 'TLS/SSL configuration management';

COMMIT;
