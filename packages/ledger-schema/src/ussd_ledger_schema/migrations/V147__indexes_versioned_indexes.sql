-- =============================================================================
-- Migration: V148__indexes_versioned_indexes
-- Description: indexes: versioned_indexes
-- Dependencies: V147
-- Generated: 2026-04-02 16:56:47 UTC
-- FIXED: Removed indexes on non-existent columns
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- ============================================================================
-- Compliance Indexes
-- ============================================================================

-- FIXED: Using created_at instead of performed_at
CREATE INDEX IF NOT EXISTS idx_audit_created_at 
    ON core.audit_trail(created_at DESC);

-- Composite: Table + Time
CREATE INDEX IF NOT EXISTS idx_audit_table_time 
    ON core.audit_trail(table_name, created_at DESC);

-- Record lookup
CREATE INDEX IF NOT EXISTS idx_audit_record 
    ON core.audit_trail(record_id, created_at DESC);

-- App-scoped queries
CREATE INDEX IF NOT EXISTS idx_audit_app 
    ON core.audit_trail(application_id, created_at DESC)
    WHERE application_id IS NOT NULL;

-- Action-based queries
CREATE INDEX IF NOT EXISTS idx_audit_action 
    ON core.audit_trail(action, created_at DESC);

COMMIT;
