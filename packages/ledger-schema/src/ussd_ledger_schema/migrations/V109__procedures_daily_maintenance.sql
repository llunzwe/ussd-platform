-- =============================================================================
-- Migration: V110__procedures_daily_maintenance
-- Description: Procedures: daily_maintenance
-- Dependencies: V109
-- Generated: 2026-04-02 16:56:47 UTC
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- ============================================================================
-- Daily Maintenance Procedure
-- ============================================================================

CREATE OR REPLACE PROCEDURE core.daily_maintenance()
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = core, public
AS $$
DECLARE
    v_result RECORD;
BEGIN
    -- Clean up expired sessions
    PERFORM ussd.cleanup_expired_sessions();
    
    -- Archive old audit records
    SELECT * INTO v_result FROM core.run_archival_process();
    RAISE NOTICE 'Archival: % manifests, % records', v_result.manifests_created, v_result.records_archived;
    
    -- Update statistics
    ANALYZE core.transaction_log;
    ANALYZE core.movement_postings;
    ANALYZE core.movement_postings;
    
    -- Log completion
    RAISE NOTICE 'Daily maintenance completed at %', now();
END;
$$;

COMMENT ON PROCEDURE core.daily_maintenance IS 'Runs all daily maintenance tasks';

COMMIT;
