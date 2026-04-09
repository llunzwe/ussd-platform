-- =============================================================================
-- Migration: V236__views_session_views
-- Description: views: session_views
-- Dependencies: V235
-- Generated: 2026-04-02 16:56:48 UTC
-- FIXED: Removed references to non-existent columns and tables
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- ----------------------------------------------------------------------------
-- View: ussd.v_active_sessions
-- Description: Real-time view of active sessions
-- ----------------------------------------------------------------------------
CREATE OR REPLACE VIEW ussd.v_active_sessions AS
SELECT 
    s.session_id,
    s.network_operator,
    s.status,
    s.menu_state::TEXT as current_menu_path,
    s.context_data,
    s.created_at,
    s.last_activity_at,
    s.absolute_timeout_at,
    EXTRACT(EPOCH FROM (s.absolute_timeout_at - NOW()))::INTEGER as seconds_until_timeout,
    CASE 
        WHEN s.absolute_timeout_at <= NOW() + INTERVAL '1 minute' THEN 'CRITICAL'
        WHEN s.absolute_timeout_at <= NOW() + INTERVAL '2 minutes' THEN 'WARNING'
        ELSE 'HEALTHY'
    END as session_health
FROM ussd.ussd_sessions s
WHERE s.status = 'ACTIVE'
  AND s.absolute_timeout_at > NOW()
ORDER BY s.last_activity_at DESC;

COMMENT ON VIEW ussd.v_active_sessions IS 
'Real-time view of active USSD sessions with health status';

-- ----------------------------------------------------------------------------
-- View: ussd.v_session_summary
-- Description: Aggregated session metrics by operator and hour
-- ----------------------------------------------------------------------------
CREATE OR REPLACE VIEW ussd.v_session_summary AS
SELECT 
    network_operator,
    DATE_TRUNC('hour', created_at) as hour_bucket,
    COUNT(*) FILTER (WHERE status = 'ACTIVE' AND absolute_timeout_at > NOW()) as active_count,
    COUNT(*) FILTER (WHERE status != 'ACTIVE' AND ended_at >= CURRENT_DATE) as closed_today,
    COUNT(*) FILTER (WHERE status = 'TIMEOUT' AND ended_at >= CURRENT_DATE) as timeouts_today,
    AVG(EXTRACT(EPOCH FROM (COALESCE(ended_at, last_activity_at) - created_at)))::INTEGER 
        as avg_session_duration_sec,
    MAX(EXTRACT(EPOCH FROM (COALESCE(ended_at, last_activity_at) - created_at)))::INTEGER 
        as max_session_duration_sec
FROM ussd.ussd_sessions
GROUP BY network_operator, DATE_TRUNC('hour', created_at);

COMMENT ON VIEW ussd.v_session_summary IS 
'Aggregated session metrics for monitoring dashboards';

-- ----------------------------------------------------------------------------
-- View: ussd.v_expired_sessions
-- Description: Recently expired sessions requiring cleanup
-- ----------------------------------------------------------------------------
CREATE OR REPLACE VIEW ussd.v_expired_sessions AS
SELECT 
    s.session_id,
    s.status,
    s.menu_state::TEXT as final_menu_path,
    s.context_data,
    s.created_at,
    s.absolute_timeout_at,
    s.ended_at,
    EXTRACT(EPOCH FROM (s.absolute_timeout_at - s.last_activity_at))::INTEGER as idle_seconds,
    CASE 
        WHEN s.context_data ? 'completion_status' THEN s.context_data->>'completion_status'
        WHEN s.status = 'TIMEOUT' THEN 'TIMEOUT'
        ELSE 'UNKNOWN'
    END as completion_reason
FROM ussd.ussd_sessions s
WHERE s.status != 'ACTIVE'
  AND s.ended_at >= NOW() - INTERVAL '24 hours'
ORDER BY s.ended_at DESC;

COMMENT ON VIEW ussd.v_expired_sessions IS 
'Recently expired sessions for analysis and cleanup verification';

-- ----------------------------------------------------------------------------
-- View: ussd.v_transaction_queue
-- Description: Pending transactions awaiting authentication
-- ----------------------------------------------------------------------------
CREATE OR REPLACE VIEW ussd.v_transaction_queue AS
SELECT 
    t.transaction_id,
    t.transaction_type_id,
    t.amount,
    t.currency,
    t.status,
    t.committed_at as created_at,
    EXTRACT(EPOCH FROM (NOW() - t.committed_at))::INTEGER as seconds_pending,
    CASE 
        WHEN t.status = 'failed' THEN 'EXPIRED'
        WHEN t.status = 'completed' THEN 'COMPLETED'
        ELSE 'PENDING'
    END as priority
FROM core.transaction_log t
WHERE t.status IN ('pending', 'validated')
  AND t.application_id IS NOT NULL
ORDER BY t.committed_at ASC;

COMMENT ON VIEW ussd.v_transaction_queue IS 
'Pending transactions awaiting authentication';

-- ----------------------------------------------------------------------------
-- View: ussd.v_user_session_history
-- Description: Session history for user support
-- ----------------------------------------------------------------------------
CREATE OR REPLACE VIEW ussd.v_user_session_history AS
SELECT 
    s.session_id,
    s.msisdn_hash,
    LEFT(s.msisdn_hash, 16) || '...' as msisdn_masked,
    s.network_operator,
    s.status,
    s.menu_state::TEXT as menu_path,
    s.context_data,
    s.created_at,
    s.last_activity_at,
    s.ended_at,
    s.absolute_timeout_at
FROM ussd.ussd_sessions s
ORDER BY s.created_at DESC
LIMIT 1000;

COMMENT ON VIEW ussd.v_user_session_history IS 
'Session history for user support (hash-based lookup)';

COMMIT;
