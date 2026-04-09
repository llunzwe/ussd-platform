-- =============================================================================
-- MIGRATION: Communication Log for Multi-Channel Support
-- VERSION: V277
-- DATE: 2026-04-09
-- PURPOSE: Create communication log table for USSD, SMS, WhatsApp audit trail
-- FOCUS: Zimbabwe Mobile Networks (Econet, NetOne, Telecel)
-- =============================================================================

-- =============================================================================
-- COMMUNICATION LOG TABLE
-- =============================================================================
-- Purpose: Immutable record of all channel communications (NOT financial records)
-- This is for audit, compliance, and debugging purposes only
-- =============================================================================

CREATE TABLE IF NOT EXISTS audit.communication_log (
    -- Primary key with time-based partitioning
    id BIGSERIAL,
    tenant_id UUID NOT NULL,
    
    -- References to financial records (nullable - not all communications are financial)
    transaction_id UUID REFERENCES core.transactions(id) ON DELETE SET NULL,
    account_id UUID REFERENCES core.accounts(id) ON DELETE SET NULL,
    
    -- Channel information
    channel_type VARCHAR(20) NOT NULL CHECK (channel_type IN (
        'ussd', 'sms', 'whatsapp', 'voice', 'email'
    )),
    direction VARCHAR(10) NOT NULL CHECK (direction IN ('inbound', 'outbound')),
    
    -- Provider information
    provider VARCHAR(50) NOT NULL DEFAULT 'africastalking',
    provider_message_id VARCHAR(255),
    
    -- User identification (hashed for privacy)
    user_id VARCHAR(255) NOT NULL,     -- MSISDN or user ID (hashed)
    phone_number VARCHAR(50) NOT NULL, -- Normalized E.164 format
    
    -- Content (hashed for PII protection)
    -- Full content stored only if legally required
    content_hash VARCHAR(64) NOT NULL, -- SHA-256 hash of message content
    content_preview VARCHAR(100),      -- First 100 chars for debugging (optional)
    
    -- Network information (for Zimbabwe operators)
    network_code VARCHAR(20),          -- ECO, NET, TEL
    network_name VARCHAR(50),          -- Econet, NetOne, Telecel
    
    -- Status tracking
    status VARCHAR(20) NOT NULL DEFAULT 'received',
    status_timestamp TIMESTAMPTZ,
    error_code VARCHAR(50),
    error_message TEXT,
    
    -- Additional context
    session_id VARCHAR(255),           -- Channel-specific session ID
    metadata JSONB DEFAULT '{}',       -- Channel-specific metadata
    
    -- Session context (for cross-channel continuity)
    kernel_session_id UUID,            -- Link to ussd.sessions if applicable
    
    -- Audit fields (same pattern as transactions)
    created_at TIMESTAMPTZ DEFAULT NOW(),
    
    -- Partition key
    PRIMARY KEY (id, created_at)
) PARTITION BY RANGE (created_at);

-- =============================================================================
-- TIMESCALEDB SETUP
-- =============================================================================

-- Convert to hypertable for time-series optimization
-- Note: This requires TimescaleDB extension (already set up in V001)
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'timescaledb') THEN
        PERFORM create_hypertable('audit.communication_log', 'created_at', 
                                  if_not_exists => TRUE,
                                  chunk_time_interval => INTERVAL '1 day');
    END IF;
END $$;

-- =============================================================================
-- INDEXES
-- =============================================================================

-- Primary lookup indexes
CREATE INDEX IF NOT EXISTS idx_comm_log_tenant 
    ON audit.communication_log (tenant_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_comm_log_transaction 
    ON audit.communication_log (transaction_id) 
    WHERE transaction_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_comm_log_account 
    ON audit.communication_log (account_id, created_at DESC) 
    WHERE account_id IS NOT NULL;

-- User lookup (for customer service)
CREATE INDEX IF NOT EXISTS idx_comm_log_user 
    ON audit.communication_log (user_id, created_at DESC);

-- Phone number lookup
CREATE INDEX IF NOT EXISTS idx_comm_log_phone 
    ON audit.communication_log (phone_number, created_at DESC);

-- Provider message ID lookup (for delivery tracking)
CREATE INDEX IF NOT EXISTS idx_comm_log_provider_msg 
    ON audit.communication_log (provider_message_id) 
    WHERE provider_message_id IS NOT NULL;

-- Channel-specific queries
CREATE INDEX IF NOT EXISTS idx_comm_log_channel 
    ON audit.communication_log (channel_type, created_at DESC);

-- Status tracking
CREATE INDEX IF NOT EXISTS idx_comm_log_status 
    ON audit.communication_log (status, created_at DESC);

-- Network-specific queries (for Zimbabwe operators)
CREATE INDEX IF NOT EXISTS idx_comm_log_network 
    ON audit.communication_log (network_code, created_at DESC) 
    WHERE network_code IS NOT NULL;

-- Session continuity
CREATE INDEX IF NOT EXISTS idx_comm_log_session 
    ON audit.communication_log (kernel_session_id, created_at DESC) 
    WHERE kernel_session_id IS NOT NULL;

-- JSONB metadata queries
CREATE INDEX IF NOT EXISTS idx_comm_log_metadata 
    ON audit.communication_log USING GIN (metadata);

-- =============================================================================
-- ROW LEVEL SECURITY (RLS)
-- =============================================================================

-- Enable RLS
ALTER TABLE audit.communication_log ENABLE ROW LEVEL SECURITY;

-- Tenant isolation policy
CREATE POLICY communication_log_tenant_isolation ON audit.communication_log
    FOR ALL
    USING (tenant_id = current_setting('app.current_tenant')::UUID);

-- =============================================================================
-- TRIGGERS
-- =============================================================================

-- Auto-update status_timestamp on status change
CREATE OR REPLACE FUNCTION audit.update_communication_status_timestamp()
RETURNS TRIGGER AS $$
BEGIN
    IF NEW.status != OLD.status THEN
        NEW.status_timestamp = NOW();
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_update_comm_status_timestamp
    BEFORE UPDATE ON audit.communication_log
    FOR EACH ROW
    EXECUTE FUNCTION audit.update_communication_status_timestamp();

-- =============================================================================
-- VIEWS
-- =============================================================================

-- Communication summary by channel
CREATE OR REPLACE VIEW audit.v_communication_summary AS
SELECT 
    tenant_id,
    DATE(created_at) as date,
    channel_type,
    direction,
    network_code,
    status,
    COUNT(*) as message_count
FROM audit.communication_log
GROUP BY tenant_id, DATE(created_at), channel_type, direction, network_code, status;

-- Failed communications (for retry/monitoring)
CREATE OR REPLACE VIEW audit.v_failed_communications AS
SELECT 
    id,
    tenant_id,
    channel_type,
    phone_number,
    status,
    error_code,
    error_message,
    created_at,
    metadata
FROM audit.communication_log
WHERE status IN ('failed', 'rejected')
AND created_at > NOW() - INTERVAL '24 hours';

-- User communication history (for customer service)
CREATE OR REPLACE VIEW audit.v_user_communication_history AS
SELECT 
    user_id,
    phone_number,
    channel_type,
    direction,
    content_preview,
    status,
    created_at,
    network_name
FROM audit.communication_log
ORDER BY created_at DESC;

-- =============================================================================
-- FUNCTIONS
-- =============================================================================

-- Log communication entry
CREATE OR REPLACE FUNCTION audit.log_communication(
    p_tenant_id UUID,
    p_channel_type VARCHAR,
    p_direction VARCHAR,
    p_user_id VARCHAR,
    p_phone_number VARCHAR,
    p_content_hash VARCHAR,
    p_content_preview VARCHAR DEFAULT NULL,
    p_network_code VARCHAR DEFAULT NULL,
    p_network_name VARCHAR DEFAULT NULL,
    p_provider_message_id VARCHAR DEFAULT NULL,
    p_session_id VARCHAR DEFAULT NULL,
    p_kernel_session_id UUID DEFAULT NULL,
    p_transaction_id UUID DEFAULT NULL,
    p_account_id UUID DEFAULT NULL,
    p_metadata JSONB DEFAULT '{}'
) RETURNS BIGINT AS $$
DECLARE
    v_id BIGINT;
BEGIN
    INSERT INTO audit.communication_log (
        tenant_id,
        channel_type,
        direction,
        user_id,
        phone_number,
        content_hash,
        content_preview,
        network_code,
        network_name,
        provider_message_id,
        session_id,
        kernel_session_id,
        transaction_id,
        account_id,
        metadata
    ) VALUES (
        p_tenant_id,
        p_channel_type,
        p_direction,
        p_user_id,
        p_phone_number,
        p_content_hash,
        p_content_preview,
        p_network_code,
        p_network_name,
        p_provider_message_id,
        p_session_id,
        p_kernel_session_id,
        p_transaction_id,
        p_account_id,
        p_metadata
    )
    RETURNING id INTO v_id;
    
    RETURN v_id;
END;
$$ LANGUAGE plpgsql;

-- Update communication status
CREATE OR REPLACE FUNCTION audit.update_communication_status(
    p_provider_message_id VARCHAR,
    p_status VARCHAR,
    p_error_code VARCHAR DEFAULT NULL,
    p_error_message TEXT DEFAULT NULL
) RETURNS VOID AS $$
BEGIN
    UPDATE audit.communication_log
    SET 
        status = p_status,
        error_code = p_error_code,
        error_message = p_error_message,
        status_timestamp = NOW()
    WHERE provider_message_id = p_provider_message_id;
END;
$$ LANGUAGE plpgsql;

-- Get communication stats by network (Zimbabwe focus)
CREATE OR REPLACE FUNCTION audit.get_network_communication_stats(
    p_tenant_id UUID,
    p_start_date DATE DEFAULT CURRENT_DATE - INTERVAL '30 days',
    p_end_date DATE DEFAULT CURRENT_DATE
)
RETURNS TABLE (
    network_code VARCHAR,
    network_name VARCHAR,
    total_messages BIGINT,
    successful_messages BIGINT,
    failed_messages BIGINT,
    ussd_count BIGINT,
    sms_count BIGINT,
    whatsapp_count BIGINT
) AS $$
BEGIN
    RETURN QUERY
    SELECT 
        cl.network_code,
        cl.network_name,
        COUNT(*) as total_messages,
        COUNT(*) FILTER (WHERE cl.status IN ('delivered', 'sent', 'success')) as successful_messages,
        COUNT(*) FILTER (WHERE cl.status IN ('failed', 'rejected')) as failed_messages,
        COUNT(*) FILTER (WHERE cl.channel_type = 'ussd') as ussd_count,
        COUNT(*) FILTER (WHERE cl.channel_type = 'sms') as sms_count,
        COUNT(*) FILTER (WHERE cl.channel_type = 'whatsapp') as whatsapp_count
    FROM audit.communication_log cl
    WHERE cl.tenant_id = p_tenant_id
    AND DATE(cl.created_at) BETWEEN p_start_date AND p_end_date
    AND cl.network_code IS NOT NULL
    GROUP BY cl.network_code, cl.network_name
    ORDER BY total_messages DESC;
END;
$$ LANGUAGE plpgsql;

-- =============================================================================
-- COMMENTS
-- =============================================================================

COMMENT ON TABLE audit.communication_log IS 
    'Audit trail for all channel communications (USSD, SMS, WhatsApp, Voice). NOT financial records.';

COMMENT ON COLUMN audit.communication_log.content_hash IS 
    'SHA-256 hash of message content for integrity verification';

COMMENT ON COLUMN audit.communication_log.content_preview IS 
    'First 100 characters for debugging (PII - handle with care)';

COMMENT ON COLUMN audit.communication_log.network_code IS 
    'Zimbabwe mobile network: ECO (Econet), NET (NetOne), TEL (Telecel)';

-- =============================================================================
-- GRANTS
-- =============================================================================

GRANT SELECT, INSERT ON audit.communication_log TO app_user;
GRANT USAGE, SELECT ON SEQUENCE audit.communication_log_id_seq TO app_user;

-- =============================================================================
-- MIGRATION VERIFICATION
-- =============================================================================

DO $$
BEGIN
    RAISE NOTICE 'Migration V277 completed: Communication log table created for multi-channel support';
    RAISE NOTICE 'Supported channels: ussd, sms, whatsapp, voice';
    RAISE NOTICE 'Zimbabwe networks: ECO (Econet), NET (NetOne), TEL (Telecel)';
END $$;
