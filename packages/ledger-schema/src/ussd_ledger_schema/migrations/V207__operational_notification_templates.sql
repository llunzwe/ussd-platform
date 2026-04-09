-- =============================================================================
-- Migration: V208__operational_notification_templates
-- Description: operational: notification_templates
-- Dependencies: V207
-- Generated: 2026-04-02 16:56:48 UTC
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- =============================================================================
-- USSD KERNEL OPERATIONAL SCHEMA - Notification System
-- Enterprise-Grade Immutable Ledger System
-- =============================================================================
-- FILENAME:    001_notification_templates.sql
-- SCHEMA:      app
-- TABLES:      notification_templates, notification_queue, notification_delivery_log
-- DESCRIPTION: Multi-channel notification management with template support
-- 
-- COMPLIANCE:  GDPR (consent tracking), Marketing regulations
-- =============================================================================

-- =============================================================================
-- TABLE: notification_templates - Template Registry
-- =============================================================================

CREATE TABLE IF NOT EXISTS app.notification_templates (
    template_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    template_code VARCHAR(50) UNIQUE NOT NULL,
    template_name VARCHAR(100) NOT NULL,
    
    -- Channel configuration
    channel VARCHAR(20) NOT NULL CHECK (channel IN ('SMS', 'EMAIL', 'USSD', 'PUSH', 'WHATSAPP', 'TELEGRAM')),
    
    -- Template categorization
    category VARCHAR(50) NOT NULL CHECK (category IN (
        'TRANSACTION', 'SECURITY', 'MARKETING', 'ACCOUNT', 'SYSTEM', 
        'ALERT', 'REMINDER', 'WELCOME', 'RECOVERY'
    )),
    
    -- Template content
    subject_template TEXT,                    -- For EMAIL
    body_template TEXT NOT NULL,
    body_template_detail TEXT,                -- Extended content
    
    -- Template variables (documented)
    required_variables VARCHAR[] DEFAULT '{}',
    optional_variables VARCHAR[] DEFAULT '{}',
    
    -- Formatting
    content_type VARCHAR(30) DEFAULT 'TEXT' CHECK (content_type IN ('TEXT', 'HTML', 'MARKDOWN', 'JSON')),
    encoding VARCHAR(20) DEFAULT 'UTF-8',
    
    -- Length constraints
    max_length INTEGER,
    truncate_if_exceeded BOOLEAN DEFAULT FALSE,
    
    -- Localization
    language_code VARCHAR(5) DEFAULT 'en',
    region_code VARCHAR(2),
    locale VARCHAR(10) GENERATED ALWAYS AS (
        CASE 
            WHEN region_code IS NOT NULL THEN language_code || '_' || region_code
            ELSE language_code
        END
    ) STORED,
    
    -- Versioning
    version INTEGER DEFAULT 1,
    previous_version_id UUID REFERENCES app.notification_templates(template_id),
    
    -- Approval workflow
    status VARCHAR(20) DEFAULT 'DRAFT' CHECK (status IN ('DRAFT', 'PENDING_REVIEW', 'APPROVED', 'REJECTED', 'DEPRECATED')),
    created_by UUID NOT NULL,
    reviewed_by UUID,
    reviewed_at TIMESTAMPTZ,
    approved_by UUID,
    approved_at TIMESTAMPTZ,
    
    -- Scheduling
    scheduled_send_time TIMESTAMPTZ,          -- For scheduled notifications
    expires_at TIMESTAMPTZ,                   -- Template expiration
    
    -- Metadata
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW(),
    
    -- Usage tracking
    use_count INTEGER DEFAULT 0,
    last_used_at TIMESTAMPTZ
);

COMMENT ON TABLE app.notification_templates IS 'Multi-channel notification templates with versioning';

CREATE INDEX IF NOT EXISTS idx_notification_templates_lookup ON app.notification_templates(template_code, channel, locale, status);
CREATE INDEX IF NOT EXISTS idx_notification_templates_category ON app.notification_templates(category, channel, is_active);

-- =============================================================================
-- TABLE: notification_queue - Pending Notifications
-- =============================================================================

CREATE TABLE IF NOT EXISTS app.notification_queue (
    queue_id UUID NOT NULL DEFAULT gen_random_uuid(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (queue_id, created_at),
    
    -- Template reference
    template_id UUID REFERENCES app.notification_templates(template_id),
    template_code VARCHAR(50),
    
    -- Recipient
    recipient_type VARCHAR(20) NOT NULL CHECK (recipient_type IN ('ACCOUNT', 'USER', 'DEVICE', 'EMAIL', 'PHONE')),
    recipient_id UUID,
    recipient_address TEXT NOT NULL,          -- Phone, email, or device token
    
    -- Channel
    channel VARCHAR(20) NOT NULL,
    priority INTEGER DEFAULT 5 CHECK (priority BETWEEN 1 AND 10),
    
    -- Content (overrides template if provided)
    subject TEXT,
    body TEXT,
    body_detail TEXT,
    variables JSONB DEFAULT '{}',
    
    -- Attachments (for EMAIL)
    attachments JSONB,                        -- [{filename, content_type, size, storage_key}]
    
    -- Scheduling
    scheduled_at TIMESTAMPTZ,
    max_retry_count INTEGER DEFAULT 3,
    retry_count INTEGER DEFAULT 0,
    
    -- Processing
    status VARCHAR(20) DEFAULT 'PENDING' CHECK (status IN (
        'PENDING', 'SCHEDULED', 'PROCESSING', 'SENT', 'DELIVERED', 
        'FAILED', 'RETRYING', 'CANCELLED', 'BOUNCED', 'COMPLAINED'
    )),
    
    -- Delivery tracking
    sent_at TIMESTAMPTZ,
    delivered_at TIMESTAMPTZ,
    failed_at TIMESTAMPTZ,
    failure_reason TEXT,
    provider_message_id TEXT,
    
    -- Rate limiting
    rate_limit_bucket VARCHAR(50),
    rate_limit_tokens INTEGER,
    
    -- Consent (GDPR)
    consent_verified BOOLEAN DEFAULT FALSE,
    consent_source VARCHAR(50),
    
    -- Metadata
    source_application_id UUID REFERENCES app.application_registry(application_id),
    source_transaction_id BIGINT, -- References core.transaction_log (composite PK prevents direct FK)
    correlation_id UUID,
    
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

COMMENT ON TABLE app.notification_queue IS 'Queue for pending notification delivery';

-- =============================================================================
-- CONVERT TO TIMESCALEDB HYPERTABLE
-- =============================================================================

SELECT create_hypertable(
    'app.notification_queue',
    'created_at',
    chunk_time_interval => INTERVAL '1 day',
    if_not_exists => TRUE
);

CREATE INDEX IF NOT EXISTS idx_notification_queue_status ON app.notification_queue(status, scheduled_at) WHERE status IN ('PENDING', 'SCHEDULED', 'RETRYING');
CREATE INDEX IF NOT EXISTS idx_notification_queue_recipient ON app.notification_queue(recipient_id, channel, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_notification_queue_correlation ON app.notification_queue(correlation_id);

-- =============================================================================
-- TABLE: notification_delivery_log - Delivery History
-- =============================================================================

CREATE TABLE IF NOT EXISTS app.notification_delivery_log (
    log_id UUID NOT NULL DEFAULT gen_random_uuid(),
    queue_id UUID NOT NULL,
    
    -- Copy of notification data (immutable)
    template_id UUID,
    template_code VARCHAR(50),
    channel VARCHAR(20) NOT NULL,
    recipient_type VARCHAR(20) NOT NULL,
    recipient_id UUID,
    recipient_address TEXT NOT NULL,
    
    -- Content snapshot
    subject TEXT,
    body TEXT,
    body_detail TEXT,
    variables JSONB,
    
    -- Delivery details
    status VARCHAR(20) NOT NULL,
    sent_at TIMESTAMPTZ,
    delivered_at TIMESTAMPTZ,
    failed_at TIMESTAMPTZ,
    failure_reason TEXT,
    failure_code VARCHAR(50),
    
    -- Provider details
    provider_name VARCHAR(50),
    provider_message_id TEXT,
    provider_response JSONB,
    
    -- Cost tracking
    cost_amount NUMERIC(10,4),
    cost_currency VARCHAR(3) DEFAULT 'USD',
    
    -- Engagement
    opened_at TIMESTAMPTZ,
    clicked_at TIMESTAMPTZ,
    
    -- Source tracking
    source_application_id UUID,
    source_transaction_id BIGINT,
    correlation_id UUID,
    
    created_at TIMESTAMPTZ DEFAULT NOW(),
    PRIMARY KEY (log_id, created_at)
);

-- =============================================================================
-- CONVERT TO TIMESCALEDB HYPERTABLE
-- =============================================================================

SELECT create_hypertable(
    'app.notification_delivery_log',
    'created_at',
    chunk_time_interval => INTERVAL '1 day',
    if_not_exists => TRUE
);

CREATE INDEX IF NOT EXISTS idx_notification_log_recipient ON app.notification_delivery_log(recipient_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_notification_log_status ON app.notification_delivery_log(status, channel);
CREATE INDEX IF NOT EXISTS idx_notification_log_correlation ON app.notification_delivery_log(correlation_id);

-- =============================================================================
-- FUNCTION: Queue Notification
-- =============================================================================

CREATE OR REPLACE FUNCTION app.queue_notification(
    p_template_code VARCHAR(50),
    p_recipient_type VARCHAR(20),
    p_recipient_id UUID,
    p_recipient_address TEXT,
    p_channel VARCHAR(20),
    p_variables JSONB DEFAULT '{}',
    p_scheduled_at TIMESTAMPTZ DEFAULT NULL,
    p_priority INTEGER DEFAULT 5
) RETURNS UUID AS $$
DECLARE
    v_template_id UUID;
    v_template_body TEXT;
    v_template_subject TEXT;
    v_queue_id UUID;
    v_final_body TEXT;
    v_final_subject TEXT;
BEGIN
    -- Get template
    SELECT template_id, body_template, subject_template 
    INTO v_template_id, v_template_body, v_template_subject
    FROM app.notification_templates
    WHERE template_code = p_template_code
    AND channel = p_channel
    AND status = 'APPROVED'
    AND is_active = TRUE
    AND (expires_at IS NULL OR expires_at > NOW())
    ORDER BY version DESC
    LIMIT 1;
    
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Template % not found for channel %', p_template_code, p_channel;
    END IF;
    
    -- Variable substitution
    v_final_body := v_template_body;
    v_final_subject := v_template_subject;
    
    FOR var_key, var_value IN SELECT * FROM jsonb_each_text(p_variables)
    LOOP
        v_final_body := REPLACE(v_final_body, '{{' || var_key || '}}', COALESCE(var_value, ''));
        IF v_final_subject IS NOT NULL THEN
            v_final_subject := REPLACE(v_final_subject, '{{' || var_key || '}}', COALESCE(var_value, ''));
        END IF;
    END LOOP;
    
    -- Insert to queue
    INSERT INTO app.notification_queue (
        template_id, template_code, recipient_type, recipient_id, recipient_address,
        channel, priority, subject, body, variables, scheduled_at, status
    ) VALUES (
        v_template_id, p_template_code, p_recipient_type, p_recipient_id, p_recipient_address,
        p_channel, p_priority, v_final_subject, v_final_body, p_variables, 
        COALESCE(p_scheduled_at, NOW()),
        CASE WHEN p_scheduled_at IS NULL OR p_scheduled_at <= NOW() THEN 'PENDING' ELSE 'SCHEDULED' END
    )
    RETURNING queue_id INTO v_queue_id;
    
    -- Update template usage count
    UPDATE app.notification_templates 
    SET use_count = use_count + 1, last_used_at = NOW()
    WHERE template_id = v_template_id;
    
    RETURN v_queue_id;
END;
$$ LANGUAGE plpgsql;

COMMENT ON FUNCTION app.queue_notification IS 'Queues a notification for delivery using a template';

-- =============================================================================
-- FUNCTION: Process Notification Queue
-- =============================================================================

CREATE OR REPLACE FUNCTION app.process_notification_queue(
    p_batch_size INTEGER DEFAULT 100
) RETURNS TABLE (
    processed INTEGER,
    sent INTEGER,
    failed INTEGER
) AS $$
DECLARE
    v_processed INTEGER := 0;
    v_sent INTEGER := 0;
    v_failed INTEGER := 0;
BEGIN
    -- This is a stub - actual implementation would integrate with SMS/email providers
    -- Returns counts for monitoring purposes
    
    SELECT COUNT(*), 
           COUNT(*) FILTER (WHERE status = 'SENT'),
           COUNT(*) FILTER (WHERE status = 'FAILED')
    INTO v_processed, v_sent, v_failed
    FROM app.notification_queue
    WHERE status = 'PENDING'
    AND (scheduled_at IS NULL OR scheduled_at <= NOW())
    LIMIT p_batch_size;
    
    RETURN QUERY SELECT v_processed, v_sent, v_failed;
END;
$$ LANGUAGE plpgsql;

-- =============================================================================
-- SEED DATA: Common Notification Templates
-- =============================================================================

INSERT INTO app.notification_templates (template_code, template_name, channel, category, body_template, required_variables, status, created_by, approved_by, approved_at) VALUES
('TXN_SUCCESS_SMS', 'Transaction Success SMS', 'SMS', 'TRANSACTION', 'Your transaction of {{currency}} {{amount}} to {{recipient}} was successful. Ref: {{reference}}. Balance: {{currency}} {{balance}}.', ARRAY['currency', 'amount', 'recipient', 'reference', 'balance'], 'APPROVED', '00000000-0000-0000-0000-000000000000', '00000000-0000-0000-0000-000000000000', NOW()),
('TXN_FAILURE_SMS', 'Transaction Failure SMS', 'SMS', 'TRANSACTION', 'Your transaction of {{currency}} {{amount}} failed. Reason: {{reason}}. Please try again or contact support.', ARRAY['currency', 'amount', 'reason'], 'APPROVED', '00000000-0000-0000-0000-000000000000', '00000000-0000-0000-0000-000000000000', NOW()),
('LOW_BALANCE_ALERT', 'Low Balance Alert', 'SMS', 'ALERT', 'Your account balance is low: {{currency}} {{balance}}. Please deposit funds to avoid service disruption.', ARRAY['currency', 'balance'], 'APPROVED', '00000000-0000-0000-0000-000000000000', '00000000-0000-0000-0000-000000000000', NOW()),
('WELCOME_EMAIL', 'Welcome Email', 'EMAIL', 'WELCOME', 'Welcome to our service! Your account has been created successfully.', ARRAY['customer_name'], 'APPROVED', '00000000-0000-0000-0000-000000000000', '00000000-0000-0000-0000-000000000000', NOW()),
('PIN_CHANGE_ALERT', 'PIN Change Alert', 'SMS', 'SECURITY', 'Your PIN was changed on {{datetime}}. If you did not make this change, contact support immediately.', ARRAY['datetime'], 'APPROVED', '00000000-0000-0000-0000-000000000000', '00000000-0000-0000-0000-000000000000', NOW())
ON CONFLICT (template_code) DO NOTHING;

-- =============================================================================
-- RLS
-- =============================================================================

ALTER TABLE app.notification_templates ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.notification_queue ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.notification_delivery_log ENABLE ROW LEVEL SECURITY;

CREATE POLICY notification_templates_read ON app.notification_templates FOR SELECT TO ussd_kernel_role USING (true);
CREATE POLICY notification_templates_write ON app.notification_templates FOR ALL TO ussd_admin_role USING (true);

CREATE POLICY notification_queue_kernel ON app.notification_queue FOR ALL TO ussd_kernel_role USING (true);
CREATE POLICY notification_log_kernel ON app.notification_delivery_log FOR ALL TO ussd_kernel_role USING (true);

-- =============================================================================
-- END OF FILE
-- =============================================================================

COMMIT;
