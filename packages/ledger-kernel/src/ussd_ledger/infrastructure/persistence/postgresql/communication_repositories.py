"""PostgreSQL communication and messaging repositories.

Implements communication tables:
- communication.email_templates, communication.email_queue
- communication.sms_templates, communication.sms_queue
- communication.push_notifications, communication.in_app_messages
- communication.preferences, communication.unsubscribe_log
"""

import json
import logging
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

import asyncpg

logger = logging.getLogger(__name__)


class PostgresqlEmailTemplateRepository:
    """Repository for communication.email_templates."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "communication"
    
    async def create_template(
        self,
        template_key: str,
        template_name: str,
        subject_template: str,
        body_html: str,
        from_address: str,
        created_by: UUID,
        body_text: Optional[str] = None,
        reply_to: Optional[str] = None,
        locale: str = "en",
        variables: Optional[List[str]] = None,
    ) -> UUID:
        """Create email template."""
        template_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.email_templates (
                    template_id, template_key, template_name, subject_template,
                    body_html, body_text, from_address, reply_to, locale,
                    variables, is_active, created_by, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, true, $11, NOW())
                ON CONFLICT (template_key, locale) DO UPDATE
                SET subject_template = EXCLUDED.subject_template,
                    body_html = EXCLUDED.body_html,
                    body_text = EXCLUDED.body_text,
                    updated_at = NOW()
                """,
                template_id, template_key, template_name, subject_template,
                body_html, from_address, created_by, body_text, reply_to, locale,
                variables,
            )
        
        return template_id
    
    async def get_template(
        self,
        template_key: str,
        locale: str = "en",
    ) -> Optional[Dict[str, Any]]:
        """Get email template."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.email_templates
                WHERE template_key = $1 AND locale = $2 AND is_active = true
                """,
                template_key, locale,
            )
            return dict(row) if row else None
    
    async def render_template(
        self,
        template_key: str,
        variables: Dict[str, Any],
        locale: str = "en",
    ) -> Optional[Dict[str, str]]:
        """Render email template with variables."""
        template = await self.get_template(template_key, locale)
        
        if not template:
            return None
        
        # Simple variable substitution
        subject = template["subject_template"]
        body_html = template["body_html"]
        body_text = template["body_text"]
        
        for key, value in variables.items():
            placeholder = f"{{{{{key}}}}}"
            subject = subject.replace(placeholder, str(value))
            body_html = body_html.replace(placeholder, str(value))
            if body_text:
                body_text = body_text.replace(placeholder, str(value))
        
        return {
            "subject": subject,
            "body_html": body_html,
            "body_text": body_text,
            "from_address": template["from_address"],
            "reply_to": template["reply_to"],
        }


class PostgresqlEmailQueueRepository:
    """Repository for communication.email_queue."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "communication"
    
    async def queue_email(
        self,
        recipient_email: str,
        recipient_name: Optional[str] = None,
        template_key: Optional[str] = None,
        subject: Optional[str] = None,
        body_html: Optional[str] = None,
        body_text: Optional[str] = None,
        from_address: Optional[str] = None,
        template_variables: Optional[Dict[str, Any]] = None,
        attachments: Optional[List[Dict[str, Any]]] = None,
        priority: int = 5,
        scheduled_at: Optional[datetime] = None,
        correlation_id: Optional[str] = None,
    ) -> UUID:
        """Queue email for sending."""
        email_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.email_queue (
                    email_id, recipient_email, recipient_name, template_key,
                    subject, body_html, body_text, from_address,
                    template_variables, attachments, priority, status,
                    scheduled_at, correlation_id, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 'pending', $12, $13, NOW())
                """,
                email_id, recipient_email, recipient_name, template_key,
                subject, body_html, body_text, from_address,
                json.dumps(template_variables) if template_variables else None,
                json.dumps(attachments) if attachments else None,
                priority, scheduled_at or datetime.now(timezone.utc), correlation_id,
            )
        
        return email_id
    
    async def get_pending_emails(
        self,
        batch_size: int = 100,
    ) -> List[Dict[str, Any]]:
        """Get pending emails for processing."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.email_queue
                WHERE status = 'pending'
                AND scheduled_at <= NOW()
                ORDER BY priority DESC, created_at ASC
                LIMIT $1
                FOR UPDATE SKIP LOCKED
                """,
                batch_size,
            )
            return [dict(row) for row in rows]
    
    async def mark_sent(
        self,
        email_id: UUID,
        provider_message_id: Optional[str] = None,
    ) -> bool:
        """Mark email as sent."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.email_queue
                SET status = 'sent', sent_at = NOW(), provider_message_id = $2, updated_at = NOW()
                WHERE email_id = $1
                """,
                email_id, provider_message_id,
            )
            return "UPDATE 1" in result
    
    async def mark_failed(
        self,
        email_id: UUID,
        error_message: str,
        retry_count: int = 0,
    ) -> bool:
        """Mark email as failed."""
        async with self.pool.acquire() as conn:
            if retry_count >= 3:
                result = await conn.execute(
                    f"""
                    UPDATE {self.schema}.email_queue
                    SET status = 'failed', error_message = $2, retry_count = $3, updated_at = NOW()
                    WHERE email_id = $1
                    """,
                    email_id, error_message, retry_count,
                )
            else:
                # Retry with exponential backoff
                next_retry = datetime.now(timezone.utc) + timedelta(minutes=5 * (retry_count + 1))
                result = await conn.execute(
                    f"""
                    UPDATE {self.schema}.email_queue
                    SET status = 'pending', error_message = $2, retry_count = $3,
                        scheduled_at = $4, updated_at = NOW()
                    WHERE email_id = $1
                    """,
                    email_id, error_message, retry_count, next_retry,
                )
            return "UPDATE 1" in result
    
    async def get_email_stats(self, days: int = 7) -> Dict[str, Any]:
        """Get email statistics."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT 
                    COUNT(*) FILTER (WHERE created_at >= NOW() - ($1 * INTERVAL '1 day')) as total,
                    COUNT(*) FILTER (WHERE status = 'sent' AND created_at >= NOW() - ($1 * INTERVAL '1 day')) as sent,
                    COUNT(*) FILTER (WHERE status = 'pending') as pending,
                    COUNT(*) FILTER (WHERE status = 'failed') as failed
                FROM {self.schema}.email_queue
                """,
                days,
            )
            return {
                "total": row["total"] or 0,
                "sent": row["sent"] or 0,
                "pending": row["pending"] or 0,
                "failed": row["failed"] or 0,
            }


class PostgresqlSmsTemplateRepository:
    """Repository for communication.sms_templates."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "communication"
    
    async def create_template(
        self,
        template_key: str,
        template_name: str,
        body_template: str,
        sender_id: str,
        created_by: UUID,
        locale: str = "en",
        variables: Optional[List[str]] = None,
    ) -> UUID:
        """Create SMS template."""
        template_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.sms_templates (
                    template_id, template_key, template_name, body_template,
                    sender_id, locale, variables, is_active, created_by, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, true, $8, NOW())
                ON CONFLICT (template_key, locale) DO UPDATE
                SET body_template = EXCLUDED.body_template,
                    updated_at = NOW()
                """,
                template_id, template_key, template_name, body_template,
                sender_id, created_by, locale, variables,
            )
        
        return template_id


class PostgresqlSmsQueueRepository:
    """Repository for communication.sms_queue."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "communication"
    
    async def queue_sms(
        self,
        recipient_phone: str,
        template_key: Optional[str] = None,
        message_body: Optional[str] = None,
        template_variables: Optional[Dict[str, Any]] = None,
        priority: int = 5,
        scheduled_at: Optional[datetime] = None,
        correlation_id: Optional[str] = None,
    ) -> UUID:
        """Queue SMS for sending."""
        sms_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.sms_queue (
                    sms_id, recipient_phone, template_key, message_body,
                    template_variables, priority, status, scheduled_at,
                    correlation_id, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, 'pending', $7, $8, NOW())
                """,
                sms_id, recipient_phone, template_key, message_body,
                json.dumps(template_variables) if template_variables else None,
                priority, scheduled_at or datetime.now(timezone.utc), correlation_id,
            )
        
        return sms_id
    
    async def get_pending_sms(self, batch_size: int = 100) -> List[Dict[str, Any]]:
        """Get pending SMS messages."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.sms_queue
                WHERE status = 'pending'
                AND scheduled_at <= NOW()
                ORDER BY priority DESC, created_at ASC
                LIMIT $1
                FOR UPDATE SKIP LOCKED
                """,
                batch_size,
            )
            return [dict(row) for row in rows]
    
    async def mark_delivered(self, sms_id: UUID) -> bool:
        """Mark SMS as delivered."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.sms_queue
                SET status = 'delivered', delivered_at = NOW(), updated_at = NOW()
                WHERE sms_id = $1
                """,
                sms_id,
            )
            return "UPDATE 1" in result


class PostgresqlPushNotificationRepository:
    """Repository for communication.push_notifications."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "communication"
    
    async def create_notification(
        self,
        user_id: UUID,
        device_token: str,
        platform: str,  # ios, android, web
        title: str,
        body: str,
        data_payload: Optional[Dict[str, Any]] = None,
        priority: str = "normal",  # normal, high
        scheduled_at: Optional[datetime] = None,
    ) -> UUID:
        """Create push notification."""
        notification_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.push_notifications (
                    notification_id, user_id, device_token, platform,
                    title, body, data_payload, priority, status,
                    scheduled_at, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'pending', $9, NOW())
                """,
                notification_id, user_id, device_token, platform,
                title, body,
                json.dumps(data_payload) if data_payload else None,
                priority, scheduled_at or datetime.now(timezone.utc),
            )
        
        return notification_id
    
    async def get_pending_notifications(
        self,
        platform: Optional[str] = None,
        batch_size: int = 100,
    ) -> List[Dict[str, Any]]:
        """Get pending push notifications."""
        async with self.pool.acquire() as conn:
            if platform:
                rows = await conn.fetch(
                    f"""
                    SELECT * FROM {self.schema}.push_notifications
                    WHERE status = 'pending'
                    AND platform = $1
                    AND scheduled_at <= NOW()
                    ORDER BY 
                        CASE priority WHEN 'high' THEN 1 ELSE 2 END,
                        created_at ASC
                    LIMIT $2
                    FOR UPDATE SKIP LOCKED
                    """,
                    platform, batch_size,
                )
            else:
                rows = await conn.fetch(
                    f"""
                    SELECT * FROM {self.schema}.push_notifications
                    WHERE status = 'pending'
                    AND scheduled_at <= NOW()
                    ORDER BY 
                        CASE priority WHEN 'high' THEN 1 ELSE 2 END,
                        created_at ASC
                    LIMIT $1
                    FOR UPDATE SKIP LOCKED
                    """,
                    batch_size,
                )
            return [dict(row) for row in rows]
    
    async def mark_sent(self, notification_id: UUID) -> bool:
        """Mark notification as sent."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.push_notifications
                SET status = 'sent', sent_at = NOW(), updated_at = NOW()
                WHERE notification_id = $1
                """,
                notification_id,
            )
            return "UPDATE 1" in result


class PostgresqlCommunicationPreferenceRepository:
    """Repository for communication.preferences - User preferences."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "communication"
    
    async def set_preferences(
        self,
        user_id: UUID,
        email_enabled: bool = True,
        sms_enabled: bool = True,
        push_enabled: bool = True,
        in_app_enabled: bool = True,
        email_address: Optional[str] = None,
        phone_number: Optional[str] = None,
        timezone: str = "UTC",
        quiet_hours_start: Optional[int] = None,  # Hour (0-23)
        quiet_hours_end: Optional[int] = None,
        category_preferences: Optional[Dict[str, Any]] = None,
    ) -> UUID:
        """Set user communication preferences."""
        preference_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.preferences (
                    preference_id, user_id, email_enabled, sms_enabled,
                    push_enabled, in_app_enabled, email_address, phone_number,
                    timezone, quiet_hours_start, quiet_hours_end,
                    category_preferences, updated_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, NOW())
                ON CONFLICT (user_id) DO UPDATE
                SET email_enabled = EXCLUDED.email_enabled,
                    sms_enabled = EXCLUDED.sms_enabled,
                    push_enabled = EXCLUDED.push_enabled,
                    in_app_enabled = EXCLUDED.in_app_enabled,
                    email_address = EXCLUDED.email_address,
                    phone_number = EXCLUDED.phone_number,
                    timezone = EXCLUDED.timezone,
                    quiet_hours_start = EXCLUDED.quiet_hours_start,
                    quiet_hours_end = EXCLUDED.quiet_hours_end,
                    category_preferences = EXCLUDED.category_preferences,
                    updated_at = NOW()
                """,
                preference_id, user_id, email_enabled, sms_enabled,
                push_enabled, in_app_enabled, email_address, phone_number,
                timezone, quiet_hours_start, quiet_hours_end,
                json.dumps(category_preferences) if category_preferences else None,
            )
        
        return preference_id
    
    async def get_preferences(self, user_id: UUID) -> Optional[Dict[str, Any]]:
        """Get user preferences."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.preferences WHERE user_id = $1",
                user_id,
            )
            return dict(row) if row else None
    
    async def can_send(
        self,
        user_id: UUID,
        channel: str,  # email, sms, push, in_app
        category: str = "general",
    ) -> bool:
        """Check if communication can be sent."""
        prefs = await self.get_preferences(user_id)
        
        if not prefs:
            return True  # Default to allowed
        
        # Check channel enabled
        if channel == "email" and not prefs.get("email_enabled", True):
            return False
        if channel == "sms" and not prefs.get("sms_enabled", True):
            return False
        if channel == "push" and not prefs.get("push_enabled", True):
            return False
        if channel == "in_app" and not prefs.get("in_app_enabled", True):
            return False
        
        # Check category preferences
        cat_prefs = prefs.get("category_preferences", {})
        if category in cat_prefs:
            if channel in cat_prefs[category]:
                return cat_prefs[category][channel]
        
        # Check quiet hours
        if channel in ("email", "sms", "push"):
            quiet_start = prefs.get("quiet_hours_start")
            quiet_end = prefs.get("quiet_hours_end")
            
            if quiet_start is not None and quiet_end is not None:
                import datetime
                now = datetime.datetime.now().hour
                if quiet_start <= quiet_end:
                    if quiet_start <= now < quiet_end:
                        return False
                else:  # Wraps around midnight
                    if now >= quiet_start or now < quiet_end:
                        return False
        
        return True
    
    async def unsubscribe(
        self,
        user_id: UUID,
        channel: str,
        category: Optional[str] = None,
        reason: Optional[str] = None,
    ) -> bool:
        """Record unsubscribe."""
        async with self.pool.acquire() as conn:
            # Log unsubscribe
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.unsubscribe_log (
                    log_id, user_id, channel, category, reason, unsubscribed_at
                ) VALUES ($1, $2, $3, $4, $5, NOW())
                """,
                uuid4(), user_id, channel, category, reason,
            )
            
            # Update preferences
            if category:
                # Update category-specific preference
                current = await self.get_preferences(user_id)
                cat_prefs = current.get("category_preferences", {}) if current else {}
                if category not in cat_prefs:
                    cat_prefs[category] = {}
                cat_prefs[category][channel] = False
                
                await conn.execute(
                    f"""
                    INSERT INTO {self.schema}.preferences (user_id, category_preferences, updated_at)
                    VALUES ($1, $2, NOW())
                    ON CONFLICT (user_id) DO UPDATE
                    SET category_preferences = EXCLUDED.category_preferences,
                        updated_at = NOW()
                    """,
                    user_id, json.dumps(cat_prefs),
                )
            else:
                # Disable entire channel
                col_name = f"{channel}_enabled"
                await conn.execute(
                    f"""
                    INSERT INTO {self.schema}.preferences (user_id, {col_name}, updated_at)
                    VALUES ($1, false, NOW())
                    ON CONFLICT (user_id) DO UPDATE
                    SET {col_name} = false,
                        updated_at = NOW()
                    """,
                    user_id,
                )
            
            return True


__all__ = [
    "PostgresqlEmailTemplateRepository",
    "PostgresqlEmailQueueRepository",
    "PostgresqlSmsTemplateRepository",
    "PostgresqlSmsQueueRepository",
    "PostgresqlPushNotificationRepository",
    "PostgresqlCommunicationPreferenceRepository",
]
