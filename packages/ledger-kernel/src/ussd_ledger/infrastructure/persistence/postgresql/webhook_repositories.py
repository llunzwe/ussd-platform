"""PostgreSQL webhook repository - Webhook Registration and Delivery.

Implements repository for app.hooks_registry table.
"""

import json
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

import asyncpg

from ussd_ledger.domain.ports.repositories import PaginatedResult, Pagination

logger = logging.getLogger(__name__)


class PostgresqlWebhookRepository:
    """PostgreSQL implementation for webhook management.
    
    Manages webhook registration, event subscriptions, and delivery tracking.
    """
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "app"
    
    async def register_webhook(
        self,
        application_id: UUID,
        webhook_url: str,
        webhook_name: str,
        events: List[str],  # ["transaction.created", "account.updated", etc.]
        secret_key: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None,
        is_active: bool = True,
        retry_policy: Optional[Dict] = None,
    ) -> UUID:
        """Register new webhook."""
        webhook_id = uuid4()
        
        # Default retry policy
        default_retry = {
            "max_retries": 3,
            "retry_intervals": [5, 15, 60],  # seconds
            "timeout": 30,
        }
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.hooks_registry (
                    webhook_id, application_id, webhook_url, webhook_name,
                    events, secret_key, headers, is_active,
                    retry_policy, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NOW())
                """,
                webhook_id,
                application_id,
                webhook_url,
                webhook_name,
                events,
                secret_key,
                json.dumps(headers) if headers else None,
                is_active,
                json.dumps(retry_policy or default_retry),
            )
        
        logger.info(f"Registered webhook: {webhook_name} -> {webhook_url}")
        return webhook_id
    
    async def get_webhook(self, webhook_id: UUID) -> Optional[Dict[str, Any]]:
        """Get webhook by ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.hooks_registry
                WHERE webhook_id = $1
                """,
                webhook_id,
            )
            return dict(row) if row else None
    
    async def list_webhooks(
        self,
        application_id: Optional[UUID] = None,
        event_type: Optional[str] = None,
        is_active: Optional[bool] = True,
        pagination: Optional[Pagination] = None,
    ) -> PaginatedResult:
        """List webhooks with filtering."""
        async with self.pool.acquire() as conn:
            where_clause = "WHERE 1=1"
            params = []
            
            if application_id:
                where_clause += f" AND application_id = ${len(params) + 1}"
                params.append(application_id)
            
            if event_type:
                where_clause += f" AND $${len(params) + 1} = ANY(events)"
                params.append(event_type)
            
            if is_active is not None:
                where_clause += f" AND is_active = ${len(params) + 1}"
                params.append(is_active)
            
            count = await conn.fetchval(
                f"SELECT COUNT(*) FROM {self.schema}.hooks_registry {where_clause}",
                *params,
            )
            
            limit = pagination.limit if pagination else 50
            offset = pagination.offset if pagination else 0
            
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.hooks_registry
                {where_clause}
                ORDER BY created_at DESC
                LIMIT ${len(params) + 1} OFFSET ${len(params) + 2}
                """,
                *params,
                limit,
                offset,
            )
            
            return PaginatedResult(
                items=[dict(row) for row in rows],
                total_count=count,
                next_cursor=None,
                previous_cursor=None,
            )
    
    async def find_subscribers(
        self,
        event_type: str,
        application_id: Optional[UUID] = None,
    ) -> List[Dict[str, Any]]:
        """Find all webhooks subscribed to an event type."""
        async with self.pool.acquire() as conn:
            query = f"""
                SELECT * FROM {self.schema}.hooks_registry
                WHERE is_active = true
                AND $1 = ANY(events)
            """
            params = [event_type]
            
            if application_id:
                query += f" AND application_id = ${len(params) + 1}"
                params.append(application_id)
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]
    
    async def update_webhook(
        self,
        webhook_id: UUID,
        webhook_url: Optional[str] = None,
        events: Optional[List[str]] = None,
        secret_key: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None,
        is_active: Optional[bool] = None,
        retry_policy: Optional[Dict] = None,
    ) -> bool:
        """Update webhook configuration."""
        updates = []
        params = [webhook_id]
        
        if webhook_url is not None:
            updates.append(f"webhook_url = ${len(params) + 1}")
            params.append(webhook_url)
        
        if events is not None:
            updates.append(f"events = ${len(params) + 1}")
            params.append(events)
        
        if secret_key is not None:
            updates.append(f"secret_key = ${len(params) + 1}")
            params.append(secret_key)
        
        if headers is not None:
            updates.append(f"headers = ${len(params) + 1}")
            params.append(json.dumps(headers))
        
        if is_active is not None:
            updates.append(f"is_active = ${len(params) + 1}")
            params.append(is_active)
        
        if retry_policy is not None:
            updates.append(f"retry_policy = ${len(params) + 1}")
            params.append(json.dumps(retry_policy))
        
        if not updates:
            return False
        
        updates.append("updated_at = NOW()")
        
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.hooks_registry
                SET {', '.join(updates)}
                WHERE webhook_id = $1
                """,
                *params,
            )
            return "UPDATE 1" in result
    
    async def delete_webhook(self, webhook_id: UUID) -> bool:
        """Delete webhook."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                DELETE FROM {self.schema}.hooks_registry
                WHERE webhook_id = $1
                """,
                webhook_id,
            )
            return "DELETE 1" in result
    
    async def record_delivery_attempt(
        self,
        webhook_id: UUID,
        event_type: str,
        payload: Dict,
        response_status: int,
        response_body: Optional[str] = None,
        error_message: Optional[str] = None,
        duration_ms: Optional[int] = None,
    ) -> UUID:
        """Record webhook delivery attempt.
        
        Note: In production, this would be a separate table webhook_delivery_log
        """
        attempt_id = uuid4()
        
        # For now, just log it
        logger.info(
            f"Webhook delivery: {webhook_id} - {event_type} - "
            f"Status: {response_status} - Duration: {duration_ms}ms"
        )
        
        return attempt_id
    
    async def get_webhook_stats(
        self,
        webhook_id: UUID,
        hours: int = 24,
    ) -> Dict[str, Any]:
        """Get webhook delivery statistics."""
        # This would query a webhook_delivery_log table
        # For now, return placeholder
        return {
            "webhook_id": str(webhook_id),
            "period_hours": hours,
            "total_attempts": 0,
            "successful": 0,
            "failed": 0,
            "success_rate": 0.0,
            "avg_response_time_ms": 0,
        }


__all__ = ["PostgresqlWebhookRepository"]
