"""PostgreSQL repository implementations for USSD platform.

This module implements core repositories with:
- Row-Level Security (RLS) enforcement
- Comprehensive audit logging
- High-performance queries
"""

import logging
from typing import Any, Dict, List, Optional
from uuid import UUID

import asyncpg

from ussd_ledger.config import get_settings
from ussd_ledger.domain.ports.repositories import PaginatedResult, Pagination
from ussd_ledger.domain.ussd.session import SessionContext, SessionStatus, UssdSession

logger = logging.getLogger(__name__)


class RLSMixin:
    """Mixin for Row-Level Security context management."""
    
    async def _set_rls_context(self, conn: asyncpg.Connection, application_id: UUID) -> None:
        """Set RLS context for multi-tenant isolation."""
        await conn.execute(
            f"SET LOCAL app.current_application_id = '{str(application_id)}'"
        )
    
    async def _set_rls_context_optional(
        self, 
        conn: asyncpg.Connection, 
        application_id: Optional[UUID] = None
    ) -> None:
        """Set RLS context if application_id provided."""
        if application_id:
            await self._set_rls_context(conn, application_id)


class PostgresqlAuditRepository(RLSMixin):
    """PostgreSQL implementation of AuditTrailRepository."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "audit"
    
    async def log_event(
        self,
        table_name: str,
        record_id: UUID,
        action: str,
        old_data: Optional[Dict[str, Any]] = None,
        new_data: Optional[Dict[str, Any]] = None,
        performed_by: Optional[UUID] = None,
    ) -> UUID:
        """Log audit event."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                INSERT INTO {self.schema}.audit_trail (
                    event_type, event_subtype, severity,
                    entity_type, entity_id,
                    action_description, action_payload,
                    previous_state, new_state,
                    actor_id, actor_type,
                    created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, NOW())
                RETURNING audit_id
                """,
                table_name,
                action,
                "INFO",
                table_name,
                record_id,
                f"{action} on {table_name}",
                new_data,
                old_data,
                new_data,
                performed_by,
                "system" if not performed_by else "user",
            )
            return row["audit_id"] if row else UUID(int=0)
    
    async def get_by_record(
        self,
        table_name: str,
        record_id: UUID,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """Get audit trail for record."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.audit_trail
                WHERE entity_type = $1 AND entity_id = $2
                ORDER BY created_at DESC
                LIMIT $3
                """,
                table_name,
                record_id,
                limit,
            )
            return [dict(row) for row in rows]
    
    async def get_by_time_range(
        self,
        start_time: str,
        end_time: str,
        table_name: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Get audit trail by time range."""
        async with self.pool.acquire() as conn:
            if table_name:
                rows = await conn.fetch(
                    f"""
                    SELECT * FROM {self.schema}.audit_trail
                    WHERE entity_type = $1 AND created_at BETWEEN $2 AND $3
                    ORDER BY created_at DESC
                    """,
                    table_name,
                    start_time,
                    end_time,
                )
            else:
                rows = await conn.fetch(
                    f"""
                    SELECT * FROM {self.schema}.audit_trail
                    WHERE created_at BETWEEN $1 AND $2
                    ORDER BY created_at DESC
                    """,
                    start_time,
                    end_time,
                )
            return [dict(row) for row in rows]


class PostgresqlIdempotencyRepository(RLSMixin):
    """PostgreSQL implementation of IdempotencyKeyRepository."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def get_by_key(
        self,
        key: str,
        application_id: UUID,
    ) -> Optional[Dict[str, Any]]:
        """Get idempotency key record."""
        async with self.pool.acquire() as conn:
            await self._set_rls_context(conn, application_id)
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.idempotency_keys
                WHERE idempotency_key = $1 AND application_id = $2
                AND expires_at > NOW()
                """,
                key,
                application_id,
            )
            return dict(row) if row else None
    
    async def store_key(
        self,
        key: str,
        application_id: UUID,
        request_hash: str,
        response_data: Optional[Dict[str, Any]] = None,
        ttl_seconds: int = 86400,
    ) -> None:
        """Store idempotency key."""
        async with self.pool.acquire() as conn:
            await self._set_rls_context(conn, application_id)
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.idempotency_keys (
                    idempotency_key, application_id, request_hash,
                    response_body_hash, status, expires_at, created_at
                ) VALUES ($1, $2, $3, $4, 'completed', NOW() + INTERVAL '1 second' * $5, NOW())
                ON CONFLICT (idempotency_key, application_id, request_method, request_path) DO UPDATE SET
                    response_body_hash = EXCLUDED.response_body_hash,
                    status = EXCLUDED.status
                """,
                key,
                application_id,
                request_hash,
                response_data.get("hash") if response_data else "",
                ttl_seconds,
            )
    
    async def cleanup_expired(self, batch_size: int = 1000) -> int:
        """Clean up expired idempotency keys."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                DELETE FROM {self.schema}.idempotency_keys
                WHERE expires_at < NOW()
                LIMIT $1
                """,
                batch_size,
            )
            # Parse result like "DELETE 100"
            try:
                return int(result.split()[1])
            except (IndexError, ValueError):
                return 0


class PostgresqlEncryptionKeyRepository(RLSMixin):
    """PostgreSQL implementation of EncryptionKeyRepository."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "security"
    
    async def get_active_key(self, key_type: str = "data") -> Optional[Dict[str, Any]]:
        """Get active encryption key."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.encryption_keys
                WHERE key_purpose = $1 AND status = 'active'
                ORDER BY created_at DESC
                LIMIT 1
                """,
                key_type,
            )
            return dict(row) if row else None
    
    async def rotate_key(
        self,
        key_type: str = "data",
        new_key_material: Optional[str] = None,
    ) -> UUID:
        """Rotate encryption key."""
        async with self.pool.acquire() as conn:
            async with conn.transaction():
                # Deactivate current key
                await conn.execute(
                    f"""
                    UPDATE {self.schema}.encryption_keys
                    SET status = 'deprecated', deprecated_at = NOW()
                    WHERE key_purpose = $1 AND status = 'active'
                    """,
                    key_type,
                )
                
                # Create new key
                row = await conn.fetchrow(
                    f"""
                    INSERT INTO {self.schema}.encryption_keys (
                        key_name, key_version, key_algorithm, key_purpose,
                        kms_provider, kms_key_id, status, created_at
                    ) VALUES (
                        $1, 
                        (SELECT COALESCE(MAX(key_version), 0) + 1 FROM {self.schema}.encryption_keys WHERE key_name = $1),
                        'AES-256-GCM',
                        $1,
                        'internal',
                        $2,
                        'active',
                        NOW()
                    )
                    RETURNING key_id
                    """,
                    key_type,
                    new_key_material or "auto-generated",
                )
                return row["key_id"] if row else UUID(int=0)
