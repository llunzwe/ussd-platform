"""
================================================================================
MODULE: audit_repositories
PURPOSE: PostgreSQL audit and security repositories for compliance logging
SCOPE: ISO 27001, PCI DSS 4.0, GDPR, SOC 2 Type II
AUTHOR: USSD Platform Team
VERSION: 1.0.0
DATE: 2026-04-08
REVIEW CYCLE: Quarterly

DEPENDENCIES:
    - asyncpg: PostgreSQL async driver
    - json: Data serialization

SECURITY CLASSIFICATION: Restricted
================================================================================

Implements repositories for:
- core.audit_trail: Immutable audit logging
- core.idempotency_keys: API deduplication
- security.encryption_keys: Key lifecycle management

ISO 27001: Addresses security controls A.12.4 (Logging and Monitoring),
           A.10.1 (Cryptographic Controls)
PCI DSS 4.0: Requirement 10.2 (Audit trails), Requirement 10.3 (Audit trail coverage)

SQL Query Patterns:
    - All queries use parameterized statements with $N placeholders
    - No string interpolation for user input
    - Audit logs are INSERT-only (immutable)

Audit Trail:
    - 2026-04-08: Added comprehensive documentation (Security Team)
"""

import json
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

import asyncpg


class PostgresqlAuditTrailRepository:
    """PostgreSQL implementation for core.audit_trail."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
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
        audit_id = uuid4()
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.audit_trail (
                    audit_id, table_name, record_id, action,
                    old_data, new_data, performed_by, performed_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
                """,
                audit_id,
                table_name,
                record_id,
                action,
                json.dumps(old_data) if old_data else None,
                json.dumps(new_data) if new_data else None,
                performed_by,
            )
        return audit_id
    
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
                WHERE table_name = $1 AND record_id = $2
                ORDER BY performed_at DESC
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
                    WHERE table_name = $1
                    AND performed_at BETWEEN $2 AND $3
                    ORDER BY performed_at DESC
                    """,
                    table_name,
                    start_time,
                    end_time,
                )
            else:
                rows = await conn.fetch(
                    f"""
                    SELECT * FROM {self.schema}.audit_trail
                    WHERE performed_at BETWEEN $1 AND $2
                    ORDER BY performed_at DESC
                    """,
                    start_time,
                    end_time,
                )
            return [dict(row) for row in rows]


class PostgresqlIdempotencyKeyRepository:
    """PostgreSQL implementation for core.idempotency_keys."""
    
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
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.idempotency_keys
                WHERE key = $1 AND application_id = $2
                AND (expires_at IS NULL OR expires_at > NOW())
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
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.idempotency_keys (
                    key, application_id, request_hash, response_data,
                    created_at, expires_at
                ) VALUES ($1, $2, $3, $4, NOW(), NOW() + ($5 * INTERVAL '1 second'))
                ON CONFLICT (key, application_id) DO UPDATE
                SET response_data = EXCLUDED.response_data,
                    accessed_count = {self.schema}.idempotency_keys.accessed_count + 1,
                    last_accessed_at = NOW()
                """,
                key,
                application_id,
                request_hash,
                json.dumps(response_data) if response_data else None,
                ttl_seconds,
            )
    
    async def cleanup_expired(self, batch_size: int = 1000) -> int:
        """Clean up expired idempotency keys."""
        async with self.pool.acquire() as conn:
            return await conn.fetchval(
                f"""
                WITH deleted AS (
                    DELETE FROM {self.schema}.idempotency_keys
                    WHERE expires_at < NOW()
                    LIMIT $1
                    RETURNING 1
                )
                SELECT COUNT(*) FROM deleted
                """,
                batch_size,
            ) or 0


class PostgresqlEncryptionKeyRepository:
    """PostgreSQL implementation for security.encryption_keys."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "security"
    
    async def get_active_key(self, key_type: str = "data") -> Optional[Dict[str, Any]]:
        """Get active encryption key."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.encryption_keys
                WHERE key_type = $1
                AND is_active = true
                AND (expires_at IS NULL OR expires_at > NOW())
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
        key_id = uuid4()
        async with self.pool.acquire() as conn:
            async with conn.transaction():
                # Deactivate old keys
                await conn.execute(
                    f"""
                    UPDATE {self.schema}.encryption_keys
                    SET is_active = false, deactivated_at = NOW()
                    WHERE key_type = $1 AND is_active = true
                    """,
                    key_type,
                )
                
                # Insert new key
                await conn.execute(
                    f"""
                    INSERT INTO {self.schema}.encryption_keys (
                        key_id, key_type, key_material, is_active, created_at
                    ) VALUES ($1, $2, $3, true, NOW())
                    """,
                    key_id,
                    key_type,
                    new_key_material,
                )
        return key_id
