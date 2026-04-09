"""PostgreSQL cache management repositories.

Implements cache tables:
- cache.entries, cache.tags
- cache.warmup_tasks, cache.invalidation_log
- session.cache, session.store
"""

import json
import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

import asyncpg

logger = logging.getLogger(__name__)


class PostgresqlCacheEntryRepository:
    """Repository for cache.entries - Distributed cache."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "cache"
    
    async def get(
        self,
        cache_key: str,
        namespace: str = "default",
    ) -> Optional[Dict[str, Any]]:
        """Get cache entry."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.entries
                WHERE cache_key = $1
                AND namespace = $2
                AND (expires_at IS NULL OR expires_at > NOW())
                """,
                cache_key, namespace,
            )
            
            if row:
                # Update access stats
                await conn.execute(
                    f"""
                    UPDATE {self.schema}.entries
                    SET access_count = access_count + 1, last_accessed_at = NOW()
                    WHERE entry_id = $1
                    """,
                    row["entry_id"],
                )
                
                return {
                    "value": json.loads(row["cache_value"]),
                    "created_at": row["created_at"],
                    "expires_at": row["expires_at"],
                }
            
            return None
    
    async def set(
        self,
        cache_key: str,
        value: Any,
        namespace: str = "default",
        ttl_seconds: Optional[int] = None,
        tags: Optional[List[str]] = None,
    ) -> UUID:
        """Set cache entry."""
        entry_id = uuid4()
        
        expires_at = None
        if ttl_seconds:
            expires_at = datetime.now(timezone.utc) + timedelta(seconds=ttl_seconds)
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.entries (
                    entry_id, cache_key, namespace, cache_value,
                    expires_at, tags, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, NOW())
                ON CONFLICT (cache_key, namespace) DO UPDATE
                SET cache_value = EXCLUDED.cache_value,
                    expires_at = EXCLUDED.expires_at,
                    tags = EXCLUDED.tags,
                    access_count = 0,
                    last_accessed_at = NULL,
                    updated_at = NOW()
                """,
                entry_id, cache_key, namespace, json.dumps(value), expires_at, tags,
            )
        
        return entry_id
    
    async def delete(
        self,
        cache_key: str,
        namespace: str = "default",
    ) -> bool:
        """Delete cache entry."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"DELETE FROM {self.schema}.entries WHERE cache_key = $1 AND namespace = $2",
                cache_key, namespace,
            )
            return "DELETE 1" in result
    
    async def delete_by_pattern(
        self,
        pattern: str,
        namespace: str = "default",
    ) -> int:
        """Delete entries matching pattern."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"DELETE FROM {self.schema}.entries WHERE cache_key LIKE $1 AND namespace = $2",
                f"%{pattern}%", namespace,
            )
            parts = result.split()
            return int(parts[1]) if len(parts) > 1 else 0
    
    async def delete_by_tag(
        self,
        tag: str,
        namespace: Optional[str] = None,
    ) -> int:
        """Delete entries by tag."""
        async with self.pool.acquire() as conn:
            if namespace:
                result = await conn.execute(
                    f"DELETE FROM {self.schema}.entries WHERE $1 = ANY(tags) AND namespace = $2",
                    tag, namespace,
                )
            else:
                result = await conn.execute(
                    f"DELETE FROM {self.schema}.entries WHERE $1 = ANY(tags)",
                    tag,
                )
            parts = result.split()
            return int(parts[1]) if len(parts) > 1 else 0
    
    async def clear_namespace(self, namespace: str) -> int:
        """Clear all entries in namespace."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"DELETE FROM {self.schema}.entries WHERE namespace = $1",
                namespace,
            )
            parts = result.split()
            return int(parts[1]) if len(parts) > 1 else 0
    
    async def touch(
        self,
        cache_key: str,
        namespace: str = "default",
        additional_ttl_seconds: int = 3600,
    ) -> bool:
        """Extend TTL of cache entry."""
        new_expires = datetime.now(timezone.utc) + timedelta(seconds=additional_ttl_seconds)
        
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.entries
                SET expires_at = $3, updated_at = NOW()
                WHERE cache_key = $1 AND namespace = $2
                AND (expires_at IS NULL OR expires_at > NOW())
                """,
                cache_key, namespace, new_expires,
            )
            return "UPDATE 1" in result
    
    async def get_stats(self, namespace: Optional[str] = None) -> Dict[str, Any]:
        """Get cache statistics."""
        async with self.pool.acquire() as conn:
            if namespace:
                row = await conn.fetchrow(
                    f"""
                    SELECT 
                        COUNT(*) as total_entries,
                        COUNT(*) FILTER (WHERE expires_at > NOW() OR expires_at IS NULL) as valid_entries,
                        COUNT(*) FILTER (WHERE expires_at <= NOW()) as expired_entries,
                        AVG(access_count) as avg_access_count
                    FROM {self.schema}.entries
                    WHERE namespace = $1
                    """,
                    namespace,
                )
            else:
                row = await conn.fetchrow(
                    f"""
                    SELECT 
                        COUNT(*) as total_entries,
                        COUNT(*) FILTER (WHERE expires_at > NOW() OR expires_at IS NULL) as valid_entries,
                        COUNT(*) FILTER (WHERE expires_at <= NOW()) as expired_entries,
                        AVG(access_count) as avg_access_count
                    FROM {self.schema}.entries
                    """
                )
            
            return {
                "total_entries": row["total_entries"] or 0,
                "valid_entries": row["valid_entries"] or 0,
                "expired_entries": row["expired_entries"] or 0,
                "avg_access_count": round(row["avg_access_count"] or 0, 2),
            }
    
    async def cleanup_expired(self) -> int:
        """Remove expired entries."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"DELETE FROM {self.schema}.entries WHERE expires_at <= NOW()"
            )
            parts = result.split()
            return int(parts[1]) if len(parts) > 1 else 0


class PostgresqlCacheWarmupRepository:
    """Repository for cache.warmup_tasks - Cache warming."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "cache"
    
    async def create_task(
        self,
        task_name: str,
        warmup_query: str,
        created_by: UUID,
        namespace: str = "default",
        schedule: Optional[str] = None,  # cron expression
        priority: int = 5,
        enabled: bool = True,
    ) -> UUID:
        """Create warmup task."""
        task_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.warmup_tasks (
                    task_id, task_name, warmup_query, namespace, schedule,
                    priority, enabled, created_by, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())
                ON CONFLICT (task_name) DO UPDATE
                SET warmup_query = EXCLUDED.warmup_query,
                    schedule = EXCLUDED.schedule,
                    updated_at = NOW()
                """,
                task_id, task_name, warmup_query, created_by, namespace, schedule,
                priority, enabled,
            )
        
        return task_id
    
    async def get_enabled_tasks(self) -> List[Dict[str, Any]]:
        """Get enabled warmup tasks."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.warmup_tasks
                WHERE enabled = true
                ORDER BY priority DESC, task_name
                """
            )
            return [dict(row) for row in rows]
    
    async def record_execution(
        self,
        task_id: UUID,
        entries_warmed: int,
        execution_time_ms: int,
        success: bool,
        error_message: Optional[str] = None,
    ) -> UUID:
        """Record warmup execution."""
        execution_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.warmup_executions (
                    execution_id, task_id, entries_warmed, execution_time_ms,
                    success, error_message, executed_at
                ) VALUES ($1, $2, $3, $4, $5, $6, NOW())
                """,
                execution_id, task_id, entries_warmed, execution_time_ms,
                success, error_message,
            )
            
            # Update task last run
            await conn.execute(
                f"""
                UPDATE {self.schema}.warmup_tasks
                SET last_run_at = NOW(), updated_at = NOW()
                WHERE task_id = $1
                """,
                task_id,
            )
        
        return execution_id


class PostgresqlCacheInvalidationRepository:
    """Repository for cache.invalidation_log - Cache invalidation tracking."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "cache"
    
    async def log_invalidation(
        self,
        invalidation_type: str,  # key, pattern, tag, namespace
        target: str,
        entries_affected: int,
        triggered_by: Optional[UUID] = None,
        reason: Optional[str] = None,
    ) -> UUID:
        """Log cache invalidation."""
        log_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.invalidation_log (
                    log_id, invalidation_type, target, entries_affected,
                    triggered_by, reason, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, NOW())
                """,
                log_id, invalidation_type, target, entries_affected,
                triggered_by, reason,
            )
        
        return log_id
    
    async def get_invalidation_stats(
        self,
        start_date: datetime,
        end_date: datetime,
    ) -> Dict[str, Any]:
        """Get invalidation statistics."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT 
                    COUNT(*) as total_invalidations,
                    SUM(entries_affected) as total_entries_affected,
                    AVG(entries_affected) as avg_entries_affected
                FROM {self.schema}.invalidation_log
                WHERE created_at BETWEEN $1 AND $2
                """,
                start_date, end_date,
            )
            
            return {
                "total_invalidations": row["total_invalidations"] or 0,
                "total_entries_affected": row["total_entries_affected"] or 0,
                "avg_entries_affected": round(row["avg_entries_affected"] or 0, 2),
            }


class PostgresqlSessionCacheRepository:
    """Repository for session.cache - Server-side session storage."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "session"
    
    async def get_session(
        self,
        session_id: str,
    ) -> Optional[Dict[str, Any]]:
        """Get session data."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.store
                WHERE session_id = $1
                AND expires_at > NOW()
                """,
                session_id,
            )
            
            if row:
                return {
                    "data": json.loads(row["session_data"]),
                    "created_at": row["created_at"],
                    "expires_at": row["expires_at"],
                }
            
            return None
    
    async def save_session(
        self,
        session_id: str,
        data: Dict[str, Any],
        user_id: Optional[UUID] = None,
        ttl_seconds: int = 3600,
    ) -> bool:
        """Save session data."""
        expires_at = datetime.now(timezone.utc) + timedelta(seconds=ttl_seconds)
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.store (
                    session_id, user_id, session_data, expires_at, created_at
                ) VALUES ($1, $2, $3, $4, NOW())
                ON CONFLICT (session_id) DO UPDATE
                SET session_data = EXCLUDED.session_data,
                    expires_at = EXCLUDED.expires_at,
                    updated_at = NOW()
                """,
                session_id, user_id, json.dumps(data), expires_at,
            )
        
        return True
    
    async def delete_session(self, session_id: str) -> bool:
        """Delete session."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"DELETE FROM {self.schema}.store WHERE session_id = $1",
                session_id,
            )
            return "DELETE 1" in result
    
    async def delete_user_sessions(self, user_id: UUID) -> int:
        """Delete all sessions for user."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"DELETE FROM {self.schema}.store WHERE user_id = $1",
                user_id,
            )
            parts = result.split()
            return int(parts[1]) if len(parts) > 1 else 0
    
    async def extend_session(
        self,
        session_id: str,
        additional_ttl_seconds: int = 3600,
    ) -> bool:
        """Extend session TTL."""
        new_expires = datetime.now(timezone.utc) + timedelta(seconds=additional_ttl_seconds)
        
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.store
                SET expires_at = $2, updated_at = NOW()
                WHERE session_id = $1
                """,
                session_id, new_expires,
            )
            return "UPDATE 1" in result
    
    async def cleanup_expired_sessions(self) -> int:
        """Remove expired sessions."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"DELETE FROM {self.schema}.store WHERE expires_at <= NOW()"
            )
            parts = result.split()
            return int(parts[1]) if len(parts) > 1 else 0
    
    async def get_active_session_count(self) -> int:
        """Get count of active sessions."""
        async with self.pool.acquire() as conn:
            return await conn.fetchval(
                f"SELECT COUNT(*) FROM {self.schema}.store WHERE expires_at > NOW()"
            ) or 0


__all__ = [
    "PostgresqlCacheEntryRepository",
    "PostgresqlCacheWarmupRepository",
    "PostgresqlCacheInvalidationRepository",
    "PostgresqlSessionCacheRepository",
]
