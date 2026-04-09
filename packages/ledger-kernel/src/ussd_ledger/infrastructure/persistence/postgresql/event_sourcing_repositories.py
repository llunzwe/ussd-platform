"""PostgreSQL event sourcing repositories.

Implements event sourcing tables:
- events.streams, events.events
- events.snapshots, events.projections
- events.handlers, events.dlq
"""

import json
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

import asyncpg

logger = logging.getLogger(__name__)


class PostgresqlEventStreamRepository:
    """Repository for events.streams - Event stream management."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "events"
    
    async def create_stream(
        self,
        stream_name: str,
        aggregate_type: str,
        aggregate_id: str,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> UUID:
        """Create event stream."""
        stream_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.streams (
                    stream_id, stream_name, aggregate_type, aggregate_id,
                    version, metadata, created_at
                ) VALUES ($1, $2, $3, $4, 0, $5, NOW())
                ON CONFLICT (stream_name) DO UPDATE
                SET updated_at = NOW()
                RETURNING stream_id
                """,
                stream_id, stream_name, aggregate_type, aggregate_id,
                json.dumps(metadata) if metadata else None,
            )
        
        return stream_id
    
    async def get_stream(
        self,
        aggregate_type: str,
        aggregate_id: str,
    ) -> Optional[Dict[str, Any]]:
        """Get stream by aggregate."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.streams WHERE aggregate_type = $1 AND aggregate_id = $2",
                aggregate_type, aggregate_id,
            )
            return dict(row) if row else None
    
    async def get_or_create_stream(
        self,
        stream_name: str,
        aggregate_type: str,
        aggregate_id: str,
    ) -> UUID:
        """Get or create stream."""
        stream = await self.get_stream(aggregate_type, aggregate_id)
        if stream:
            return stream["stream_id"]
        return await self.create_stream(stream_name, aggregate_type, aggregate_id)


class PostgresqlEventStoreRepository:
    """Repository for events.events - Event store."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "events"
    
    async def append_event(
        self,
        stream_id: UUID,
        event_type: str,
        event_data: Dict[str, Any],
        correlation_id: Optional[str] = None,
        causation_id: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
        expected_version: Optional[int] = None,
    ) -> UUID:
        """Append event to stream."""
        async with self.pool.acquire() as conn:
            async with conn.transaction():
                # Check expected version for optimistic concurrency
                if expected_version is not None:
                    current_version = await conn.fetchval(
                        f"SELECT version FROM {self.schema}.streams WHERE stream_id = $1",
                        stream_id,
                    )
                    
                    if current_version != expected_version:
                        raise Exception(
                            f"Concurrency conflict: expected version {expected_version}, "
                            f"but stream is at version {current_version}"
                        )
                
                # Get next version
                new_version = await conn.fetchval(
                    f"UPDATE {self.schema}.streams SET version = version + 1 WHERE stream_id = $1 RETURNING version",
                    stream_id,
                )
                
                event_id = uuid4()
                await conn.execute(
                    f"""
                    INSERT INTO {self.schema}.events (
                        event_id, stream_id, version, event_type, event_data,
                        correlation_id, causation_id, metadata, occurred_at
                    ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())
                    """,
                    event_id, stream_id, new_version, event_type,
                    json.dumps(event_data), correlation_id, causation_id,
                    json.dumps(metadata) if metadata else None,
                )
        
        return event_id
    
    async def get_events(
        self,
        stream_id: UUID,
        from_version: int = 1,
        limit: int = 1000,
    ) -> List[Dict[str, Any]]:
        """Get events from stream."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.events
                WHERE stream_id = $1
                AND version >= $2
                ORDER BY version ASC
                LIMIT $3
                """,
                stream_id, from_version, limit,
            )
            return [dict(row) for row in rows]
    
    async def get_events_by_type(
        self,
        event_types: List[str],
        after_position: int = 0,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """Get events by type for projections."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT e.*, s.aggregate_type, s.aggregate_id
                FROM {self.schema}.events e
                JOIN {self.schema}.streams s ON e.stream_id = s.stream_id
                WHERE e.event_type = ANY($1)
                AND e.position > $2
                ORDER BY e.position ASC
                LIMIT $3
                """,
                event_types, after_position, limit,
            )
            return [dict(row) for row in rows]
    
    async def get_all_events(
        self,
        after_position: int = 0,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """Get all events ordered by position."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT e.*, s.aggregate_type, s.aggregate_id
                FROM {self.schema}.events e
                JOIN {self.schema}.streams s ON e.stream_id = s.stream_id
                WHERE e.position > $1
                ORDER BY e.position ASC
                LIMIT $2
                """,
                after_position, limit,
            )
            return [dict(row) for row in rows]


class PostgresqlEventSnapshotRepository:
    """Repository for events.snapshots - Aggregate snapshots."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "events"
    
    async def create_snapshot(
        self,
        stream_id: UUID,
        version: int,
        aggregate_state: Dict[str, Any],
        metadata: Optional[Dict[str, Any]] = None,
    ) -> UUID:
        """Create aggregate snapshot."""
        snapshot_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.snapshots (
                    snapshot_id, stream_id, version, aggregate_state, metadata, created_at
                ) VALUES ($1, $2, $3, $4, $5, NOW())
                """,
                snapshot_id, stream_id, version,
                json.dumps(aggregate_state),
                json.dumps(metadata) if metadata else None,
            )
        
        return snapshot_id
    
    async def get_latest_snapshot(
        self,
        stream_id: UUID,
    ) -> Optional[Dict[str, Any]]:
        """Get latest snapshot for stream."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.snapshots
                WHERE stream_id = $1
                ORDER BY version DESC
                LIMIT 1
                """,
                stream_id,
            )
            return dict(row) if row else None
    
    async def get_snapshot_at_version(
        self,
        stream_id: UUID,
        version: int,
    ) -> Optional[Dict[str, Any]]:
        """Get snapshot at or before version."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.snapshots
                WHERE stream_id = $1 AND version <= $2
                ORDER BY version DESC
                LIMIT 1
                """,
                stream_id, version,
            )
            return dict(row) if row else None


class PostgresqlEventProjectionRepository:
    """Repository for events.projections - Read models."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "events"
    
    async def register_projection(
        self,
        projection_name: str,
        event_types: List[str],
        handler_module: str,
        handler_function: str,
        projection_table: str,
        enabled: bool = True,
    ) -> UUID:
        """Register event projection."""
        projection_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.projections (
                    projection_id, projection_name, event_types, handler_module,
                    handler_function, projection_table, enabled, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
                ON CONFLICT (projection_name) DO UPDATE
                SET event_types = EXCLUDED.event_types,
                    handler_module = EXCLUDED.handler_module,
                    handler_function = EXCLUDED.handler_function,
                    updated_at = NOW()
                """,
                projection_id, projection_name, event_types, handler_module,
                handler_function, projection_table, enabled,
            )
        
        return projection_id
    
    async def update_checkpoint(
        self,
        projection_id: UUID,
        last_position: int,
    ) -> bool:
        """Update projection checkpoint."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.projections
                SET last_position = $2, last_processed_at = NOW(), updated_at = NOW()
                WHERE projection_id = $1
                """,
                projection_id, last_position,
            )
            return "UPDATE 1" in result
    
    async def get_enabled_projections(self) -> List[Dict[str, Any]]:
        """Get enabled projections."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.projections
                WHERE enabled = true
                ORDER BY projection_name
                """
            )
            return [dict(row) for row in rows]
    
    async def get_projection_status(self) -> List[Dict[str, Any]]:
        """Get projection status with lag."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT 
                    p.*,
                    (SELECT MAX(position) FROM {self.schema}.events) - p.last_position as lag
                FROM {self.schema}.projections p
                WHERE p.enabled = true
                ORDER BY lag DESC
                """
            )
            return [dict(row) for row in rows]


class PostgresqlEventHandlerRepository:
    """Repository for events.handlers - Event handler management."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "events"
    
    async def register_handler(
        self,
        handler_name: str,
        event_types: List[str],
        handler_module: str,
        handler_function: str,
        handler_type: str = "async",  # sync, async, saga
        retry_policy: Optional[Dict[str, Any]] = None,
        enabled: bool = True,
    ) -> UUID:
        """Register event handler."""
        handler_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.handlers (
                    handler_id, handler_name, event_types, handler_module,
                    handler_function, handler_type, retry_policy, enabled, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())
                ON CONFLICT (handler_name) DO UPDATE
                SET event_types = EXCLUDED.event_types,
                    retry_policy = EXCLUDED.retry_policy,
                    updated_at = NOW()
                """,
                handler_id, handler_name, event_types, handler_module,
                handler_function, handler_type,
                json.dumps(retry_policy) if retry_policy else None,
                enabled,
            )
        
        return handler_id
    
    async def get_handlers_for_event(
        self,
        event_type: str,
    ) -> List[Dict[str, Any]]:
        """Get handlers for event type."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.handlers
                WHERE $1 = ANY(event_types)
                AND enabled = true
                ORDER BY handler_name
                """,
                event_type,
            )
            return [dict(row) for row in rows]


class PostgresqlEventDlqRepository:
    """Repository for events.dlq - Dead letter queue."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "events"
    
    async def add_to_dlq(
        self,
        event_id: UUID,
        handler_name: str,
        error_message: str,
        error_stack: Optional[str] = None,
        retry_count: int = 0,
    ) -> UUID:
        """Add failed event to DLQ."""
        dlq_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.dlq (
                    dlq_id, event_id, handler_name, error_message,
                    error_stack, retry_count, status, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, 'pending', NOW())
                """,
                dlq_id, event_id, handler_name, error_message,
                error_stack, retry_count,
            )
        
        return dlq_id
    
    async def get_pending_dlq_items(
        self,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """Get pending DLQ items."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT dlq.*, e.event_type, e.event_data, e.stream_id
                FROM {self.schema}.dlq dlq
                JOIN {self.schema}.events e ON dlq.event_id = e.event_id
                WHERE dlq.status = 'pending'
                ORDER BY dlq.retry_count ASC, dlq.created_at ASC
                LIMIT $1
                """,
                limit,
            )
            return [dict(row) for row in rows]
    
    async def mark_resolved(
        self,
        dlq_id: UUID,
        resolution: str,  # retried, skipped, manual
    ) -> bool:
        """Mark DLQ item as resolved."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.dlq
                SET status = 'resolved', resolution = $2, resolved_at = NOW(), updated_at = NOW()
                WHERE dlq_id = $1
                """,
                dlq_id, resolution,
            )
            return "UPDATE 1" in result
    
    async def increment_retry(
        self,
        dlq_id: UUID,
        error_message: str,
    ) -> bool:
        """Increment retry count."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.dlq
                SET retry_count = retry_count + 1,
                    error_message = $2,
                    updated_at = NOW()
                WHERE dlq_id = $1
                """,
                dlq_id, error_message,
            )
            return "UPDATE 1" in result


__all__ = [
    "PostgresqlEventStreamRepository",
    "PostgresqlEventStoreRepository",
    "PostgresqlEventSnapshotRepository",
    "PostgresqlEventProjectionRepository",
    "PostgresqlEventHandlerRepository",
    "PostgresqlEventDlqRepository",
]
