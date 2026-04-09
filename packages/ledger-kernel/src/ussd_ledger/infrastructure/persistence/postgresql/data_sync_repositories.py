"""PostgreSQL data synchronization repositories.

Implements data sync tables:
- sync.sync_jobs, sync.sync_logs, sync.conflict_resolution
- replication.publications, replication.subscriptions
- migration.schema_versions, migration.change_log
"""

import json
import logging
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

import asyncpg

from ussd_ledger.domain.ports.repositories import PaginatedResult, Pagination

logger = logging.getLogger(__name__)


class PostgresqlSyncJobRepository:
    """Repository for sync.sync_jobs - Data synchronization jobs."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "sync"
    
    async def create_job(
        self,
        job_name: str,
        source_endpoint: str,
        target_endpoint: str,
        sync_type: str,  # full, incremental, streaming
        tables_to_sync: List[str],
        created_by: UUID,
        schedule: Optional[str] = None,
        conflict_resolution: str = "source_wins",  # source_wins, target_wins, manual
    ) -> UUID:
        """Create sync job."""
        job_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.sync_jobs (
                    job_id, job_name, source_endpoint, target_endpoint,
                    sync_type, tables_to_sync, schedule, conflict_resolution,
                    status, created_by, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'idle', $9, NOW())
                ON CONFLICT (job_name) DO UPDATE
                SET source_endpoint = EXCLUDED.source_endpoint,
                    target_endpoint = EXCLUDED.target_endpoint,
                    tables_to_sync = EXCLUDED.tables_to_sync,
                    updated_at = NOW()
                """,
                job_id, job_name, source_endpoint, target_endpoint,
                sync_type, tables_to_sync, created_by, schedule, conflict_resolution,
            )
        
        return job_id
    
    async def get_job(self, job_id: UUID) -> Optional[Dict[str, Any]]:
        """Get sync job."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.sync_jobs WHERE job_id = $1",
                job_id,
            )
            return dict(row) if row else None
    
    async def update_status(
        self,
        job_id: UUID,
        status: str,  # idle, running, paused, failed, completed
    ) -> bool:
        """Update job status."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.sync_jobs
                SET status = $2, updated_at = NOW()
                WHERE job_id = $1
                """,
                job_id, status,
            )
            return "UPDATE 1" in result
    
    async def list_jobs(
        self,
        status: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """List sync jobs."""
        async with self.pool.acquire() as conn:
            if status:
                rows = await conn.fetch(
                    f"SELECT * FROM {self.schema}.sync_jobs WHERE status = $1 ORDER BY created_at DESC",
                    status,
                )
            else:
                rows = await conn.fetch(f"SELECT * FROM {self.schema}.sync_jobs ORDER BY created_at DESC")
            
            return [dict(row) for row in rows]
    
    async def record_execution(
        self,
        job_id: UUID,
        started_at: datetime,
        completed_at: Optional[datetime] = None,
        status: str = "running",
        records_processed: int = 0,
        records_inserted: int = 0,
        records_updated: int = 0,
        records_failed: int = 0,
        error_message: Optional[str] = None,
    ) -> UUID:
        """Record sync execution."""
        execution_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.sync_executions (
                    execution_id, job_id, started_at, completed_at, status,
                    records_processed, records_inserted, records_updated,
                    records_failed, error_message, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NOW())
                """,
                execution_id, job_id, started_at, completed_at, status,
                records_processed, records_inserted, records_updated,
                records_failed, error_message,
            )
            
            # Update job last run info
            await conn.execute(
                f"""
                UPDATE {self.schema}.sync_jobs
                SET last_run_at = $2,
                    last_run_status = $3,
                    updated_at = NOW()
                WHERE job_id = $1
                """,
                job_id, completed_at or started_at, status,
            )
        
        return execution_id


class PostgresqlSyncLogRepository:
    """Repository for sync.sync_logs - Detailed sync logging."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "sync"
    
    async def log_record_sync(
        self,
        execution_id: UUID,
        table_name: str,
        record_id: str,
        operation: str,  # insert, update, delete
        source_data: Optional[Dict[str, Any]] = None,
        target_data: Optional[Dict[str, Any]] = None,
        status: str = "success",  # success, conflict, failed
        error_message: Optional[str] = None,
    ) -> UUID:
        """Log individual record sync."""
        log_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.sync_logs (
                    log_id, execution_id, table_name, record_id, operation,
                    source_data, target_data, status, error_message, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NOW())
                """,
                log_id, execution_id, table_name, record_id, operation,
                json.dumps(source_data) if source_data else None,
                json.dumps(target_data) if target_data else None,
                status, error_message,
            )
        
        return log_id
    
    async def get_sync_errors(
        self,
        execution_id: UUID,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """Get sync errors for execution."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.sync_logs
                WHERE execution_id = $1
                AND status IN ('failed', 'conflict')
                ORDER BY created_at DESC
                LIMIT $2
                """,
                execution_id, limit,
            )
            return [dict(row) for row in rows]
    
    async def get_sync_stats(self, execution_id: UUID) -> Dict[str, Any]:
        """Get sync statistics."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT 
                    COUNT(*) as total_records,
                    COUNT(*) FILTER (WHERE operation = 'insert') as inserts,
                    COUNT(*) FILTER (WHERE operation = 'update') as updates,
                    COUNT(*) FILTER (WHERE operation = 'delete') as deletes,
                    COUNT(*) FILTER (WHERE status = 'success') as successful,
                    COUNT(*) FILTER (WHERE status = 'conflict') as conflicts,
                    COUNT(*) FILTER (WHERE status = 'failed') as failures
                FROM {self.schema}.sync_logs
                WHERE execution_id = $1
                """,
                execution_id,
            )
            return dict(row) if row else {}


class PostgresqlConflictResolutionRepository:
    """Repository for sync.conflict_resolution - Conflict management."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "sync"
    
    async def create_conflict(
        self,
        execution_id: UUID,
        table_name: str,
        record_id: str,
        source_data: Dict[str, Any],
        target_data: Dict[str, Any],
        conflict_type: str,  # update_conflict, delete_conflict, insert_conflict
    ) -> UUID:
        """Create conflict record."""
        conflict_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.conflict_resolution (
                    conflict_id, execution_id, table_name, record_id,
                    source_data, target_data, conflict_type, status, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, 'pending', NOW())
                """,
                conflict_id, execution_id, table_name, record_id,
                json.dumps(source_data), json.dumps(target_data), conflict_type,
            )
        
        return conflict_id
    
    async def resolve_conflict(
        self,
        conflict_id: UUID,
        resolution: str,  # source_wins, target_wins, merge, skip
        resolved_by: UUID,
        resolution_notes: Optional[str] = None,
        merged_data: Optional[Dict[str, Any]] = None,
    ) -> bool:
        """Resolve conflict."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.conflict_resolution
                SET resolution = $2,
                    resolved_by = $3,
                    resolution_notes = $4,
                    merged_data = $5,
                    status = 'resolved',
                    resolved_at = NOW(),
                    updated_at = NOW()
                WHERE conflict_id = $1
                """,
                conflict_id, resolution, resolved_by,
                resolution_notes,
                json.dumps(merged_data) if merged_data else None,
            )
            return "UPDATE 1" in result
    
    async def get_pending_conflicts(
        self,
        execution_id: Optional[UUID] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """Get pending conflicts."""
        async with self.pool.acquire() as conn:
            if execution_id:
                rows = await conn.fetch(
                    f"""
                    SELECT cr.*, u.full_name as resolver_name
                    FROM {self.schema}.conflict_resolution cr
                    LEFT JOIN {self.schema}.users u ON cr.resolved_by = u.user_id
                    WHERE cr.execution_id = $1
                    AND cr.status = 'pending'
                    ORDER BY cr.created_at
                    LIMIT $2
                    """,
                    execution_id, limit,
                )
            else:
                rows = await conn.fetch(
                    f"""
                    SELECT cr.*, u.full_name as resolver_name
                    FROM {self.schema}.conflict_resolution cr
                    LEFT JOIN {self.schema}.users u ON cr.resolved_by = u.user_id
                    WHERE cr.status = 'pending'
                    ORDER BY cr.created_at
                    LIMIT $1
                    """,
                    limit,
                )
            
            return [dict(row) for row in rows]


class PostgresqlReplicationPublicationRepository:
    """Repository for replication.publications - Logical replication."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "replication"
    
    async def create_publication(
        self,
        publication_name: str,
        tables: List[str],
        created_by: UUID,
        operations: List[str] = None,  # insert, update, delete, truncate
    ) -> UUID:
        """Create publication."""
        publication_id = uuid4()
        ops = operations or ["insert", "update", "delete"]
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.publications (
                    publication_id, publication_name, tables, operations,
                    status, created_by, created_at
                ) VALUES ($1, $2, $3, $4, 'active', $5, NOW())
                ON CONFLICT (publication_name) DO UPDATE
                SET tables = EXCLUDED.tables,
                    operations = EXCLUDED.operations,
                    updated_at = NOW()
                """,
                publication_id, publication_name, tables, created_by, ops,
            )
        
        return publication_id
    
    async def get_publication(self, publication_id: UUID) -> Optional[Dict[str, Any]]:
        """Get publication."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.publications WHERE publication_id = $1",
                publication_id,
            )
            return dict(row) if row else None
    
    async def add_table(
        self,
        publication_id: UUID,
        table_name: str,
    ) -> bool:
        """Add table to publication."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.publications
                SET tables = array_append(tables, $2),
                    updated_at = NOW()
                WHERE publication_id = $1
                AND NOT $2 = ANY(tables)
                """,
                publication_id, table_name,
            )
            return "UPDATE 1" in result
    
    async def remove_table(
        self,
        publication_id: UUID,
        table_name: str,
    ) -> bool:
        """Remove table from publication."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.publications
                SET tables = array_remove(tables, $2),
                    updated_at = NOW()
                WHERE publication_id = $1
                """,
                publication_id, table_name,
            )
            return "UPDATE 1" in result


class PostgresqlReplicationSubscriptionRepository:
    """Repository for replication.subscriptions - Logical replication subscriptions."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "replication"
    
    async def create_subscription(
        self,
        subscription_name: str,
        publication_name: str,
        source_connection: str,
        created_by: UUID,
        target_schema: str = "public",
    ) -> UUID:
        """Create subscription."""
        subscription_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.subscriptions (
                    subscription_id, subscription_name, publication_name,
                    source_connection, target_schema, status, created_by, created_at
                ) VALUES ($1, $2, $3, $4, $5, 'initializing', $6, NOW())
                ON CONFLICT (subscription_name) DO UPDATE
                SET publication_name = EXCLUDED.publication_name,
                    source_connection = EXCLUDED.source_connection,
                    updated_at = NOW()
                """,
                subscription_id, subscription_name, publication_name,
                source_connection, created_by, target_schema,
            )
        
        return subscription_id
    
    async def get_subscription(self, subscription_id: UUID) -> Optional[Dict[str, Any]]:
        """Get subscription."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.subscriptions WHERE subscription_id = $1",
                subscription_id,
            )
            return dict(row) if row else None
    
    async def update_status(
        self,
        subscription_id: UUID,
        status: str,  # initializing, replicating, paused, error
        last_error: Optional[str] = None,
    ) -> bool:
        """Update subscription status."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.subscriptions
                SET status = $2,
                    last_error = $3,
                    updated_at = NOW()
                WHERE subscription_id = $1
                """,
                subscription_id, status, last_error,
            )
            return "UPDATE 1" in result
    
    async def record_lag(
        self,
        subscription_id: UUID,
        lag_bytes: int,
        lag_seconds: int,
    ) -> bool:
        """Record replication lag."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.subscriptions
                SET lag_bytes = $2,
                    lag_seconds = $3,
                    last_sync_at = NOW(),
                    updated_at = NOW()
                WHERE subscription_id = $1
                """,
                subscription_id, lag_bytes, lag_seconds,
            )
            return "UPDATE 1" in result
    
    async def get_lagging_subscriptions(
        self,
        max_lag_seconds: int = 300,
    ) -> List[Dict[str, Any]]:
        """Get subscriptions with high lag."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.subscriptions
                WHERE status = 'replicating'
                AND lag_seconds > $1
                ORDER BY lag_seconds DESC
                """,
                max_lag_seconds,
            )
            return [dict(row) for row in rows]


class PostgresqlSchemaVersionRepository:
    """Repository for migration.schema_versions - Schema migration tracking."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "migration"
    
    async def record_migration(
        self,
        version: str,
        description: str,
        migration_type: str,  # schema, data, index, function
        script_content: str,
        checksum: str,
        applied_by: UUID,
    ) -> UUID:
        """Record schema migration."""
        migration_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.schema_versions (
                    migration_id, version, description, migration_type,
                    script_content, checksum, applied_by, applied_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
                ON CONFLICT (version) DO NOTHING
                """,
                migration_id, version, description, migration_type,
                script_content, checksum, applied_by,
            )
        
        return migration_id
    
    async def get_current_version(self) -> Optional[str]:
        """Get current schema version."""
        async with self.pool.acquire() as conn:
            return await conn.fetchval(
                f"""
                SELECT version FROM {self.schema}.schema_versions
                WHERE success = true
                ORDER BY applied_at DESC
                LIMIT 1
                """
            )
    
    async def get_version_history(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Get version history."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT sv.*, u.full_name as applied_by_name
                FROM {self.schema}.schema_versions sv
                JOIN {self.schema}.users u ON sv.applied_by = u.user_id
                ORDER BY sv.applied_at DESC
                LIMIT $1
                """,
                limit,
            )
            return [dict(row) for row in rows]
    
    async def record_rollback(
        self,
        version: str,
        rollback_script: str,
        rolled_back_by: UUID,
        reason: str,
    ) -> bool:
        """Record migration rollback."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.schema_versions
                SET rolled_back = true,
                    rolled_back_at = NOW(),
                    rolled_back_by = $2,
                    rollback_reason = $3,
                    rollback_script = $4
                WHERE version = $1
                """,
                version, rolled_back_by, reason, rollback_script,
            )
            return "UPDATE 1" in result


class PostgresqlMigrationChangeLogRepository:
    """Repository for migration.change_log - Detailed migration logging."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "migration"
    
    async def log_change(
        self,
        migration_id: UUID,
        change_type: str,  # create_table, alter_table, create_index, etc.
        object_type: str,  # table, index, function, trigger
        object_name: str,
        change_details: Dict[str, Any],
    ) -> UUID:
        """Log migration change."""
        change_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.change_log (
                    change_id, migration_id, change_type, object_type,
                    object_name, change_details, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, NOW())
                """,
                change_id, migration_id, change_type, object_name,
                json.dumps(change_details),
            )
        
        return change_id
    
    async def get_changes_for_migration(
        self,
        migration_id: UUID,
    ) -> List[Dict[str, Any]]:
        """Get changes for migration."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"SELECT * FROM {self.schema}.change_log WHERE migration_id = $1 ORDER BY created_at",
                migration_id,
            )
            return [dict(row) for row in rows]


__all__ = [
    "PostgresqlSyncJobRepository",
    "PostgresqlSyncLogRepository",
    "PostgresqlConflictResolutionRepository",
    "PostgresqlReplicationPublicationRepository",
    "PostgresqlReplicationSubscriptionRepository",
    "PostgresqlSchemaVersionRepository",
    "PostgresqlMigrationChangeLogRepository",
]
