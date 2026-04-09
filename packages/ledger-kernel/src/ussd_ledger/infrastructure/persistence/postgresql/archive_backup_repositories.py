"""PostgreSQL archive and backup repositories.

Implements archive and backup management tables:
- audit_archive, transaction_archive
- archive_config, archive_log
- backup_verification, replication_status
"""

import json
import logging
from datetime import datetime, timezone
from decimal import Decimal
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

import asyncpg

from ussd_ledger.domain.ports.repositories import PaginatedResult, Pagination

logger = logging.getLogger(__name__)


class PostgresqlAuditArchiveRepository:
    """Repository for audit_archive - Archived audit records."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "archive"
    
    async def archive_record(
        self,
        original_record_id: UUID,
        archive_batch_id: UUID,
        record_data: Dict[str, Any],
        archived_at: Optional[datetime] = None,
    ) -> UUID:
        """Archive audit record."""
        archive_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.audit_archive (
                    archive_id, original_record_id, archive_batch_id,
                    record_data, archived_at
                ) VALUES ($1, $2, $3, $4, COALESCE($5, NOW()))
                """,
                archive_id, original_record_id, archive_batch_id,
                json.dumps(record_data), archived_at,
            )
        
        return archive_id
    
    async def get_archived_record(
        self,
        original_record_id: UUID,
    ) -> Optional[Dict[str, Any]]:
        """Get archived record by original ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.audit_archive
                WHERE original_record_id = $1
                ORDER BY archived_at DESC
                LIMIT 1
                """,
                original_record_id,
            )
            return dict(row) if row else None
    
    async def search_archive(
        self,
        start_date: datetime,
        end_date: datetime,
        entity_type: Optional[str] = None,
        pagination: Optional[Pagination] = None,
    ) -> PaginatedResult:
        """Search archived records."""
        async with self.pool.acquire() as conn:
            where_clause = "WHERE archived_at >= $1 AND archived_at <= $2"
            params = [start_date, end_date]
            
            if entity_type:
                where_clause += f" AND record_data->>'entity_type' = ${len(params) + 1}"
                params.append(entity_type)
            
            count = await conn.fetchval(
                f"SELECT COUNT(*) FROM {self.schema}.audit_archive {where_clause}",
                *params,
            )
            
            limit = pagination.limit if pagination else 50
            offset = pagination.offset if pagination else 0
            
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.audit_archive
                {where_clause}
                ORDER BY archived_at DESC
                LIMIT ${len(params) + 1} OFFSET ${len(params) + 2}
                """,
                *params, limit, offset,
            )
            
            return PaginatedResult(
                items=[dict(row) for row in rows],
                total_count=count,
                next_cursor=None,
                previous_cursor=None,
            )


class PostgresqlTransactionArchiveRepository:
    """Repository for transaction_archive - Archived transactions."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "archive"
    
    async def archive_transaction(
        self,
        original_transaction_id: UUID,
        archive_batch_id: UUID,
        transaction_data: Dict[str, Any],
        compression_ratio: Optional[Decimal] = None,
    ) -> UUID:
        """Archive transaction."""
        archive_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.transaction_archive (
                    archive_id, original_transaction_id, archive_batch_id,
                    transaction_data, compression_ratio, archived_at
                ) VALUES ($1, $2, $3, $4, $5, NOW())
                """,
                archive_id, original_transaction_id, archive_batch_id,
                json.dumps(transaction_data), compression_ratio,
            )
        
        return archive_id
    
    async def get_archived_transaction(
        self,
        original_transaction_id: UUID,
    ) -> Optional[Dict[str, Any]]:
        """Get archived transaction."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.transaction_archive
                WHERE original_transaction_id = $1
                ORDER BY archived_at DESC
                LIMIT 1
                """,
                original_transaction_id,
            )
            return dict(row) if row else None
    
    async def get_archive_stats(self) -> Dict[str, Any]:
        """Get archive statistics."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT 
                    COUNT(*) as total_archived,
                    COUNT(*) FILTER (WHERE archived_at >= NOW() - INTERVAL '30 days') as last_30_days,
                    AVG(compression_ratio) as avg_compression,
                    MIN(archived_at) as oldest_archive,
                    MAX(archived_at) as newest_archive
                FROM {self.schema}.transaction_archive
                """
            )
            return dict(row) if row else {}


class PostgresqlArchiveConfigRepository:
    """Repository for archive_mgmt.archive_config - Archive configuration."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "archive_mgmt"
    
    async def create_config(
        self,
        table_name: str,
        retention_days: int,
        archive_after_days: int,
        archive_destination: str,  # s3, glacier, tape
        compression_enabled: bool = True,
        encryption_enabled: bool = True,
        schedule: str = "0 2 * * *",  # Daily at 2 AM
        is_active: bool = True,
    ) -> UUID:
        """Create archive configuration."""
        config_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.archive_config (
                    config_id, table_name, retention_days, archive_after_days,
                    archive_destination, compression_enabled, encryption_enabled,
                    schedule, is_active, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NOW())
                ON CONFLICT (table_name) DO UPDATE
                SET retention_days = EXCLUDED.retention_days,
                    archive_after_days = EXCLUDED.archive_after_days,
                    archive_destination = EXCLUDED.archive_destination,
                    updated_at = NOW()
                """,
                config_id, table_name, retention_days, archive_after_days,
                archive_destination, compression_enabled, encryption_enabled,
                schedule, is_active,
            )
        
        return config_id
    
    async def get_config(self, table_name: str) -> Optional[Dict[str, Any]]:
        """Get archive config for table."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.archive_config
                WHERE table_name = $1 AND is_active = true
                """,
                table_name,
            )
            return dict(row) if row else None
    
    async def list_configs(self) -> List[Dict[str, Any]]:
        """List all archive configurations."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.archive_config
                WHERE is_active = true
                ORDER BY table_name
                """
            )
            return [dict(row) for row in rows]
    
    async def get_tables_due_for_archive(self) -> List[Dict[str, Any]]:
        """Get tables that should be archived."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT ac.*, 
                       COALESCE(al.last_archive_date, '1970-01-01'::timestamp) as last_archived
                FROM {self.schema}.archive_config ac
                LEFT JOIN (
                    SELECT table_name, MAX(completed_at) as last_archive_date
                    FROM {self.schema}.archive_log
                    WHERE status = 'completed'
                    GROUP BY table_name
                ) al ON ac.table_name = al.table_name
                WHERE ac.is_active = true
                AND (
                    al.last_archive_date IS NULL
                    OR al.last_archive_date < NOW() - INTERVAL '1 day'
                )
                """
            )
            return [dict(row) for row in rows]


class PostgresqlArchiveLogRepository:
    """Repository for archive_mgmt.archive_log - Archive job tracking."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "archive_mgmt"
    
    async def start_job(
        self,
        table_name: str,
        archive_batch_id: UUID,
        started_by: Optional[UUID] = None,
    ) -> UUID:
        """Start archive job."""
        job_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.archive_log (
                    job_id, table_name, archive_batch_id, started_by,
                    status, started_at
                ) VALUES ($1, $2, $3, $4, 'running', NOW())
                """,
                job_id, table_name, archive_batch_id, started_by,
            )
        
        return job_id
    
    async def complete_job(
        self,
        job_id: UUID,
        records_archived: int,
        bytes_archived: int,
        status: str = "completed",
        error_message: Optional[str] = None,
    ) -> bool:
        """Complete archive job."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.archive_log
                SET status = $2, records_archived = $3, bytes_archived = $4,
                    error_message = $5, completed_at = NOW()
                WHERE job_id = $1
                """,
                job_id, status, records_archived, bytes_archived, error_message,
            )
            return "UPDATE 1" in result
    
    async def get_job_history(
        self,
        table_name: Optional[str] = None,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        """Get archive job history."""
        async with self.pool.acquire() as conn:
            query = f"SELECT * FROM {self.schema}.archive_log WHERE 1=1"
            params = []
            
            if table_name:
                query += f" AND table_name = ${len(params) + 1}"
                params.append(table_name)
            
            query += f" ORDER BY started_at DESC LIMIT ${len(params) + 1}"
            params.append(limit)
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]
    
    async def get_archive_summary(self, days: int = 30) -> Dict[str, Any]:
        """Get archive summary."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT 
                    COUNT(*) as total_jobs,
                    COUNT(*) FILTER (WHERE status = 'completed') as successful_jobs,
                    COUNT(*) FILTER (WHERE status = 'failed') as failed_jobs,
                    SUM(records_archived) as total_records,
                    SUM(bytes_archived) as total_bytes
                FROM {self.schema}.archive_log
                WHERE started_at >= NOW() - ($1 * INTERVAL '1 day')
                """,
                days,
            )
            return dict(row) if row else {}


class PostgresqlBackupVerificationRepository:
    """Repository for business_continuity.backup_verification - Backup integrity."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "business_continuity"
    
    async def record_backup(
        self,
        backup_type: str,  # full, incremental, differential
        backup_destination: str,
        backup_size_bytes: int,
        checksum: str,
        started_at: datetime,
        completed_at: datetime,
        databases: List[str],
    ) -> UUID:
        """Record backup completion."""
        backup_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.backup_verification (
                    backup_id, backup_type, backup_destination, backup_size_bytes,
                    checksum, started_at, completed_at, databases, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())
                """,
                backup_id, backup_type, backup_destination, backup_size_bytes,
                checksum, started_at, completed_at, databases,
            )
        
        return backup_id
    
    async def verify_backup(
        self,
        backup_id: UUID,
        verified_by: UUID,
        verification_result: str,  # passed, failed, partial
        verification_method: str,  # checksum, restore_test, logical_check
        details: Optional[Dict] = None,
    ) -> bool:
        """Record backup verification."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.backup_verification
                SET verified_by = $2, verification_result = $3,
                    verification_method = $4, verification_details = $5,
                    verified_at = NOW()
                WHERE backup_id = $1
                """,
                backup_id, verified_by, verification_result,
                verification_method, json.dumps(details) if details else None,
            )
            return "UPDATE 1" in result
    
    async def get_latest_backup(
        self,
        backup_type: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """Get latest backup."""
        async with self.pool.acquire() as conn:
            query = f"""
                SELECT * FROM {self.schema}.backup_verification
                WHERE 1=1
            """
            params = []
            
            if backup_type:
                query += f" AND backup_type = ${len(params) + 1}"
                params.append(backup_type)
            
            query += " ORDER BY completed_at DESC LIMIT 1"
            
            row = await conn.fetchrow(query, *params)
            return dict(row) if row else None
    
    async def get_backup_stats(self, days: int = 30) -> Dict[str, Any]:
        """Get backup statistics."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT 
                    COUNT(*) as total_backups,
                    COUNT(*) FILTER (WHERE verification_result = 'passed') as verified_backups,
                    COUNT(*) FILTER (WHERE verification_result = 'failed') as failed_verifications,
                    SUM(backup_size_bytes) as total_size,
                    AVG(backup_size_bytes) as avg_size,
                    AVG(EXTRACT(EPOCH FROM (completed_at - started_at))) as avg_duration_seconds
                FROM {self.schema}.backup_verification
                WHERE started_at >= NOW() - ($1 * INTERVAL '1 day')
                """,
                days,
            )
            return dict(row) if row else {}


class PostgresqlReplicationStatusRepository:
    """Repository for business_continuity.replication_status - Replication monitoring."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "business_continuity"
    
    async def record_status(
        self,
        source_node: str,
        target_node: str,
        replication_type: str,  # streaming, logical, synchronous
        replication_lag_bytes: int,
        replication_lag_seconds: int,
        last_replicated_at: datetime,
        status: str = "healthy",  # healthy, lagging, stopped, error
        error_message: Optional[str] = None,
    ) -> UUID:
        """Record replication status."""
        status_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.replication_status (
                    status_id, source_node, target_node, replication_type,
                    replication_lag_bytes, replication_lag_seconds,
                    last_replicated_at, status, error_message, recorded_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NOW())
                """,
                status_id, source_node, target_node, replication_type,
                replication_lag_bytes, replication_lag_seconds,
                last_replicated_at, status, error_message,
            )
        
        if status in ("lagging", "stopped", "error"):
            logger.warning(
                f"Replication issue: {source_node} -> {target_node}: {status}"
            )
        
        return status_id
    
    async def get_current_status(
        self,
        source_node: Optional[str] = None,
        target_node: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Get current replication status."""
        async with self.pool.acquire() as conn:
            query = f"""
                SELECT DISTINCT ON (source_node, target_node)
                    *
                FROM {self.schema}.replication_status
                WHERE 1=1
            """
            params = []
            
            if source_node:
                query += f" AND source_node = ${len(params) + 1}"
                params.append(source_node)
            
            if target_node:
                query += f" AND target_node = ${len(params) + 1}"
                params.append(target_node)
            
            query += " ORDER BY source_node, target_node, recorded_at DESC"
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]
    
    async def get_unhealthy_replication(self) -> List[Dict[str, Any]]:
        """Get unhealthy replication streams."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT DISTINCT ON (source_node, target_node)
                    *
                FROM {self.schema}.replication_status
                WHERE status != 'healthy'
                ORDER BY source_node, target_node, recorded_at DESC
                """
            )
            return [dict(row) for row in rows]
    
    async def get_replication_history(
        self,
        source_node: str,
        target_node: str,
        hours: int = 24,
    ) -> List[Dict[str, Any]]:
        """Get replication history for a stream."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.replication_status
                WHERE source_node = $1
                AND target_node = $2
                AND recorded_at >= NOW() - ($3 * INTERVAL '1 hour')
                ORDER BY recorded_at ASC
                """,
                source_node, target_node, hours,
            )
            return [dict(row) for row in rows]


__all__ = [
    "PostgresqlAuditArchiveRepository",
    "PostgresqlTransactionArchiveRepository",
    "PostgresqlArchiveConfigRepository",
    "PostgresqlArchiveLogRepository",
    "PostgresqlBackupVerificationRepository",
    "PostgresqlReplicationStatusRepository",
]
