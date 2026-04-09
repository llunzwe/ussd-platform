"""Batch job and control repositories for background processing.

Implements:
- Batch job management
- Control batch balancing
- Background job scheduling
- Job execution tracking
"""

import json
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

import asyncpg

from ussd_ledger.config import get_settings
from ussd_ledger.domain.ports.repositories import PaginatedResult, Pagination

logger = logging.getLogger(__name__)


class BatchJob:
    """Batch job entity."""
    
    def __init__(
        self,
        batch_id: UUID,
        batch_type: str,
        status: str,
        parameters: Dict[str, Any],
        total_items: int,
        processed_items: int,
        failed_items: int,
        progress_percent: int,
        result: Optional[Dict[str, Any]],
        error_message: Optional[str],
        scheduled_at: datetime,
        started_at: Optional[datetime],
        completed_at: Optional[datetime],
        created_by: Optional[str],
    ):
        self.batch_id = batch_id
        self.batch_type = batch_type
        self.status = status
        self.parameters = parameters
        self.total_items = total_items
        self.processed_items = processed_items
        self.failed_items = failed_items
        self.progress_percent = progress_percent
        self.result = result
        self.error_message = error_message
        self.scheduled_at = scheduled_at
        self.started_at = started_at
        self.completed_at = completed_at
        self.created_by = created_by


class ControlBatch:
    """Control batch for balancing."""
    
    def __init__(
        self,
        batch_id: UUID,
        batch_date: str,
        batch_type: str,
        status: str,
        total_debits: int,
        total_credits: int,
        total_count: int,
        hash_total: str,
        is_balanced: bool,
        created_at: datetime,
        closed_at: Optional[datetime],
    ):
        self.batch_id = batch_id
        self.batch_date = batch_date
        self.batch_type = batch_type
        self.status = status
        self.total_debits = total_debits
        self.total_credits = total_credits
        self.total_count = total_count
        self.hash_total = hash_total
        self.is_balanced = is_balanced
        self.created_at = created_at
        self.closed_at = closed_at


class PostgresqlBatchJobRepository:
    """Batch job repository for background processing.
    
    Manages:
    - Job creation and scheduling
    - Progress tracking
    - Result storage
    - Error handling
    """
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = get_settings().database.core_schema
    
    async def create_batch(
        self,
        batch_type: str,
        parameters: Dict[str, Any],
        created_by: Optional[str] = None,
        scheduled_at: Optional[datetime] = None,
    ) -> UUID:
        """Create batch job.
        
        Args:
            batch_type: Type of batch (settlement, reconciliation, report)
            parameters: Job parameters
            created_by: User creating the batch
            scheduled_at: When to execute (None for immediate)
            
        Returns:
            Batch ID
        """
        batch_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.batch_jobs (
                    batch_id, batch_type, status,
                    parameters, total_items, processed_items, failed_items,
                    progress_percent, scheduled_at, created_at, created_by
                ) VALUES ($1, $2, 'pending', $3, 0, 0, 0, 0, $4, NOW(), $5)
                """,
                batch_id,
                batch_type,
                json.dumps(parameters),
                scheduled_at or datetime.now(timezone.utc),
                created_by,
            )
        
        logger.info(f"Created {batch_type} batch: {batch_id}")
        return batch_id
    
    async def get_by_id(self, batch_id: UUID) -> Optional[BatchJob]:
        """Get batch job by ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.batch_jobs WHERE batch_id = $1",
                batch_id,
            )
            
            if not row:
                return None
            
            return self._row_to_job(row)
    
    async def start_batch(self, batch_id: UUID) -> None:
        """Mark batch as started."""
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                UPDATE {self.schema}.batch_jobs
                SET status = 'running', started_at = NOW()
                WHERE batch_id = $1 AND status = 'pending'
                """,
                batch_id,
            )
        
        logger.info(f"Started batch: {batch_id}")
    
    async def update_progress(
        self,
        batch_id: UUID,
        processed_items: int,
        failed_items: int,
        total_items: int,
    ) -> None:
        """Update batch progress."""
        progress = int((processed_items / total_items) * 100) if total_items > 0 else 0
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                UPDATE {self.schema}.batch_jobs
                SET processed_items = $2,
                    failed_items = $3,
                    total_items = $4,
                    progress_percent = $5
                WHERE batch_id = $1
                """,
                batch_id,
                processed_items,
                failed_items,
                total_items,
                progress,
            )
    
    async def complete_batch(
        self,
        batch_id: UUID,
        result: Dict[str, Any],
    ) -> None:
        """Mark batch as completed."""
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                UPDATE {self.schema}.batch_jobs
                SET status = 'completed',
                    progress_percent = 100,
                    result = $2,
                    completed_at = NOW()
                WHERE batch_id = $1
                """,
                batch_id,
                json.dumps(result),
            )
        
        logger.info(f"Completed batch: {batch_id}")
    
    async def fail_batch(
        self,
        batch_id: UUID,
        error_message: str,
    ) -> None:
        """Mark batch as failed."""
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                UPDATE {self.schema}.batch_jobs
                SET status = 'failed',
                    error_message = $2,
                    completed_at = NOW()
                WHERE batch_id = $1
                """,
                batch_id,
                error_message,
            )
        
        logger.error(f"Batch {batch_id} failed: {error_message}")
    
    async def cancel_batch(self, batch_id: UUID) -> None:
        """Cancel pending batch."""
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                UPDATE {self.schema}.batch_jobs
                SET status = 'cancelled', completed_at = NOW()
                WHERE batch_id = $1 AND status = 'pending'
                """,
                batch_id,
            )
    
    async def get_pending_jobs(
        self,
        batch_type: Optional[str] = None,
        limit: int = 10,
    ) -> List[BatchJob]:
        """Get pending jobs ready for execution."""
        async with self.pool.acquire() as conn:
            where_clause = "WHERE status = 'pending' AND scheduled_at <= NOW()"
            params = []
            
            if batch_type:
                where_clause += f" AND batch_type = ${len(params) + 1}"
                params.append(batch_type)
            
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.batch_jobs
                {where_clause}
                ORDER BY scheduled_at ASC
                LIMIT ${len(params) + 1}
                """,
                *params,
                limit,
            )
            
            return [self._row_to_job(row) for row in rows]
    
    async def list_jobs(
        self,
        status: Optional[str] = None,
        batch_type: Optional[str] = None,
        pagination: Optional[Pagination] = None,
    ) -> PaginatedResult:
        """List batch jobs."""
        async with self.pool.acquire() as conn:
            where_clause = "WHERE 1=1"
            params = []
            
            if status:
                where_clause += f" AND status = ${len(params) + 1}"
                params.append(status)
            
            if batch_type:
                where_clause += f" AND batch_type = ${len(params) + 1}"
                params.append(batch_type)
            
            count = await conn.fetchval(
                f"SELECT COUNT(*) FROM {self.schema}.batch_jobs {where_clause}",
                *params,
            )
            
            limit = pagination.limit if pagination else 50
            offset = pagination.offset if pagination else 0
            
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.batch_jobs
                {where_clause}
                ORDER BY created_at DESC
                LIMIT ${len(params) + 1} OFFSET ${len(params) + 2}
                """,
                *params,
                limit,
                offset,
            )
            
            items = [self._row_to_job(row) for row in rows]
            
            return PaginatedResult(
                items=items,
                total_count=count,
                next_cursor=None,
                previous_cursor=None,
            )
    
    def _row_to_job(self, row: asyncpg.Record) -> BatchJob:
        """Convert database row to BatchJob."""
        return BatchJob(
            batch_id=row["batch_id"],
            batch_type=row["batch_type"],
            status=row["status"],
            parameters=json.loads(row["parameters"]) if row.get("parameters") else {},
            total_items=row.get("total_items", 0),
            processed_items=row.get("processed_items", 0),
            failed_items=row.get("failed_items", 0),
            progress_percent=row.get("progress_percent", 0),
            result=json.loads(row["result"]) if row.get("result") else None,
            error_message=row.get("error_message"),
            scheduled_at=row["scheduled_at"],
            started_at=row.get("started_at"),
            completed_at=row.get("completed_at"),
            created_by=row.get("created_by"),
        )


class PostgresqlControlBatchRepository:
    """Control batch repository for financial balancing.
    
    Implements financial control batch processing:
    - Batch totals tracking
    - Hash totals for verification
    - Balancing checks
    """
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = get_settings().database.core_schema
    
    async def create_control_batch(
        self,
        batch_date: str,
        batch_type: str,
    ) -> UUID:
        """Create control batch."""
        batch_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.control_batches (
                    batch_id, batch_date, batch_type, status,
                    total_debits, total_credits, total_count,
                    hash_total, is_balanced, created_at
                ) VALUES ($1, $2, $3, 'open', 0, 0, 0, '', false, NOW())
                """,
                batch_id,
                batch_date,
                batch_type,
            )
        
        return batch_id
    
    async def add_to_batch(
        self,
        batch_id: UUID,
        amount: int,
        is_debit: bool,
        transaction_hash: str,
    ) -> None:
        """Add transaction to control batch."""
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                UPDATE {self.schema}.control_batches
                SET total_debits = total_debits + CASE WHEN $2 THEN $3 ELSE 0 END,
                    total_credits = total_credits + CASE WHEN NOT $2 THEN $3 ELSE 0 END,
                    total_count = total_count + 1,
                    hash_total = hash_total || $4
                WHERE batch_id = $1
                """,
                batch_id,
                is_debit,
                amount,
                transaction_hash,
            )
    
    async def close_batch(self, batch_id: UUID) -> ControlBatch:
        """Close and balance control batch."""
        async with self.pool.acquire() as conn:
            # Calculate if balanced
            await conn.execute(
                f"""
                UPDATE {self.schema}.control_batches
                SET status = 'closed',
                    is_balanced = (total_debits = total_credits),
                    closed_at = NOW()
                WHERE batch_id = $1
                """,
                batch_id,
            )
            
            # Return final batch
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.control_batches WHERE batch_id = $1",
                batch_id,
            )
            
            return self._row_to_control(row)
    
    async def get_batch(self, batch_id: UUID) -> Optional[ControlBatch]:
        """Get control batch."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.control_batches WHERE batch_id = $1",
                batch_id,
            )
            
            if not row:
                return None
            
            return self._row_to_control(row)
    
    def _row_to_control(self, row: asyncpg.Record) -> ControlBatch:
        """Convert database row to ControlBatch."""
        return ControlBatch(
            batch_id=row["batch_id"],
            batch_date=row["batch_date"],
            batch_type=row["batch_type"],
            status=row["status"],
            total_debits=row.get("total_debits", 0),
            total_credits=row.get("total_credits", 0),
            total_count=row.get("total_count", 0),
            hash_total=row.get("hash_total", ""),
            is_balanced=row.get("is_balanced", False),
            created_at=row["created_at"],
            closed_at=row.get("closed_at"),
        )
