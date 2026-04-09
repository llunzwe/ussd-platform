"""PostgreSQL core operations repositories.

Implements remaining CORE schema operations tables:
- transaction_operations, transaction_sagas
- reconciliation_items, settlement_instructions
- verification_jobs, verification_results
- maintenance_jobs, entity_sequences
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


class PostgresqlTransactionOperationRepository:
    """Repository for transaction_operations - Transaction step tracking."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def create_operation(
        self,
        transaction_id: UUID,
        operation_type: str,  # debit, credit, hold, release
        account_id: UUID,
        amount: Decimal,
        currency_code: str,
        operation_sequence: int,
        status: str = "pending",
    ) -> UUID:
        """Create transaction operation."""
        operation_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.transaction_operations (
                    operation_id, transaction_id, operation_type, account_id,
                    amount, currency_code, operation_sequence, status, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())
                """,
                operation_id, transaction_id, operation_type, account_id,
                amount, currency_code, operation_sequence, status,
            )
        
        return operation_id
    
    async def get_operation(self, operation_id: UUID) -> Optional[Dict[str, Any]]:
        """Get operation by ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.transaction_operations WHERE operation_id = $1",
                operation_id,
            )
            return dict(row) if row else None
    
    async def update_status(
        self,
        operation_id: UUID,
        status: str,  # pending, completed, failed, reversed
        error_message: Optional[str] = None,
    ) -> bool:
        """Update operation status."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.transaction_operations
                SET status = $2, error_message = $3, updated_at = NOW()
                WHERE operation_id = $1
                """,
                operation_id, status, error_message,
            )
            return "UPDATE 1" in result
    
    async def get_transaction_operations(
        self,
        transaction_id: UUID,
    ) -> List[Dict[str, Any]]:
        """Get all operations for transaction."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.transaction_operations
                WHERE transaction_id = $1
                ORDER BY operation_sequence ASC
                """,
                transaction_id,
            )
            return [dict(row) for row in rows]
    
    async def get_failed_operations(
        self,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        """Get failed operations for retry."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.transaction_operations
                WHERE status = 'failed'
                ORDER BY created_at ASC
                LIMIT $1
                """,
                limit,
            )
            return [dict(row) for row in rows]


class PostgresqlReconciliationItemRepository:
    """Repository for reconciliation_items - Transaction matching."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def create_item(
        self,
        reconciliation_run_id: UUID,
        source_system: str,
        source_reference: str,
        transaction_date: datetime,
        amount: Decimal,
        currency_code: str,
        status: str = "unmatched",
    ) -> UUID:
        """Create reconciliation item."""
        item_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.reconciliation_items (
                    item_id, reconciliation_run_id, source_system,
                    source_reference, transaction_date, amount,
                    currency_code, status, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())
                """,
                item_id, reconciliation_run_id, source_system,
                source_reference, transaction_date, amount,
                currency_code, status,
            )
        
        return item_id
    
    async def match_item(
        self,
        item_id: UUID,
        matched_transaction_id: UUID,
        matched_by: UUID,
    ) -> bool:
        """Mark item as matched."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.reconciliation_items
                SET status = 'matched',
                    matched_transaction_id = $2,
                    matched_by = $3,
                    matched_at = NOW(),
                    updated_at = NOW()
                WHERE item_id = $1
                """,
                item_id, matched_transaction_id, matched_by,
            )
            return "UPDATE 1" in result
    
    async def get_unmatched_items(
        self,
        reconciliation_run_id: Optional[UUID] = None,
        source_system: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Get unmatched items."""
        async with self.pool.acquire() as conn:
            query = f"SELECT * FROM {self.schema}.reconciliation_items WHERE status = 'unmatched'"
            params = []
            
            if reconciliation_run_id:
                query += f" AND reconciliation_run_id = ${len(params) + 1}"
                params.append(reconciliation_run_id)
            
            if source_system:
                query += f" AND source_system = ${len(params) + 1}"
                params.append(source_system)
            
            query += " ORDER BY transaction_date ASC"
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]
    
    async def get_reconciliation_summary(
        self,
        reconciliation_run_id: UUID,
    ) -> Dict[str, Any]:
        """Get reconciliation summary."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT 
                    COUNT(*) as total_items,
                    COUNT(*) FILTER (WHERE status = 'matched') as matched,
                    COUNT(*) FILTER (WHERE status = 'unmatched') as unmatched,
                    COUNT(*) FILTER (WHERE status = 'exception') as exceptions,
                    SUM(amount) as total_amount,
                    SUM(amount) FILTER (WHERE status = 'unmatched') as unmatched_amount
                FROM {self.schema}.reconciliation_items
                WHERE reconciliation_run_id = $1
                """,
                reconciliation_run_id,
            )
            return dict(row) if row else {}


class PostgresqlSettlementInstructionRepository:
    """Repository for settlement_instructions - Payment settlement."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def create_instruction(
        self,
        transaction_id: UUID,
        settlement_type: str,  # rtgs, ach, swift, internal
        beneficiary_bank_code: str,
        beneficiary_account: str,
        beneficiary_name: str,
        amount: Decimal,
        currency_code: str,
        value_date: datetime,
        reference: str,
        priority: str = "normal",  # normal, urgent, priority
    ) -> UUID:
        """Create settlement instruction."""
        instruction_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.settlement_instructions (
                    instruction_id, transaction_id, settlement_type,
                    beneficiary_bank_code, beneficiary_account, beneficiary_name,
                    amount, currency_code, value_date, reference,
                    priority, status, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 'pending', NOW())
                """,
                instruction_id, transaction_id, settlement_type,
                beneficiary_bank_code, beneficiary_account, beneficiary_name,
                amount, currency_code, value_date, reference, priority,
            )
        
        return instruction_id
    
    async def get_instruction(self, instruction_id: UUID) -> Optional[Dict[str, Any]]:
        """Get settlement instruction."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.settlement_instructions WHERE instruction_id = $1",
                instruction_id,
            )
            return dict(row) if row else None
    
    async def update_status(
        self,
        instruction_id: UUID,
        status: str,  # pending, queued, sent, acknowledged, settled, rejected
        settlement_reference: Optional[str] = None,
        settled_at: Optional[datetime] = None,
    ) -> bool:
        """Update settlement status."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.settlement_instructions
                SET status = $2, settlement_reference = $3, settled_at = $4,
                    updated_at = NOW()
                WHERE instruction_id = $1
                """,
                instruction_id, status, settlement_reference, settled_at,
            )
            return "UPDATE 1" in result
    
    async def get_pending_settlements(
        self,
        value_date: Optional[datetime] = None,
    ) -> List[Dict[str, Any]]:
        """Get pending settlements."""
        async with self.pool.acquire() as conn:
            query = f"""
                SELECT * FROM {self.schema}.settlement_instructions
                WHERE status IN ('pending', 'queued')
            """
            params = []
            
            if value_date:
                query += f" AND value_date <= ${len(params) + 1}"
                params.append(value_date)
            
            query += " ORDER BY priority DESC, value_date ASC"
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]
    
    async def get_settlement_summary(
        self,
        settlement_date: datetime,
    ) -> Dict[str, Any]:
        """Get daily settlement summary."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT 
                    COUNT(*) as total_instructions,
                    COUNT(*) FILTER (WHERE status = 'settled') as settled,
                    COUNT(*) FILTER (WHERE status = 'pending') as pending,
                    SUM(amount) as total_amount,
                    SUM(amount) FILTER (WHERE status = 'settled') as settled_amount
                FROM {self.schema}.settlement_instructions
                WHERE DATE(value_date) = DATE($1)
                """,
                settlement_date,
            )
            return dict(row) if row else {}


class PostgresqlVerificationJobRepository:
    """Repository for verification_jobs - Data verification tasks."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def create_job(
        self,
        job_type: str,  # balance_verification, data_integrity, reconciliation
        entity_type: str,  # account, transaction, batch
        entity_id: Optional[UUID] = None,
        parameters: Optional[Dict] = None,
        scheduled_for: Optional[datetime] = None,
    ) -> UUID:
        """Create verification job."""
        job_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.verification_jobs (
                    job_id, job_type, entity_type, entity_id,
                    parameters, status, scheduled_for, created_at
                ) VALUES ($1, $2, $3, $4, $5, 'scheduled', $6, NOW())
                """,
                job_id, job_type, entity_type, entity_id,
                json.dumps(parameters) if parameters else None, scheduled_for,
            )
        
        return job_id
    
    async def get_job(self, job_id: UUID) -> Optional[Dict[str, Any]]:
        """Get verification job."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.verification_jobs WHERE job_id = $1",
                job_id,
            )
            return dict(row) if row else None
    
    async def start_job(self, job_id: UUID, started_by: Optional[UUID] = None) -> bool:
        """Mark job as started."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.verification_jobs
                SET status = 'running', started_at = NOW(), started_by = $2,
                    updated_at = NOW()
                WHERE job_id = $1 AND status = 'scheduled'
                """,
                job_id, started_by,
            )
            return "UPDATE 1" in result
    
    async def complete_job(
        self,
        job_id: UUID,
        result: str,  # passed, failed, partial
        result_details: Optional[Dict] = None,
    ) -> bool:
        """Mark job as completed."""
        async with self.pool.acquire() as conn:
            result_exec = await conn.execute(
                f"""
                UPDATE {self.schema}.verification_jobs
                SET status = 'completed', result = $2, result_details = $3,
                    completed_at = NOW(), updated_at = NOW()
                WHERE job_id = $1
                """,
                job_id, result, json.dumps(result_details) if result_details else None,
            )
            return "UPDATE 1" in result_exec
    
    async def get_scheduled_jobs(
        self,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        """Get scheduled jobs ready to run."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.verification_jobs
                WHERE status = 'scheduled'
                AND (scheduled_for IS NULL OR scheduled_for <= NOW())
                ORDER BY scheduled_for ASC NULLS LAST
                LIMIT $1
                """,
                limit,
            )
            return [dict(row) for row in rows]
    
    async def record_result(
        self,
        job_id: UUID,
        check_name: str,
        check_status: str,  # passed, failed, warning
        check_details: Optional[Dict] = None,
    ) -> UUID:
        """Record verification result detail."""
        result_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.verification_results (
                    result_id, job_id, check_name, check_status,
                    check_details, created_at
                ) VALUES ($1, $2, $3, $4, $5, NOW())
                """,
                result_id, job_id, check_name, check_status,
                json.dumps(check_details) if check_details else None,
            )
        
        return result_id


class PostgresqlMaintenanceJobRepository:
    """Repository for maintenance_jobs - Scheduled maintenance tasks."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def create_job(
        self,
        job_name: str,
        job_type: str,  # index_rebuild, data_archival, statistics_update
        schedule: str,  # cron expression
        target_table: Optional[str] = None,
        parameters: Optional[Dict] = None,
    ) -> UUID:
        """Create maintenance job."""
        job_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.maintenance_jobs (
                    job_id, job_name, job_type, target_table,
                    schedule, parameters, is_active, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, true, NOW())
                """,
                job_id, job_name, job_type, target_table,
                schedule, json.dumps(parameters) if parameters else None,
            )
        
        return job_id
    
    async def get_job(self, job_id: UUID) -> Optional[Dict[str, Any]]:
        """Get maintenance job."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.maintenance_jobs WHERE job_id = $1",
                job_id,
            )
            return dict(row) if row else None
    
    async def record_execution(
        self,
        job_id: UUID,
        started_at: datetime,
        completed_at: Optional[datetime] = None,
        status: str = "running",
        records_processed: Optional[int] = None,
        error_message: Optional[str] = None,
    ) -> UUID:
        """Record job execution."""
        execution_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.maintenance_job_history (
                    execution_id, job_id, started_at, completed_at,
                    status, records_processed, error_message
                ) VALUES ($1, $2, $3, $4, $5, $6, $7)
                """,
                execution_id, job_id, started_at, completed_at,
                status, records_processed, error_message,
            )
        
        return execution_id
    
    async def get_due_jobs(self) -> List[Dict[str, Any]]:
        """Get jobs due for execution."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT mj.*, 
                       COALESCE(
                           (SELECT MAX(started_at) FROM {self.schema}.maintenance_job_history WHERE job_id = mj.job_id),
                           '1970-01-01'::timestamp
                       ) as last_run
                FROM {self.schema}.maintenance_jobs mj
                WHERE mj.is_active = true
                AND (
                    SELECT COUNT(*) FROM {self.schema}.maintenance_job_history
                    WHERE job_id = mj.job_id
                    AND status = 'running'
                ) = 0
                """
            )
            # Filter based on cron schedule would happen in application layer
            return [dict(row) for row in rows]


class PostgresqlEntitySequenceRepository:
    """Repository for entity_sequences - Custom sequence management."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def create_sequence(
        self,
        sequence_name: str,
        entity_type: str,
        prefix: str = "",
        suffix: str = "",
        start_value: int = 1,
        increment: int = 1,
        padding: int = 0,
    ) -> UUID:
        """Create custom sequence."""
        sequence_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.entity_sequences (
                    sequence_id, sequence_name, entity_type,
                    prefix, suffix, current_value, increment,
                    padding, is_active, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, true, NOW())
                ON CONFLICT (sequence_name) DO UPDATE
                SET prefix = EXCLUDED.prefix,
                    suffix = EXCLUDED.suffix,
                    updated_at = NOW()
                """,
                sequence_id, sequence_name, entity_type,
                prefix, suffix, start_value - increment, increment, padding,
            )
        
        return sequence_id
    
    async def get_next_value(self, sequence_name: str) -> str:
        """Get next sequence value."""
        async with self.pool.acquire() as conn:
            async with conn.transaction():
                # Lock and increment
                row = await conn.fetchrow(
                    f"""
                    SELECT * FROM {self.schema}.entity_sequences
                    WHERE sequence_name = $1 AND is_active = true
                    FOR UPDATE
                    """,
                    sequence_name,
                )
                
                if not row:
                    raise ValueError(f"Sequence not found: {sequence_name}")
                
                new_value = row["current_value"] + row["increment"]
                
                await conn.execute(
                    f"""
                    UPDATE {self.schema}.entity_sequences
                    SET current_value = $2, last_used_at = NOW()
                    WHERE sequence_id = $1
                    """,
                    row["sequence_id"], new_value,
                )
                
                # Format with padding
                value_str = str(new_value).zfill(row["padding"])
                return f"{row['prefix']}{value_str}{row['suffix']}"
    
    async def peek_next_value(self, sequence_name: str) -> str:
        """Peek next value without incrementing."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.entity_sequences
                WHERE sequence_name = $1 AND is_active = true
                """,
                sequence_name,
            )
            
            if not row:
                raise ValueError(f"Sequence not found: {sequence_name}")
            
            next_value = row["current_value"] + row["increment"]
            value_str = str(next_value).zfill(row["padding"])
            return f"{row['prefix']}{value_str}{row['suffix']}"
    
    async def reset_sequence(
        self,
        sequence_name: str,
        new_value: int,
    ) -> bool:
        """Reset sequence to specific value."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.entity_sequences
                SET current_value = $2, updated_at = NOW()
                WHERE sequence_name = $1
                """,
                sequence_name, new_value,
            )
            return "UPDATE 1" in result


__all__ = [
    "PostgresqlTransactionOperationRepository",
    "PostgresqlReconciliationItemRepository",
    "PostgresqlSettlementInstructionRepository",
    "PostgresqlVerificationJobRepository",
    "PostgresqlMaintenanceJobRepository",
    "PostgresqlEntitySequenceRepository",
]
