"""Settlement, reconciliation, and financial control repositories.

Implements end-of-day processing, settlement workflows, and reconciliation
for enterprise-grade financial operations.
"""

import json
import logging
from datetime import datetime, timezone
from decimal import Decimal
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

import asyncpg

from ussd_ledger.config import get_settings
from ussd_ledger.domain.ports.repositories import PaginatedResult, Pagination

logger = logging.getLogger(__name__)


class SettlementInstruction:
    """Settlement instruction entity."""
    
    def __init__(
        self,
        instruction_id: UUID,
        batch_id: UUID,
        instruction_type: str,
        status: str,
        source_account_id: UUID,
        destination_account_id: UUID,
        amount: Decimal,
        currency_code: str,
        settlement_date: str,
        reference: str,
        metadata: Optional[Dict[str, Any]] = None,
        created_at: Optional[datetime] = None,
        executed_at: Optional[datetime] = None,
        settlement_reference: Optional[str] = None,
    ):
        self.instruction_id = instruction_id
        self.batch_id = batch_id
        self.instruction_type = instruction_type
        self.status = status
        self.source_account_id = source_account_id
        self.destination_account_id = destination_account_id
        self.amount = amount
        self.currency_code = currency_code
        self.settlement_date = settlement_date
        self.reference = reference
        self.metadata = metadata or {}
        self.created_at = created_at or datetime.now(timezone.utc)
        self.executed_at = executed_at
        self.settlement_reference = settlement_reference


class ReconciliationRun:
    """Reconciliation run entity."""
    
    def __init__(
        self,
        run_id: UUID,
        run_type: str,
        status: str,
        period_start: datetime,
        period_end: datetime,
        started_at: datetime,
        completed_at: Optional[datetime] = None,
        total_accounts: int = 0,
        matched_accounts: int = 0,
        discrepancy_count: int = 0,
        parameters: Optional[Dict[str, Any]] = None,
    ):
        self.run_id = run_id
        self.run_type = run_type
        self.status = status
        self.period_start = period_start
        self.period_end = period_end
        self.started_at = started_at
        self.completed_at = completed_at
        self.total_accounts = total_accounts
        self.matched_accounts = matched_accounts
        self.discrepancy_count = discrepancy_count
        self.parameters = parameters or {}


class ReconciliationItem:
    """Reconciliation discrepancy item."""
    
    def __init__(
        self,
        item_id: UUID,
        run_id: UUID,
        account_id: UUID,
        expected_balance: Decimal,
        actual_balance: Decimal,
        discrepancy_amount: Decimal,
        discrepancy_reason: str,
        status: str,
        created_at: datetime,
        resolved_at: Optional[datetime] = None,
        resolution_notes: Optional[str] = None,
    ):
        self.item_id = item_id
        self.run_id = run_id
        self.account_id = account_id
        self.expected_balance = expected_balance
        self.actual_balance = actual_balance
        self.discrepancy_amount = discrepancy_amount
        self.discrepancy_reason = discrepancy_reason
        self.status = status
        self.created_at = created_at
        self.resolved_at = resolved_at
        self.resolution_notes = resolution_notes


class SuspenseItem:
    """Suspense account item for unmatched transactions."""
    
    def __init__(
        self,
        suspense_id: UUID,
        suspense_account_id: UUID,
        amount: Decimal,
        currency_code: str,
        status: str,
        source_reference: str,
        reason_code: str,
        description: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
        created_at: Optional[datetime] = None,
        resolved_at: Optional[datetime] = None,
        resolution_reference: Optional[str] = None,
    ):
        self.suspense_id = suspense_id
        self.suspense_account_id = suspense_account_id
        self.amount = amount
        self.currency_code = currency_code
        self.status = status
        self.source_reference = source_reference
        self.reason_code = reason_code
        self.description = description
        self.metadata = metadata or {}
        self.created_at = created_at or datetime.now(timezone.utc)
        self.resolved_at = resolved_at
        self.resolution_reference = resolution_reference


class PostgresqlSettlementInstructionRepository:
    """Settlement instruction repository for EOD processing.
    
    Manages settlement workflows including:
    - Net settlement calculations
    - Instruction batching
    - Execution tracking
    - Settlement confirmation
    """
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = get_settings().database.core_schema
    
    async def create_instruction(
        self,
        batch_id: UUID,
        instruction_type: str,
        settlement_date: str,
        source_account_id: UUID,
        destination_account_id: UUID,
        amount: Decimal,
        currency_code: str,
        reference: str,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> UUID:
        """Create settlement instruction.
        
        Args:
            batch_id: Parent batch ID
            instruction_type: Type of settlement (net, gross, etc.)
            settlement_date: Target settlement date
            source_account_id: Source account
            destination_account_id: Destination account
            amount: Settlement amount
            currency_code: Currency code
            reference: Human-readable reference
            metadata: Additional metadata
            
        Returns:
            Instruction ID
        """
        instruction_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.settlement_instructions (
                    instruction_id, batch_id, instruction_type, status,
                    source_account_id, destination_account_id,
                    amount, currency_code, settlement_date,
                    reference, metadata, created_at
                ) VALUES ($1, $2, $3, 'pending', $4, $5, $6, $7, $8, $9, $10, NOW())
                """,
                instruction_id,
                batch_id,
                instruction_type,
                source_account_id,
                destination_account_id,
                amount,
                currency_code,
                settlement_date,
                reference,
                json.dumps(metadata) if metadata else None,
            )
        
        logger.info(f"Created settlement instruction {instruction_id} for {amount} {currency_code}")
        return instruction_id
    
    async def get_by_id(self, instruction_id: UUID) -> Optional[SettlementInstruction]:
        """Get settlement instruction by ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.settlement_instructions WHERE instruction_id = $1",
                instruction_id,
            )
            
            if not row:
                return None
            
            return self._row_to_instruction(row)
    
    async def update_status(
        self,
        instruction_id: UUID,
        status: str,
        settlement_reference: Optional[str] = None,
    ) -> None:
        """Update settlement status.
        
        Args:
            instruction_id: Instruction to update
            status: New status (pending, executing, completed, failed)
            settlement_reference: External settlement reference
        """
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                UPDATE {self.schema}.settlement_instructions
                SET status = $2,
                    settlement_reference = COALESCE($3, settlement_reference),
                    executed_at = CASE WHEN $2 = 'completed' THEN NOW() ELSE executed_at END
                WHERE instruction_id = $1
                """,
                instruction_id,
                status,
                settlement_reference,
            )
        
        logger.info(f"Updated settlement {instruction_id} to status: {status}")
    
    async def execute_settlement(
        self,
        instruction_id: UUID,
        transaction_id: UUID,
    ) -> None:
        """Execute settlement by creating transaction.
        
        This creates the actual ledger transaction for the settlement.
        """
        async with self.pool.acquire() as conn:
            async with conn.transaction():
                # Get instruction
                instruction = await self.get_by_id(instruction_id)
                if not instruction or instruction.status != "pending":
                    raise ValueError(f"Invalid settlement instruction: {instruction_id}")
                
                # Update status to executing
                await self.update_status(instruction_id, "executing")
                
                # Link to transaction
                await conn.execute(
                    f"""
                    UPDATE {self.schema}.settlement_instructions
                    SET transaction_id = $2,
                        status = 'completed',
                        executed_at = NOW()
                    WHERE instruction_id = $1
                    """,
                    instruction_id,
                    transaction_id,
                )
                
                logger.info(
                    f"Executed settlement {instruction_id} via transaction {transaction_id}"
                )
    
    async def list_pending(
        self,
        settlement_date: Optional[str] = None,
        pagination: Optional[Pagination] = None,
    ) -> PaginatedResult:
        """List pending settlements."""
        async with self.pool.acquire() as conn:
            where_clause = "WHERE status = 'pending'"
            params = []
            
            if settlement_date:
                where_clause += f" AND settlement_date <= ${len(params) + 1}"
                params.append(settlement_date)
            
            count = await conn.fetchval(
                f"SELECT COUNT(*) FROM {self.schema}.settlement_instructions {where_clause}",
                *params,
            )
            
            limit = pagination.limit if pagination else 100
            offset = pagination.offset if pagination else 0
            
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.settlement_instructions
                {where_clause}
                ORDER BY settlement_date, created_at
                LIMIT ${len(params) + 1} OFFSET ${len(params) + 2}
                """,
                *params,
                limit,
                offset,
            )
            
            items = [self._row_to_instruction(row) for row in rows]
            
            return PaginatedResult(
                items=items,
                total_count=count,
                next_cursor=None,
                previous_cursor=None,
            )
    
    async def calculate_net_settlement(
        self,
        account_ids: List[UUID],
        settlement_date: str,
    ) -> Dict[UUID, Decimal]:
        """Calculate net settlement amounts for accounts.
        
        Returns net position (positive = owed, negative = owing) for each account.
        """
        async with self.pool.acquire() as conn:
            net_positions = {}
            
            for account_id in account_ids:
                # Calculate net position from transactions
                row = await conn.fetchrow(
                    f"""
                    SELECT 
                        COALESCE(SUM(CASE 
                            WHEN initiator_account_id = $1 THEN amount
                            WHEN beneficiary_account_id = $1 THEN -amount
                            ELSE 0
                        END), 0) as net_position
                    FROM {self.schema}.transaction_log
                    WHERE (initiator_account_id = $1 OR beneficiary_account_id = $1)
                    AND DATE(created_at) = $2
                    AND status = 'confirmed'
                    """,
                    account_id,
                    settlement_date,
                )
                
                net_positions[account_id] = row["net_position"] if row else Decimal("0")
            
            return net_positions
    
    def _row_to_instruction(self, row: asyncpg.Record) -> SettlementInstruction:
        """Convert database row to SettlementInstruction."""
        return SettlementInstruction(
            instruction_id=row["instruction_id"],
            batch_id=row["batch_id"],
            instruction_type=row["instruction_type"],
            status=row["status"],
            source_account_id=row["source_account_id"],
            destination_account_id=row["destination_account_id"],
            amount=row["amount"],
            currency_code=row["currency_code"],
            settlement_date=row["settlement_date"],
            reference=row["reference"],
            metadata=json.loads(row["metadata"]) if row.get("metadata") else {},
            created_at=row["created_at"],
            executed_at=row.get("executed_at"),
            settlement_reference=row.get("settlement_reference"),
        )


class PostgresqlReconciliationRunRepository:
    """Reconciliation run repository for EOD verification.
    
    Manages reconciliation workflows:
    - Balance verification
    - Transaction matching
    - Discrepancy tracking
    - Adjustment workflows
    """
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = get_settings().database.core_schema
    
    async def start_reconciliation(
        self,
        run_type: str,
        period_start: datetime,
        period_end: datetime,
        parameters: Optional[Dict[str, Any]] = None,
    ) -> UUID:
        """Start reconciliation run.
        
        Args:
            run_type: Type of reconciliation (daily, weekly, etc.)
            period_start: Start of reconciliation period
            period_end: End of reconciliation period
            parameters: Additional parameters
            
        Returns:
            Run ID
        """
        run_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.reconciliation_runs (
                    run_id, run_type, status,
                    period_start, period_end, started_at,
                    parameters
                ) VALUES ($1, $2, 'in_progress', $3, $4, NOW(), $5)
                """,
                run_id,
                run_type,
                period_start,
                period_end,
                json.dumps(parameters) if parameters else None,
            )
        
        logger.info(f"Started reconciliation run {run_id} for period {period_start} to {period_end}")
        return run_id
    
    async def get_status(self, run_id: UUID) -> Optional[ReconciliationRun]:
        """Get reconciliation run status."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.reconciliation_runs WHERE run_id = $1",
                run_id,
            )
            
            if not row:
                return None
            
            return self._row_to_run(row)
    
    async def complete_reconciliation(
        self,
        run_id: UUID,
        total_accounts: int,
        matched_accounts: int,
        discrepancy_count: int,
    ) -> None:
        """Complete reconciliation run."""
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                UPDATE {self.schema}.reconciliation_runs
                SET status = 'completed',
                    completed_at = NOW(),
                    total_accounts = $2,
                    matched_accounts = $3,
                    discrepancy_count = $4
                WHERE run_id = $1
                """,
                run_id,
                total_accounts,
                matched_accounts,
                discrepancy_count,
            )
        
        logger.info(
            f"Completed reconciliation {run_id}: "
            f"{matched_accounts}/{total_accounts} matched, {discrepancy_count} discrepancies"
        )
    
    async def add_discrepancy(
        self,
        run_id: UUID,
        account_id: UUID,
        expected_balance: Decimal,
        actual_balance: Decimal,
        discrepancy_reason: str,
    ) -> UUID:
        """Add reconciliation discrepancy."""
        item_id = uuid4()
        discrepancy_amount = expected_balance - actual_balance
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.reconciliation_items (
                    item_id, run_id, account_id,
                    expected_balance, actual_balance,
                    discrepancy_amount, discrepancy_reason,
                    status, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, 'open', NOW())
                """,
                item_id,
                run_id,
                account_id,
                expected_balance,
                actual_balance,
                discrepancy_amount,
                discrepancy_reason,
            )
        
        logger.warning(
            f"Reconciliation discrepancy: account {account_id}, "
            f"expected={expected_balance}, actual={actual_balance}"
        )
        return item_id
    
    async def list_discrepancies(
        self,
        run_id: UUID,
        status: Optional[str] = None,
        pagination: Optional[Pagination] = None,
    ) -> PaginatedResult:
        """List reconciliation discrepancies."""
        async with self.pool.acquire() as conn:
            where_clause = "WHERE run_id = $1"
            params = [run_id]
            
            if status:
                where_clause += f" AND status = ${len(params) + 1}"
                params.append(status)
            
            count = await conn.fetchval(
                f"SELECT COUNT(*) FROM {self.schema}.reconciliation_items {where_clause}",
                *params,
            )
            
            limit = pagination.limit if pagination else 50
            offset = pagination.offset if pagination else 0
            
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.reconciliation_items
                {where_clause}
                ORDER BY created_at DESC
                LIMIT ${len(params) + 1} OFFSET ${len(params) + 2}
                """,
                *params,
                limit,
                offset,
            )
            
            items = [self._row_to_item(row) for row in rows]
            
            return PaginatedResult(
                items=items,
                total_count=count,
                next_cursor=None,
                previous_cursor=None,
            )
    
    async def resolve_discrepancy(
        self,
        item_id: UUID,
        resolution_notes: str,
        adjustment_transaction_id: Optional[UUID] = None,
    ) -> None:
        """Resolve reconciliation discrepancy."""
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                UPDATE {self.schema}.reconciliation_items
                SET status = 'resolved',
                    resolved_at = NOW(),
                    resolution_notes = $2,
                    adjustment_transaction_id = $3
                WHERE item_id = $1
                """,
                item_id,
                resolution_notes,
                adjustment_transaction_id,
            )
        
        logger.info(f"Resolved discrepancy {item_id}")
    
    async def run_account_reconciliation(
        self,
        run_id: UUID,
        account_id: UUID,
        as_of: datetime,
    ) -> bool:
        """Reconcile a single account.
        
        Compares ledger balance with movement-based balance.
        
        Returns:
            True if reconciled, False if discrepancy found
        """
        async with self.pool.acquire() as conn:
            # Get ledger balance
            ledger_row = await conn.fetchrow(
                f"""
                SELECT available_balance
                FROM {self.schema}.accounts
                WHERE account_id = $1
                """,
                account_id,
            )
            
            ledger_balance = ledger_row["available_balance"] if ledger_row else Decimal("0")
            
            # Get movement-based balance
            movement_row = await conn.fetchrow(
                f"""
                SELECT COALESCE(SUM(
                    CASE WHEN leg_type = 'credit' THEN amount ELSE -amount END
                ), 0) as balance
                FROM {self.schema}.movement_postings
                WHERE account_id = $1 AND posted_at <= $2
                """,
                account_id,
                as_of,
            )
            
            movement_balance = movement_row["balance"] if movement_row else Decimal("0")
            
            # Compare
            if ledger_balance != movement_balance:
                await self.add_discrepancy(
                    run_id=run_id,
                    account_id=account_id,
                    expected_balance=ledger_balance,
                    actual_balance=movement_balance,
                    discrepancy_reason="Ledger balance does not match movement balance",
                )
                return False
            
            return True
    
    def _row_to_run(self, row: asyncpg.Record) -> ReconciliationRun:
        """Convert database row to ReconciliationRun."""
        return ReconciliationRun(
            run_id=row["run_id"],
            run_type=row["run_type"],
            status=row["status"],
            period_start=row["period_start"],
            period_end=row["period_end"],
            started_at=row["started_at"],
            completed_at=row.get("completed_at"),
            total_accounts=row.get("total_accounts", 0),
            matched_accounts=row.get("matched_accounts", 0),
            discrepancy_count=row.get("discrepancy_count", 0),
            parameters=json.loads(row["parameters"]) if row.get("parameters") else {},
        )
    
    def _row_to_item(self, row: asyncpg.Record) -> ReconciliationItem:
        """Convert database row to ReconciliationItem."""
        return ReconciliationItem(
            item_id=row["item_id"],
            run_id=row["run_id"],
            account_id=row["account_id"],
            expected_balance=row["expected_balance"],
            actual_balance=row["actual_balance"],
            discrepancy_amount=row["discrepancy_amount"],
            discrepancy_reason=row["discrepancy_reason"],
            status=row["status"],
            created_at=row["created_at"],
            resolved_at=row.get("resolved_at"),
            resolution_notes=row.get("resolution_notes"),
        )


class PostgresqlSuspenseItemRepository:
    """Suspense item repository for unmatched transactions.
    
    Manages suspense account workflow:
    - Item creation for unmatched amounts
    - Investigation tracking
    - Resolution workflows
    """
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = get_settings().database.core_schema
    
    async def create_item(
        self,
        suspense_account_id: UUID,
        amount: Decimal,
        currency_code: str,
        source_reference: str,
        reason_code: str,
        description: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> UUID:
        """Create suspense item."""
        suspense_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.suspense_items (
                    suspense_id, suspense_account_id, amount, currency_code,
                    status, source_reference, reason_code, description,
                    metadata, created_at
                ) VALUES ($1, $2, $3, $4, 'open', $5, $6, $7, $8, NOW())
                """,
                suspense_id,
                suspense_account_id,
                amount,
                currency_code,
                source_reference,
                reason_code,
                description,
                json.dumps(metadata) if metadata else None,
            )
        
        logger.warning(
            f"Created suspense item {suspense_id}: {amount} {currency_code} - {reason_code}"
        )
        return suspense_id
    
    async def resolve_item(
        self,
        suspense_id: UUID,
        resolution_type: str,
        resolution_reference: str,
        resolution_notes: str,
    ) -> None:
        """Resolve suspense item.
        
        Args:
            suspense_id: Item to resolve
            resolution_type: How resolved (applied, returned, written_off)
            resolution_reference: Transaction or reference
            resolution_notes: Notes
        """
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                UPDATE {self.schema}.suspense_items
                SET status = 'resolved',
                    resolution_type = $2,
                    resolution_reference = $3,
                    resolution_notes = $4,
                    resolved_at = NOW()
                WHERE suspense_id = $1
                """,
                suspense_id,
                resolution_type,
                resolution_reference,
                resolution_notes,
            )
        
        logger.info(f"Resolved suspense item {suspense_id} via {resolution_type}")
    
    async def list_open_items(
        self,
        suspense_account_id: Optional[UUID] = None,
        pagination: Optional[Pagination] = None,
    ) -> PaginatedResult:
        """List open suspense items."""
        async with self.pool.acquire() as conn:
            where_clause = "WHERE status = 'open'"
            params = []
            
            if suspense_account_id:
                where_clause += f" AND suspense_account_id = ${len(params) + 1}"
                params.append(suspense_account_id)
            
            count = await conn.fetchval(
                f"SELECT COUNT(*) FROM {self.schema}.suspense_items {where_clause}",
                *params,
            )
            
            limit = pagination.limit if pagination else 50
            offset = pagination.offset if pagination else 0
            
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.suspense_items
                {where_clause}
                ORDER BY created_at DESC
                LIMIT ${len(params) + 1} OFFSET ${len(params) + 2}
                """,
                *params,
                limit,
                offset,
            )
            
            items = [self._row_to_item(row) for row in rows]
            
            return PaginatedResult(
                items=items,
                total_count=count,
                next_cursor=None,
                previous_cursor=None,
            )
    
    def _row_to_item(self, row: asyncpg.Record) -> SuspenseItem:
        """Convert database row to SuspenseItem."""
        return SuspenseItem(
            suspense_id=row["suspense_id"],
            suspense_account_id=row["suspense_account_id"],
            amount=row["amount"],
            currency_code=row["currency_code"],
            status=row["status"],
            source_reference=row["source_reference"],
            reason_code=row["reason_code"],
            description=row.get("description"),
            metadata=json.loads(row["metadata"]) if row.get("metadata") else {},
            created_at=row["created_at"],
            resolved_at=row.get("resolved_at"),
            resolution_reference=row.get("resolution_reference"),
        )
