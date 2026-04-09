"""PostgreSQL transaction management repositories.

Implements repositories for:
- commission_transactions, fee_transactions
- interest_calculations
- transaction_types, transaction_operations
- transaction_sagas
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


class PostgresqlCommissionTransactionRepository:
    """Repository for commission_transactions - Commission tracking."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def record_commission(
        self,
        transaction_id: UUID,
        commission_schedule_id: UUID,
        agent_id: Optional[UUID],
        merchant_id: Optional[UUID],
        base_amount: Decimal,
        commission_rate: Decimal,
        commission_amount: Decimal,
        currency_code: str,
        commission_type: str,  # percentage, fixed, tiered
    ) -> UUID:
        """Record commission transaction."""
        commission_tx_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.commission_transactions (
                    commission_tx_id, transaction_id, commission_schedule_id,
                    agent_id, merchant_id, base_amount, commission_rate,
                    commission_amount, currency_code, commission_type,
                    status, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 'pending', NOW())
                """,
                commission_tx_id, transaction_id, commission_schedule_id,
                agent_id, merchant_id, base_amount, commission_rate,
                commission_amount, currency_code, commission_type,
            )
        
        return commission_tx_id
    
    async def get_commission(self, commission_tx_id: UUID) -> Optional[Dict[str, Any]]:
        """Get commission by ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.commission_transactions WHERE commission_tx_id = $1",
                commission_tx_id,
            )
            return dict(row) if row else None
    
    async def update_status(
        self,
        commission_tx_id: UUID,
        status: str,  # pending, calculated, paid, reversed
        paid_at: Optional[datetime] = None,
        paid_to_account: Optional[str] = None,
    ) -> bool:
        """Update commission status."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.commission_transactions
                SET status = $2, paid_at = $3, paid_to_account = $4, updated_at = NOW()
                WHERE commission_tx_id = $1
                """,
                commission_tx_id, status, paid_at, paid_to_account,
            )
            return "UPDATE 1" in result
    
    async def list_commissions(
        self,
        agent_id: Optional[UUID] = None,
        merchant_id: Optional[UUID] = None,
        status: Optional[str] = None,
        start_date: Optional[datetime] = None,
        end_date: Optional[datetime] = None,
        pagination: Optional[Pagination] = None,
    ) -> PaginatedResult:
        """List commissions."""
        async with self.pool.acquire() as conn:
            where_clause = "WHERE 1=1"
            params = []
            
            if agent_id:
                where_clause += f" AND agent_id = ${len(params) + 1}"
                params.append(agent_id)
            
            if merchant_id:
                where_clause += f" AND merchant_id = ${len(params) + 1}"
                params.append(merchant_id)
            
            if status:
                where_clause += f" AND status = ${len(params) + 1}"
                params.append(status)
            
            if start_date:
                where_clause += f" AND created_at >= ${len(params) + 1}"
                params.append(start_date)
            
            if end_date:
                where_clause += f" AND created_at <= ${len(params) + 1}"
                params.append(end_date)
            
            count = await conn.fetchval(
                f"SELECT COUNT(*) FROM {self.schema}.commission_transactions {where_clause}",
                *params,
            )
            
            limit = pagination.limit if pagination else 50
            offset = pagination.offset if pagination else 0
            
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.commission_transactions
                {where_clause}
                ORDER BY created_at DESC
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
    
    async def get_agent_commission_summary(
        self,
        agent_id: UUID,
        start_date: datetime,
        end_date: datetime,
    ) -> Dict[str, Any]:
        """Get commission summary for agent."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT 
                    COUNT(*) as total_transactions,
                    SUM(base_amount) as total_base_amount,
                    SUM(commission_amount) as total_commission,
                    SUM(commission_amount) FILTER (WHERE status = 'paid') as paid_commission,
                    SUM(commission_amount) FILTER (WHERE status = 'pending') as pending_commission
                FROM {self.schema}.commission_transactions
                WHERE agent_id = $1
                AND created_at >= $2
                AND created_at <= $3
                """,
                agent_id, start_date, end_date,
            )
            return dict(row) if row else {}


class PostgresqlFeeTransactionRepository:
    """Repository for fee_transactions - Fee tracking."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def record_fee(
        self,
        transaction_id: UUID,
        fee_schedule_id: UUID,
        fee_type: str,  # transaction, monthly, withdrawal, transfer
        base_amount: Decimal,
        fee_amount: Decimal,
        currency_code: str,
        calculation_method: str,  # percentage, fixed, tiered
        waived: bool = False,
        waiver_reason: Optional[str] = None,
    ) -> UUID:
        """Record fee transaction."""
        fee_tx_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.fee_transactions (
                    fee_tx_id, transaction_id, fee_schedule_id, fee_type,
                    base_amount, fee_amount, currency_code, calculation_method,
                    waived, waiver_reason, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NOW())
                """,
                fee_tx_id, transaction_id, fee_schedule_id, fee_type,
                base_amount, fee_amount, currency_code, calculation_method,
                waived, waiver_reason,
            )
        
        return fee_tx_id
    
    async def get_fee(self, fee_tx_id: UUID) -> Optional[Dict[str, Any]]:
        """Get fee by ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.fee_transactions WHERE fee_tx_id = $1",
                fee_tx_id,
            )
            return dict(row) if row else None
    
    async def waive_fee(
        self,
        fee_tx_id: UUID,
        waived_by: UUID,
        reason: str,
    ) -> bool:
        """Waive fee."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.fee_transactions
                SET waived = true, waiver_reason = $2, waived_by = $3,
                    waived_at = NOW(), updated_at = NOW()
                WHERE fee_tx_id = $1
                """,
                fee_tx_id, reason, waived_by,
            )
            return "UPDATE 1" in result
    
    async def get_fee_summary(
        self,
        account_id: Optional[UUID] = None,
        fee_type: Optional[str] = None,
        start_date: Optional[datetime] = None,
        end_date: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """Get fee summary."""
        async with self.pool.acquire() as conn:
            query = f"""
                SELECT 
                    COUNT(*) as total_fees,
                    SUM(fee_amount) FILTER (WHERE waived = false) as total_collected,
                    SUM(fee_amount) FILTER (WHERE waived = true) as total_waived,
                    COUNT(*) FILTER (WHERE waived = true) as waive_count
                FROM {self.schema}.fee_transactions ft
                JOIN {self.schema}.transaction_log tl ON ft.transaction_id = tl.transaction_id
                WHERE 1=1
            """
            params = []
            
            if account_id:
                query += f" AND tl.account_id = ${len(params) + 1}"
                params.append(account_id)
            
            if fee_type:
                query += f" AND ft.fee_type = ${len(params) + 1}"
                params.append(fee_type)
            
            if start_date:
                query += f" AND ft.created_at >= ${len(params) + 1}"
                params.append(start_date)
            
            if end_date:
                query += f" AND ft.created_at <= ${len(params) + 1}"
                params.append(end_date)
            
            row = await conn.fetchrow(query, *params)
            return dict(row) if row else {}


class PostgresqlInterestCalculationRepository:
    """Repository for interest_calculations - Interest computation."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def calculate_interest(
        self,
        account_id: UUID,
        interest_rate_id: UUID,
        calculation_period_start: datetime,
        calculation_period_end: datetime,
        principal_amount: Decimal,
        interest_rate: Decimal,
        interest_amount: Decimal,
        currency_code: str,
        calculation_method: str = "simple",  # simple, compound, tiered
    ) -> UUID:
        """Record interest calculation."""
        calculation_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.interest_calculations (
                    calculation_id, account_id, interest_rate_id,
                    calculation_period_start, calculation_period_end,
                    principal_amount, interest_rate, interest_amount,
                    currency_code, calculation_method, status, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 'calculated', NOW())
                """,
                calculation_id, account_id, interest_rate_id,
                calculation_period_start, calculation_period_end,
                principal_amount, interest_rate, interest_amount,
                currency_code, calculation_method,
            )
        
        return calculation_id
    
    async def get_calculation(self, calculation_id: UUID) -> Optional[Dict[str, Any]]:
        """Get interest calculation."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.interest_calculations WHERE calculation_id = $1",
                calculation_id,
            )
            return dict(row) if row else None
    
    async def apply_interest(
        self,
        calculation_id: UUID,
        applied_to_transaction_id: UUID,
    ) -> bool:
        """Mark interest as applied."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.interest_calculations
                SET status = 'applied', applied_to_transaction_id = $2,
                    applied_at = NOW(), updated_at = NOW()
                WHERE calculation_id = $1
                """,
                calculation_id, applied_to_transaction_id,
            )
            return "UPDATE 1" in result
    
    async def get_account_interest_summary(
        self,
        account_id: UUID,
        year: int,
    ) -> Dict[str, Any]:
        """Get annual interest summary."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT 
                    COUNT(*) as calculation_count,
                    SUM(interest_amount) as total_interest,
                    AVG(interest_rate) as avg_rate,
                    SUM(interest_amount) FILTER (WHERE status = 'applied') as applied_interest,
                    SUM(interest_amount) FILTER (WHERE status = 'calculated') as pending_interest
                FROM {self.schema}.interest_calculations
                WHERE account_id = $1
                AND EXTRACT(YEAR FROM calculation_period_start) = $2
                """,
                account_id, year,
            )
            return dict(row) if row else {}


class PostgresqlTransactionTypeRepository:
    """Repository for transaction_types - Transaction type definitions."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def create_type(
        self,
        type_code: str,
        type_name: str,
        description: Optional[str] = None,
        category: str = "transfer",  # transfer, payment, fee, interest
        requires_approval: bool = False,
        default_fee_schedule_id: Optional[UUID] = None,
        is_active: bool = True,
    ) -> UUID:
        """Create transaction type."""
        type_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.transaction_types (
                    type_id, type_code, type_name, description, category,
                    requires_approval, default_fee_schedule_id, is_active, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())
                ON CONFLICT (type_code) DO UPDATE
                SET type_name = EXCLUDED.type_name,
                    description = EXCLUDED.description,
                    is_active = EXCLUDED.is_active,
                    updated_at = NOW()
                """,
                type_id, type_code, type_name, description, category,
                requires_approval, default_fee_schedule_id, is_active,
            )
        
        return type_id
    
    async def get_type(self, type_code: str) -> Optional[Dict[str, Any]]:
        """Get transaction type."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.transaction_types
                WHERE type_code = $1 AND is_active = true
                """,
                type_code,
            )
            return dict(row) if row else None
    
    async def list_types(
        self,
        category: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """List transaction types."""
        async with self.pool.acquire() as conn:
            query = f"SELECT * FROM {self.schema}.transaction_types WHERE is_active = true"
            params = []
            
            if category:
                query += f" AND category = ${len(params) + 1}"
                params.append(category)
            
            query += " ORDER BY type_name"
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]


class PostgresqlTransactionSagaRepository:
    """Repository for transaction_sagas - Distributed transaction coordination."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def create_saga(
        self,
        saga_type: str,
        initiator_service: str,
        payload: Dict[str, Any],
        steps: List[Dict[str, Any]],
    ) -> UUID:
        """Create transaction saga."""
        saga_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.transaction_sagas (
                    saga_id, saga_type, initiator_service, payload,
                    steps, current_step, status, created_at
                ) VALUES ($1, $2, $3, $4, $5, 0, 'pending', NOW())
                """,
                saga_id, saga_type, initiator_service, json.dumps(payload),
                json.dumps(steps),
            )
        
        return saga_id
    
    async def get_saga(self, saga_id: UUID) -> Optional[Dict[str, Any]]:
        """Get saga by ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.transaction_sagas WHERE saga_id = $1",
                saga_id,
            )
            return dict(row) if row else None
    
    async def update_step(
        self,
        saga_id: UUID,
        step_number: int,
        step_status: str,  # pending, completed, failed, compensating, compensated
        step_result: Optional[Dict] = None,
        error_message: Optional[str] = None,
    ) -> bool:
        """Update saga step status."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.transaction_sagas
                SET current_step = $2,
                    steps = jsonb_set(
                        steps,
                        array[$2::text, 'status'],
                        $3::jsonb
                    ),
                    updated_at = NOW()
                WHERE saga_id = $1
                """,
                saga_id, step_number, json.dumps(step_status),
            )
            return "UPDATE 1" in result
    
    async def complete_saga(
        self,
        saga_id: UUID,
        final_status: str,  # completed, failed, compensated
        result_payload: Optional[Dict] = None,
    ) -> bool:
        """Complete saga."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.transaction_sagas
                SET status = $2, result_payload = $3, completed_at = NOW(), updated_at = NOW()
                WHERE saga_id = $1
                """,
                saga_id, final_status, json.dumps(result_payload) if result_payload else None,
            )
            return "UPDATE 1" in result
    
    async def get_pending_sagas(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Get pending sagas for processing."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.transaction_sagas
                WHERE status IN ('pending', 'in_progress')
                ORDER BY created_at ASC
                LIMIT $1
                """,
                limit,
            )
            return [dict(row) for row in rows]


__all__ = [
    "PostgresqlCommissionTransactionRepository",
    "PostgresqlFeeTransactionRepository",
    "PostgresqlInterestCalculationRepository",
    "PostgresqlTransactionTypeRepository",
    "PostgresqlTransactionSagaRepository",
]
