"""PostgreSQL pending transaction repositories - USSD Pending Transactions.

Implements repositories for USSD pending transaction tables:
- ussd.pending_ussd_transactions
- ussd.pending_tx_confirmations
- ussd.pending_tx_events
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


class PostgresqlPendingUssdTransactionRepository:
    """PostgreSQL implementation for pending USSD transactions.
    
    Manages transactions initiated via USSD that require confirmation.
    """
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "ussd"
    
    async def create_pending_transaction(
        self,
        session_id: UUID,
        msisdn: str,
        transaction_type: str,  # transfer, payment, airtime, etc.
        amount: Decimal,
        currency_code: str,
        recipient_msisdn: Optional[str] = None,
        recipient_account: Optional[str] = None,
        description: Optional[str] = None,
        confirmation_code: Optional[str] = None,
        expires_at: Optional[datetime] = None,
        application_id: Optional[UUID] = None,
    ) -> UUID:
        """Create pending USSD transaction."""
        pending_tx_id = uuid4()
        
        # Default expiration: 5 minutes
        if expires_at is None:
            expires_at = datetime.now(timezone.utc) + __import__('datetime').timedelta(minutes=5)
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.pending_ussd_transactions (
                    pending_tx_id, session_id, msisdn, transaction_type,
                    amount, currency_code, recipient_msisdn, recipient_account,
                    description, confirmation_code, status, expires_at,
                    application_id, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10,
                         'pending', $11, $12, NOW())
                """,
                pending_tx_id,
                session_id,
                msisdn,
                transaction_type,
                amount,
                currency_code,
                recipient_msisdn,
                recipient_account,
                description,
                confirmation_code,
                expires_at,
                application_id,
            )
        
        logger.info(
            f"Created pending USSD transaction: {pending_tx_id} "
            f"({transaction_type}: {amount} {currency_code})"
        )
        return pending_tx_id
    
    async def get_by_id(
        self,
        pending_tx_id: UUID,
        include_expired: bool = False,
    ) -> Optional[Dict[str, Any]]:
        """Get pending transaction by ID."""
        async with self.pool.acquire() as conn:
            query = f"""
                SELECT * FROM {self.schema}.pending_ussd_transactions
                WHERE pending_tx_id = $1
            """
            if not include_expired:
                query += " AND expires_at > NOW()"
            
            row = await conn.fetchrow(query, pending_tx_id)
            return dict(row) if row else None
    
    async def get_by_confirmation_code(
        self,
        msisdn: str,
        confirmation_code: str,
    ) -> Optional[Dict[str, Any]]:
        """Get pending transaction by confirmation code."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.pending_ussd_transactions
                WHERE msisdn = $1
                AND confirmation_code = $2
                AND status = 'pending'
                AND expires_at > NOW()
                ORDER BY created_at DESC
                LIMIT 1
                """,
                msisdn,
                confirmation_code,
            )
            return dict(row) if row else None
    
    async def get_by_session(
        self,
        session_id: UUID,
        status: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Get pending transactions for session."""
        async with self.pool.acquire() as conn:
            query = f"""
                SELECT * FROM {self.schema}.pending_ussd_transactions
                WHERE session_id = $1
            """
            params = [session_id]
            
            if status:
                query += f" AND status = ${len(params) + 1}"
                params.append(status)
            
            query += " ORDER BY created_at DESC"
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]
    
    async def confirm_transaction(
        self,
        pending_tx_id: UUID,
        confirmed_by: Optional[str] = None,
    ) -> bool:
        """Confirm pending transaction."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.pending_ussd_transactions
                SET status = 'confirmed',
                    confirmed_at = NOW(),
                    confirmed_by = $2,
                    updated_at = NOW()
                WHERE pending_tx_id = $1
                AND status = 'pending'
                AND expires_at > NOW()
                """,
                pending_tx_id,
                confirmed_by,
            )
            
            if "UPDATE 1" in result:
                logger.info(f"Confirmed pending transaction: {pending_tx_id}")
                return True
            return False
    
    async def cancel_transaction(
        self,
        pending_tx_id: UUID,
        reason: Optional[str] = None,
    ) -> bool:
        """Cancel pending transaction."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.pending_ussd_transactions
                SET status = 'cancelled',
                    cancellation_reason = $2,
                    updated_at = NOW()
                WHERE pending_tx_id = $1
                AND status = 'pending'
                """,
                pending_tx_id,
                reason,
            )
            return "UPDATE 1" in result
    
    async def mark_expired(self) -> int:
        """Mark expired transactions as expired. Returns count."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.pending_ussd_transactions
                SET status = 'expired', updated_at = NOW()
                WHERE status = 'pending'
                AND expires_at <= NOW()
                """
            )
            try:
                count = int(result.split()[1])
                if count > 0:
                    logger.info(f"Marked {count} transactions as expired")
                return count
            except (IndexError, ValueError):
                return 0
    
    async def mark_processing(self, pending_tx_id: UUID) -> bool:
        """Mark transaction as processing."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.pending_ussd_transactions
                SET status = 'processing', updated_at = NOW()
                WHERE pending_tx_id = $1
                AND status = 'confirmed'
                """,
                pending_tx_id,
            )
            return "UPDATE 1" in result
    
    async def mark_completed(
        self,
        pending_tx_id: UUID,
        transaction_id: Optional[UUID] = None,
    ) -> bool:
        """Mark transaction as completed."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.pending_ussd_transactions
                SET status = 'completed',
                    transaction_id = $2,
                    completed_at = NOW(),
                    updated_at = NOW()
                WHERE pending_tx_id = $1
                AND status = 'processing'
                """,
                pending_tx_id,
                transaction_id,
            )
            return "UPDATE 1" in result
    
    async def mark_failed(
        self,
        pending_tx_id: UUID,
        error_message: str,
    ) -> bool:
        """Mark transaction as failed."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.pending_ussd_transactions
                SET status = 'failed',
                    error_message = $2,
                    failed_at = NOW(),
                    updated_at = NOW()
                WHERE pending_tx_id = $1
                """,
                pending_tx_id,
                error_message,
            )
            return "UPDATE 1" in result
    
    async def list_pending(
        self,
        msisdn: Optional[str] = None,
        status: Optional[str] = "pending",
        pagination: Optional[Pagination] = None,
    ) -> PaginatedResult:
        """List pending transactions."""
        async with self.pool.acquire() as conn:
            where_clause = "WHERE 1=1"
            params = []
            
            if msisdn:
                where_clause += f" AND msisdn = ${len(params) + 1}"
                params.append(msisdn)
            
            if status:
                where_clause += f" AND status = ${len(params) + 1}"
                params.append(status)
            
            count = await conn.fetchval(
                f"SELECT COUNT(*) FROM {self.schema}.pending_ussd_transactions {where_clause}",
                *params,
            )
            
            limit = pagination.limit if pagination else 50
            offset = pagination.offset if pagination else 0
            
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.pending_ussd_transactions
                {where_clause}
                ORDER BY created_at DESC
                LIMIT ${len(params) + 1} OFFSET ${len(params) + 2}
                """,
                *params,
                limit,
                offset,
            )
            
            return PaginatedResult(
                items=[dict(row) for row in rows],
                total_count=count,
                next_cursor=None,
                previous_cursor=None,
            )
    
    async def get_stats(self, msisdn: Optional[str] = None) -> Dict[str, Any]:
        """Get pending transaction statistics."""
        async with self.pool.acquire() as conn:
            where_clause = "WHERE 1=1"
            params = []
            
            if msisdn:
                where_clause += f" AND msisdn = ${len(params) + 1}"
                params.append(msisdn)
            
            row = await conn.fetchrow(
                f"""
                SELECT 
                    COUNT(*) FILTER (WHERE status = 'pending') as pending,
                    COUNT(*) FILTER (WHERE status = 'confirmed') as confirmed,
                    COUNT(*) FILTER (WHERE status = 'processing') as processing,
                    COUNT(*) FILTER (WHERE status = 'completed') as completed,
                    COUNT(*) FILTER (WHERE status = 'failed') as failed,
                    COUNT(*) FILTER (WHERE status = 'expired') as expired,
                    COUNT(*) as total,
                    SUM(amount) FILTER (WHERE status = 'pending') as pending_amount
                FROM {self.schema}.pending_ussd_transactions
                {where_clause}
                AND created_at >= NOW() - INTERVAL '24 hours'
                """,
                *params,
            )
            
            return dict(row) if row else {}


class PostgresqlPendingConfirmationRepository:
    """PostgreSQL implementation for pending transaction confirmations.
    
    Manages confirmation codes and their verification.
    """
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "ussd"
    
    async def create_confirmation(
        self,
        pending_tx_id: UUID,
        confirmation_code: str,
        confirmation_method: str = "ussd",  # ussd, sms, otp
        expires_at: Optional[datetime] = None,
    ) -> UUID:
        """Create confirmation record."""
        confirmation_id = uuid4()
        
        if expires_at is None:
            expires_at = datetime.now(timezone.utc) + __import__('datetime').timedelta(minutes=5)
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.pending_tx_confirmations (
                    confirmation_id, pending_tx_id, confirmation_code,
                    confirmation_method, status, expires_at, created_at
                ) VALUES ($1, $2, $3, $4, 'pending', $5, NOW())
                """,
                confirmation_id,
                pending_tx_id,
                confirmation_code,
                confirmation_method,
                expires_at,
            )
        
        return confirmation_id
    
    async def verify_confirmation(
        self,
        pending_tx_id: UUID,
        confirmation_code: str,
    ) -> bool:
        """Verify confirmation code."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.pending_tx_confirmations
                SET status = 'verified', verified_at = NOW()
                WHERE pending_tx_id = $1
                AND confirmation_code = $2
                AND status = 'pending'
                AND expires_at > NOW()
                """,
                pending_tx_id,
                confirmation_code,
            )
            return "UPDATE 1" in result
    
    async def get_confirmation(self, confirmation_id: UUID) -> Optional[Dict[str, Any]]:
        """Get confirmation by ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.pending_tx_confirmations
                WHERE confirmation_id = $1
                """,
                confirmation_id,
            )
            return dict(row) if row else None


class PostgresqlPendingTxEventRepository:
    """PostgreSQL implementation for pending transaction events.
    
    Event log for pending transaction state changes.
    """
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "ussd"
    
    async def log_event(
        self,
        pending_tx_id: UUID,
        event_type: str,  # created, confirmed, cancelled, expired, etc.
        event_data: Optional[Dict] = None,
        triggered_by: Optional[str] = None,
    ) -> UUID:
        """Log pending transaction event."""
        event_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.pending_tx_events (
                    event_id, pending_tx_id, event_type, event_data,
                    triggered_by, created_at
                ) VALUES ($1, $2, $3, $4, $5, NOW())
                """,
                event_id,
                pending_tx_id,
                event_type,
                json.dumps(event_data) if event_data else None,
                triggered_by,
            )
        
        return event_id
    
    async def get_event_history(
        self,
        pending_tx_id: UUID,
    ) -> List[Dict[str, Any]]:
        """Get event history for pending transaction."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.pending_tx_events
                WHERE pending_tx_id = $1
                ORDER BY created_at ASC
                """,
                pending_tx_id,
            )
            return [dict(row) for row in rows]


__all__ = [
    "PostgresqlPendingUssdTransactionRepository",
    "PostgresqlPendingConfirmationRepository",
    "PostgresqlPendingTxEventRepository",
]
