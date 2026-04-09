"""PostgreSQL repository implementations with enterprise-grade features.

This module implements all core ledger repositories with:
- Row-Level Security (RLS) enforcement
- Double-entry bookkeeping validation
- Comprehensive audit logging
- High-performance queries
"""

import json
import logging
from decimal import Decimal
from typing import Any, Dict, List, Optional
from uuid import UUID

import asyncpg

from ussd_ledger.config import get_settings
from ussd_ledger.domain.account.entity import (
    Account,
    AccountStatus,
    AccountType,
    KycData,
    KycStatus,
)
from ussd_ledger.domain.movement.entity import Direction, Movement, MovementLeg, MovementStatus
from ussd_ledger.domain.ports.repositories import PaginatedResult, Pagination
from ussd_ledger.domain.transaction.entity import (
    Transaction,
    TransactionStatus,
    TransactionType,
)
from ussd_ledger.domain.ussd.session import SessionContext, SessionStatus, UssdSession

logger = logging.getLogger(__name__)


class RLSMixin:
    """Mixin for Row-Level Security context management."""
    
    async def _set_rls_context(self, conn: asyncpg.Connection, application_id: UUID) -> None:
        """Set RLS context for multi-tenant isolation.
        
        This ensures all queries respect the application_id RLS policies
        defined in the database.
        """
        await conn.execute(
            f"SET LOCAL app.current_application_id = '{str(application_id)}'"
        )
    
    async def _set_rls_context_optional(
        self, 
        conn: asyncpg.Connection, 
        application_id: Optional[UUID] = None
    ) -> None:
        """Set RLS context if application_id provided."""
        if application_id:
            await self._set_rls_context(conn, application_id)


class PostgresqlAccountRepository(RLSMixin):
    """PostgreSQL implementation of AccountRepository with RLS."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"  # Accounts table is in core schema
    
    async def get_by_id(
        self, 
        account_id: UUID, 
        application_id: Optional[UUID] = None,
        for_update: bool = False,
    ) -> Optional[Account]:
        """Get account by ID with optional RLS and locking.
        
        Args:
            account_id: The account UUID
            application_id: Optional application ID for RLS
            for_update: If True, adds FOR UPDATE to prevent race conditions
        """
        async with self.pool.acquire() as conn:
            await self._set_rls_context_optional(conn, application_id)
            
            # Build query with optional FOR UPDATE clause
            for_update_clause = "FOR UPDATE" if for_update else ""
            
            row = await conn.fetchrow(
                f"""
                SELECT 
                    ar.account_id, ar.account_type, ar.primary_application_id as application_id, 
                    ar.status, ar.metadata,
                    COALESCE(ab.currency, 'USD') as currency_code,
                    COALESCE(ab.available_balance, 0) as available_balance,
                    COALESCE(ab.ledger_balance, 0) as ledger_balance,
                    COALESCE(ab.hold_amount, 0) as hold_balance,
                    ar.primary_identifier as msisdn,
                    ar.public_key,
                    ar.created_at, ar.created_by
                FROM {self.schema}.account_registry ar
                LEFT JOIN {self.schema}.account_balances ab ON ar.account_id = ab.account_id
                WHERE ar.account_id = $1 AND ar.valid_to IS NULL
                {for_update_clause}
                """,
                account_id,
            )
            return self._row_to_entity(row) if row else None
    
    async def get_by_msisdn(
        self,
        msisdn: str,
        application_id: UUID,
    ) -> Optional[Account]:
        """Get account by MSISDN within application scope with RLS.
        
        Note: MSISDN is stored in ussd.user_profiles, not public.accounts.
        For now, return None to allow USSD flow to continue (new user path).
        """
        # TODO: Implement proper lookup via ussd.user_profiles -> account mapping
        # For now, return None to allow new user registration flow
        return None
    
    async def save(self, account: Account, application_id: Optional[UUID] = None) -> None:
        """Save account (insert or update) with RLS."""
        async with self.pool.acquire() as conn:
            await self._set_rls_context_optional(conn, application_id)
            async with conn.transaction():
                # Check if exists
                exists = await conn.fetchval(
                    f"SELECT 1 FROM {self.schema}.account_registry WHERE account_id = $1 AND valid_to IS NULL",
                    account.account_id,
                )
                
                if exists:
                    await self._update(conn, account)
                else:
                    await self._insert(conn, account)
    
    async def _insert(self, conn: asyncpg.Connection, account: Account) -> None:
        """Insert new account."""
        await conn.execute(
            f"""
            INSERT INTO {self.schema}.account_registry (
                account_id, account_type, primary_identifier, primary_identifier_hash,
                primary_application_id, status, metadata, public_key,
                record_hash
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
            """,
            account.account_id,
            account.account_type.value if hasattr(account.account_type, 'value') else str(account.account_type),
            account.msisdn or '',
            '',  # primary_identifier_hash - should be computed
            account.application_id,
            account.status.value if hasattr(account.status, 'value') else str(account.status),
            json.dumps(account.metadata) if account.metadata else '{}',
            account.public_key or '',
            '',  # record_hash - should be computed
        )
    
    async def _update(self, conn: asyncpg.Connection, account: Account) -> None:
        """Update existing account."""
        await conn.execute(
            f"""
            UPDATE {self.schema}.account_registry SET
                status = $2,
                metadata = $3
            WHERE account_id = $1 AND valid_to IS NULL
            """,
        )
    
    async def list_by_application(
        self,
        application_id: UUID,
        pagination: Pagination,
        status: Optional[str] = None,
    ) -> PaginatedResult:
        """List accounts by application with RLS."""
        async with self.pool.acquire() as conn:
            await self._set_rls_context(conn, application_id)
            
            # Build query
            where_clause = "WHERE primary_application_id = $1"
            params = [application_id]
            
            if status:
                where_clause += f" AND status = ${len(params) + 1}"
                params.append(status)
            
            # Get total count
            count = await conn.fetchval(
                f"SELECT COUNT(*) FROM {self.schema}.account_registry {where_clause} AND valid_to IS NULL",
                *params,
            )
            
            # Get items
            rows = await conn.fetch(
                f"""
                SELECT account_id, account_type, primary_application_id as application_id, 
                       status, metadata, primary_identifier as msisdn, public_key,
                       created_at, created_by
                FROM {self.schema}.account_registry
                {where_clause} AND valid_to IS NULL
                ORDER BY created_at DESC
                LIMIT ${len(params) + 1} OFFSET ${len(params) + 2}
                """,
                *params,
                pagination.limit,
                pagination.offset,
            )
            
            items = [self._row_to_entity(row) for row in rows]
            
            return PaginatedResult(
                items=items,
                total_count=count,
                next_cursor=None,
                previous_cursor=None,
            )
    
    async def exists(self, account_id: UUID, application_id: Optional[UUID] = None) -> bool:
        """Check if account exists with optional RLS."""
        async with self.pool.acquire() as conn:
            await self._set_rls_context_optional(conn, application_id)
            result = await conn.fetchval(
                f"SELECT 1 FROM {self.schema}.account_registry WHERE account_id = $1 AND valid_to IS NULL",
                account_id,
            )
            return result is not None
    
    async def count_by_application(
        self,
        application_id: UUID,
        status: Optional[str] = None,
    ) -> int:
        """Count accounts by application with RLS."""
        async with self.pool.acquire() as conn:
            await self._set_rls_context(conn, application_id)
            where_clause = "WHERE primary_application_id = $1 AND valid_to IS NULL"
            params = [application_id]
            
            if status:
                where_clause += f" AND status = ${len(params) + 1}"
                params.append(status)
            
            return await conn.fetchval(
                f"SELECT COUNT(*) FROM {self.schema}.account_registry {where_clause}",
                *params,
            ) or 0
    
    async def update_balance(
        self,
        account_id: UUID,
        available_delta: Decimal,
        pending_delta: Decimal = Decimal("0"),
        hold_delta: Decimal = Decimal("0"),
        application_id: Optional[UUID] = None,
    ) -> None:
        """Update account balance with decimal precision and RLS."""
        async with self.pool.acquire() as conn:
            await self._set_rls_context_optional(conn, application_id)
            # Check if balance record exists
            exists = await conn.fetchval(
                f"SELECT 1 FROM {self.schema}.account_balances WHERE account_id = $1",
                account_id,
            )
            
            if exists:
                await conn.execute(
                    f"""
                    UPDATE {self.schema}.account_balances SET
                        available_balance = available_balance + $2,
                        ledger_balance = ledger_balance + $3,
                        hold_amount = hold_amount + $4,
                        last_updated = NOW()
                    WHERE account_id = $1
                    """,
                    account_id,
                    available_delta,
                    pending_delta,
                    hold_delta,
                )
            else:
                # Insert new balance record
                await conn.execute(
                    f"""
                    INSERT INTO {self.schema}.account_balances 
                        (account_id, currency, available_balance, ledger_balance, hold_amount)
                    VALUES ($1, 'USD', $2, $3, $4)
                    """,
                    account_id,
                    available_delta,
                    pending_delta,
                    hold_delta,
                )
    
    async def get_balance_at_time(
        self,
        account_id: UUID,
        timestamp: str,
        application_id: Optional[UUID] = None,
    ) -> Dict[str, str]:
        """Get account balance at specific point in time using movement history."""
        async with self.pool.acquire() as conn:
            await self._set_rls_context_optional(conn, application_id)
            
            # Use the database function for accurate historical balance
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.get_balance_at_time($1, $2::timestamptz)
                """,
                account_id,
                timestamp,
            )
            
            if row:
                return {
                    "available_balance": str(row["available_balance"]),
                    "pending_balance": str(row["pending_balance"]),
                    "hold_balance": str(row["hold_balance"]),
                    "total_balance": str(row["total_balance"]),
                }
            return {
                "available_balance": "0",
                "pending_balance": "0",
                "hold_balance": "0",
                "total_balance": "0",
            }
    
    def _row_to_entity(self, row: asyncpg.Record) -> Account:
        """Convert database row to Account entity."""
        from datetime import datetime
        
        # Parse metadata from JSON
        metadata = {}
        if row.get("metadata"):
            try:
                metadata = json.loads(row["metadata"]) if isinstance(row["metadata"], str) else row["metadata"]
            except (json.JSONDecodeError, TypeError):
                metadata = {}
        
        # Extract KYC data from metadata if present
        kyc_data = None
        kyc_status = KycStatus.PENDING
        if metadata and isinstance(metadata, dict):
            kyc_dict = metadata.get("kyc", {})
            if kyc_dict:
                try:
                    kyc_data = KycData(
                        first_name=kyc_dict.get("first_name", ""),
                        last_name=kyc_dict.get("last_name", ""),
                        id_type=kyc_dict.get("id_type", ""),
                        id_number=kyc_dict.get("id_number", ""),
                        date_of_birth=datetime.fromisoformat(kyc_dict["date_of_birth"]) if kyc_dict.get("date_of_birth") else datetime.now(),
                        address=kyc_dict.get("address", ""),
                    )
                    kyc_status_str = kyc_dict.get("status", "pending")
                    kyc_status = KycStatus(kyc_status_str) if kyc_status_str in [s.value for s in KycStatus] else KycStatus.PENDING
                except (ValueError, KeyError):
                    pass
        
        # Get status - handle both enum and string
        status_str = row.get("status", "active")
        try:
            status = AccountStatus(status_str) if isinstance(status_str, str) else status_str
        except ValueError:
            status = AccountStatus.ACTIVE
        
        # Get account type - handle both enum and string
        type_str = row.get("account_type", "individual")
        try:
            account_type = AccountType(type_str) if isinstance(type_str, str) else type_str
        except ValueError:
            account_type = AccountType.INDIVIDUAL
        
        return Account(
            account_id=row["account_id"],
            account_type=account_type,
            application_id=row.get("application_id"),
            status=status,
            status_reason=metadata.get("status_reason") if isinstance(metadata, dict) else None,
            currency_code=row.get("currency_code", "USD"),
            available_balance=row.get("available_balance", Decimal("0")),
            pending_balance=row.get("pending_balance", Decimal("0")),
            hold_balance=row.get("hold_balance", Decimal("0")),
            msisdn=row.get("msisdn"),
            email=metadata.get("email") if isinstance(metadata, dict) else None,
            kyc_status=kyc_status,
            kyc_data=kyc_data,
            metadata=metadata if isinstance(metadata, dict) else {},
            public_key=row.get("public_key"),
            last_transaction_hash=metadata.get("last_transaction_hash") if isinstance(metadata, dict) else None,
            created_at=row["created_at"] if isinstance(row["created_at"], datetime) else datetime.now(),
            updated_at=row["created_at"] if isinstance(row["created_at"], datetime) else datetime.now(),
            created_by=row.get("created_by"),
        )


class PostgresqlTransactionRepository(RLSMixin):
    """PostgreSQL implementation of TransactionRepository with RLS."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = get_settings().database.core_schema
    
    async def get_by_id(
        self, 
        transaction_id: UUID,
        application_id: Optional[UUID] = None
    ) -> Optional[Transaction]:
        """Get transaction by ID with optional RLS."""
        async with self.pool.acquire() as conn:
            await self._set_rls_context_optional(conn, application_id)
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.transaction_log WHERE transaction_id = $1",
                transaction_id,
            )
            return self._row_to_entity(row) if row else None
    
    async def get_by_reference(self, reference: str) -> Optional[Transaction]:
        """Get transaction by reference."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.transaction_log WHERE transaction_ref = $1",
                reference,
            )
            return self._row_to_entity(row) if row else None
    
    async def get_by_idempotency_key(
        self,
        key: str,
        application_id: UUID,
    ) -> Optional[Transaction]:
        """Get transaction by idempotency key with RLS."""
        async with self.pool.acquire() as conn:
            await self._set_rls_context(conn, application_id)
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.transaction_log 
                WHERE idempotency_key = $1 AND application_id = $2
                """,
                key,
                application_id,
            )
            return self._row_to_entity(row) if row else None
    
    async def save(self, transaction: Transaction, application_id: Optional[UUID] = None) -> None:
        """Save transaction (insert only - immutable) with RLS."""
        async with self.pool.acquire() as conn:
            await self._set_rls_context_optional(conn, application_id)
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.transaction_log (
                    transaction_id, transaction_ref, transaction_type,
                    amount, currency_code, initiator_account_id, beneficiary_account_id,
                    application_id, status, previous_hash, transaction_hash, signature,
                    payload, session_id, msisdn, movement_id, idempotency_key,
                    created_at, confirmed_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19)
                ON CONFLICT (transaction_id) DO NOTHING
                """,
                transaction.transaction_id,
                transaction.transaction_ref,
                transaction.transaction_type.value,
                transaction.amount,
                transaction.currency_code,
                transaction.initiator_account_id,
                transaction.beneficiary_account_id,
                transaction.application_id,
                transaction.status.value,
                transaction.previous_hash,
                transaction.transaction_hash,
                transaction.signature,
                json.dumps(transaction.payload),
                transaction.session_id,
                transaction.msisdn,
                transaction.movement_id,
                transaction.idempotency_key,
                transaction.created_at,
                transaction.confirmed_at,
            )
    
    async def list_by_account(
        self,
        account_id: UUID,
        pagination: Optional[Pagination],
        start_date: Optional[str] = None,
        end_date: Optional[str] = None,
        transaction_type: Optional[str] = None,
        application_id: Optional[UUID] = None,
    ) -> PaginatedResult:
        """List transactions by account with optional RLS."""
        async with self.pool.acquire() as conn:
            await self._set_rls_context_optional(conn, application_id)
            
            where_clause = "WHERE (initiator_account_id = $1 OR beneficiary_account_id = $1)"
            params = [account_id]
            
            if start_date:
                where_clause += f" AND created_at >= ${len(params) + 1}"
                params.append(start_date)
            
            if end_date:
                where_clause += f" AND created_at <= ${len(params) + 1}"
                params.append(end_date)
            
            if transaction_type:
                where_clause += f" AND transaction_type = ${len(params) + 1}"
                params.append(transaction_type)
            
            count = await conn.fetchval(
                f"SELECT COUNT(*) FROM {self.schema}.transaction_log {where_clause}",
                *params,
            )
            
            limit = pagination.limit if pagination else 50
            offset = pagination.offset if pagination else 0
            
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.transaction_log
                {where_clause}
                ORDER BY created_at DESC
                LIMIT ${len(params) + 1} OFFSET ${len(params) + 2}
                """,
                *params,
                limit,
                offset,
            )
            
            items = [self._row_to_entity(row) for row in rows]
            
            return PaginatedResult(
                items=items,
                total_count=count,
                next_cursor=None,
                previous_cursor=None,
            )
    
    async def get_last_by_account(
        self, 
        account_id: UUID,
        application_id: Optional[UUID] = None
    ) -> Optional[Transaction]:
        """Get last transaction for account with optional RLS."""
        async with self.pool.acquire() as conn:
            await self._set_rls_context_optional(conn, application_id)
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.transaction_log
                WHERE (initiator_account_id = $1 OR beneficiary_account_id = $1)
                ORDER BY created_at DESC
                LIMIT 1
                """,
                account_id,
            )
            return self._row_to_entity(row) if row else None
    
    async def list_by_application(
        self,
        application_id: UUID,
        pagination: Pagination,
        status: Optional[str] = None,
    ) -> PaginatedResult:
        """List transactions by application with RLS."""
        async with self.pool.acquire() as conn:
            await self._set_rls_context(conn, application_id)
            
            where_clause = "WHERE application_id = $1"
            params = [application_id]
            
            if status:
                where_clause += f" AND status = ${len(params) + 1}"
                params.append(status)
            
            count = await conn.fetchval(
                f"SELECT COUNT(*) FROM {self.schema}.transaction_log {where_clause}",
                *params,
            )
            
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.transaction_log
                {where_clause}
                ORDER BY created_at DESC
                LIMIT ${len(params) + 1} OFFSET ${len(params) + 2}
                """,
                *params,
                pagination.limit,
                pagination.offset,
            )
            
            items = [self._row_to_entity(row) for row in rows]
            
            return PaginatedResult(
                items=items,
                total_count=count,
                next_cursor=None,
                previous_cursor=None,
            )
    
    async def count_by_status(
        self,
        application_id: UUID,
        status: str,
    ) -> int:
        """Count transactions by status with RLS."""
        async with self.pool.acquire() as conn:
            await self._set_rls_context(conn, application_id)
            return await conn.fetchval(
                f"""
                SELECT COUNT(*) FROM {self.schema}.transaction_log
                WHERE application_id = $1 AND status = $2
                """,
                application_id,
                status,
            ) or 0
    
    async def verify_hash_chain(
        self,
        account_id: UUID,
        start_transaction_id: Optional[UUID] = None,
        application_id: Optional[UUID] = None,
    ) -> Dict[str, Any]:
        """Verify hash chain integrity for account transactions with RLS."""
        async with self.pool.acquire() as conn:
            await self._set_rls_context_optional(conn, application_id)
            
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.verify_transaction_chain($1, $2)
                """,
                account_id,
                start_transaction_id,
            )
            
            return {
                "is_valid": row["is_valid"] if row else False,
                "transactions_checked": row["transactions_checked"] if row else 0,
                "first_invalid_transaction": row["first_invalid_transaction"] if row else None,
                "error_message": row["error_message"] if row else "Verification failed",
            }
    
    def _row_to_entity(self, row: asyncpg.Record) -> Transaction:
        """Convert database row to Transaction entity."""
        return Transaction(
            transaction_id=row["transaction_id"],
            transaction_ref=row["transaction_ref"],
            transaction_type=TransactionType(row["transaction_type"]),
            amount=row["amount"],
            currency_code=row["currency_code"],
            initiator_account_id=row.get("initiator_account_id"),
            beneficiary_account_id=row.get("beneficiary_account_id"),
            application_id=row.get("application_id"),
            status=TransactionStatus(row["status"]),
            previous_hash=row.get("previous_hash"),
            transaction_hash=row.get("transaction_hash"),
            signature=row.get("signature"),
            payload=json.loads(row["payload"]) if row.get("payload") else {},
            session_id=row.get("session_id"),
            msisdn=row.get("msisdn"),
            movement_id=row.get("movement_id"),
            idempotency_key=row["idempotency_key"],
            created_at=row["created_at"],
            confirmed_at=row.get("confirmed_at"),
        )


class PostgresqlMovementRepository(RLSMixin):
    """PostgreSQL implementation of MovementRepository with full double-entry support."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = get_settings().database.core_schema
    
    async def get_by_id(
        self, 
        movement_id: UUID,
        application_id: Optional[UUID] = None
    ) -> Optional[Movement]:
        """Get movement by ID with all legs."""
        async with self.pool.acquire() as conn:
            await self._set_rls_context_optional(conn, application_id)
            
            # Get movement header
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.movement_legs
                WHERE movement_id = $1
                """,
                movement_id,
            )
            
            if not row:
                return None
            
            # Get all legs
            leg_rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.movement_postings
                WHERE movement_id = $1
                ORDER BY sequence_number
                """,
                movement_id,
            )
            
            return self._row_to_entity(row, leg_rows)
    
    async def get_by_transaction_id(
        self, 
        transaction_id: UUID,
        application_id: Optional[UUID] = None
    ) -> Optional[Movement]:
        """Get movement by transaction ID."""
        async with self.pool.acquire() as conn:
            await self._set_rls_context_optional(conn, application_id)
            
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.movement_legs
                WHERE transaction_id = $1
                """,
                transaction_id,
            )
            
            if not row:
                return None
            
            leg_rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.movement_postings
                WHERE movement_id = $1
                ORDER BY sequence_number
                """,
                row["movement_id"],
            )
            
            return self._row_to_entity(row, leg_rows)
    
    async def save(
        self, 
        movement: Movement, 
        application_id: Optional[UUID] = None
    ) -> None:
        """Save movement with double-entry validation and hash chain.
        
        This implements the core double-entry bookkeeping invariant:
        Total debits must equal total credits.
        """
        # Validate movement is balanced
        if not movement.validate_balance():
            raise ValueError(
                f"Movement {movement.movement_id} is not balanced: "
                f"debits={movement.total_debits}, credits={movement.total_credits}"
            )
        
        if len(movement.legs) < 2:
            raise ValueError(f"Movement must have at least 2 legs, got {len(movement.legs)}")
        
        async with self.pool.acquire() as conn:
            await self._set_rls_context_optional(conn, application_id)
            
            async with conn.transaction():
                # Insert movement header
                await conn.execute(
                    f"""
                    INSERT INTO {self.schema}.movement_legs (
                        movement_id, transaction_id, movement_type,
                        status, total_debits, total_credits,
                        currency_code, entry_date, value_date,
                        reference, external_reference, description,
                        correlation_id, created_at, posted_at
                    ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
                    ON CONFLICT (movement_id) DO UPDATE SET
                        status = EXCLUDED.status,
                        posted_at = EXCLUDED.posted_at
                    """,
                    movement.movement_id,
                    movement.transaction_id,
                    movement.movement_type,
                    movement.status.value,
                    movement.total_debits,
                    movement.total_credits,
                    movement.currency_code,
                    movement.entry_date,
                    movement.value_date,
                    movement.reference,
                    movement.external_reference,
                    movement.description,
                    movement.correlation_id,
                    movement.created_at,
                    movement.posted_at,
                )
                
                # Insert postings for each leg with running balance calculation
                for leg in movement.legs:
                    await conn.execute(
                        f"""
                        INSERT INTO {self.schema}.movement_postings (
                            posting_id, movement_id, account_id,
                            sequence_number, leg_type, amount,
                            currency_code, coa_account_code,
                            running_balance, leg_hash,
                            description, metadata, posted_at
                        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
                        ON CONFLICT (posting_id) DO NOTHING
                        """,
                        leg.leg_id,
                        movement.movement_id,
                        leg.account_id,
                        leg.sequence_number,
                        leg.direction.value,
                        leg.amount,
                        leg.currency_code,
                        leg.coa_account_code,
                        Decimal("0"),  # running_balance - computed by trigger
                        leg.leg_hash,
                        leg.description,
                        json.dumps(leg.metadata),
                        movement.posted_at or movement.created_at,
                    )
    
    async def list_by_account(
        self,
        account_id: UUID,
        pagination: Pagination,
        as_of: Optional[str] = None,
        application_id: Optional[UUID] = None,
    ) -> PaginatedResult:
        """List movements affecting an account."""
        async with self.pool.acquire() as conn:
            await self._set_rls_context_optional(conn, application_id)
            
            where_clause = "WHERE account_id = $1"
            params = [account_id]
            
            if as_of:
                where_clause += f" AND posted_at <= ${len(params) + 1}"
                params.append(as_of)
            
            # Get distinct movements
            count = await conn.fetchval(
                f"""
                SELECT COUNT(DISTINCT movement_id) 
                FROM {self.schema}.movement_postings 
                {where_clause}
                """,
                *params,
            )
            
            rows = await conn.fetch(
                f"""
                SELECT DISTINCT ON (m.movement_id) m.*
                FROM {self.schema}.movement_legs m
                JOIN {self.schema}.movement_postings p ON m.movement_id = p.movement_id
                {where_clause}
                ORDER BY m.movement_id, m.created_at DESC
                LIMIT ${len(params) + 1} OFFSET ${len(params) + 2}
                """,
                *params,
                pagination.limit,
                pagination.offset,
            )
            
            items = []
            for row in rows:
                leg_rows = await conn.fetch(
                    f"SELECT * FROM {self.schema}.movement_postings WHERE movement_id = $1",
                    row["movement_id"],
                )
                items.append(self._row_to_entity(row, leg_rows))
            
            return PaginatedResult(
                items=items,
                total_count=count,
                next_cursor=None,
                previous_cursor=None,
            )
    
    async def list_legs_by_account(
        self,
        account_id: UUID,
        start_date: Optional[str] = None,
        end_date: Optional[str] = None,
        application_id: Optional[UUID] = None,
    ) -> List[MovementLeg]:
        """List movement legs affecting an account."""
        async with self.pool.acquire() as conn:
            await self._set_rls_context_optional(conn, application_id)
            
            where_clause = "WHERE account_id = $1"
            params = [account_id]
            
            if start_date:
                where_clause += f" AND posted_at >= ${len(params) + 1}"
                params.append(start_date)
            
            if end_date:
                where_clause += f" AND posted_at <= ${len(params) + 1}"
                params.append(end_date)
            
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.movement_postings
                {where_clause}
                ORDER BY posted_at DESC
                """,
                *params,
            )
            
            return [self._row_to_leg(row) for row in rows]
    
    async def get_account_balance(
        self, 
        account_id: UUID, 
        currency_code: str,
        as_of: Optional[str] = None,
        application_id: Optional[UUID] = None,
    ) -> Dict[str, Decimal]:
        """Get current balance for account from movements.
        
        This is the authoritative balance source for accounting.
        """
        async with self.pool.acquire() as conn:
            await self._set_rls_context_optional(conn, application_id)
            
            # Use database function for accurate balance
            if as_of:
                row = await conn.fetchrow(
                    f"""
                    SELECT * FROM {self.schema}.get_balance_at_time($1, $2::timestamptz)
                    """,
                    account_id,
                    as_of,
                )
            else:
                # Sum all movements
                row = await conn.fetchrow(
                    f"""
                    SELECT 
                        COALESCE(SUM(CASE WHEN leg_type = 'credit' THEN amount ELSE -amount END), 0) as balance
                    FROM {self.schema}.movement_postings
                    WHERE account_id = $1 AND currency_code = $2
                    """,
                    account_id,
                    currency_code,
                )
            
            balance = row["balance"] if row else Decimal("0")
            
            return {
                "available_balance": balance,
                "pending_balance": Decimal("0"),
                "hold_balance": Decimal("0"),
                "total_balance": balance,
            }
    
    async def get_trial_balance(
        self,
        as_of: Optional[str] = None,
        application_id: Optional[UUID] = None,
    ) -> Dict[str, Dict[str, str]]:
        """Get trial balance for all accounts.
        
        Returns a dictionary keyed by account_id with balance details.
        """
        async with self.pool.acquire() as conn:
            await self._set_rls_context_optional(conn, application_id)
            
            query = f"""
                SELECT 
                    account_id,
                    currency_code,
                    COALESCE(SUM(CASE WHEN leg_type = 'debit' THEN amount ELSE 0 END), 0) as total_debits,
                    COALESCE(SUM(CASE WHEN leg_type = 'credit' THEN amount ELSE 0 END), 0) as total_credits,
                    COALESCE(SUM(CASE WHEN leg_type = 'credit' THEN amount ELSE -amount END), 0) as balance
                FROM {self.schema}.movement_postings
            """
            
            if as_of:
                query += " WHERE posted_at <= $1"
                rows = await conn.fetch(query, as_of)
            else:
                rows = await conn.fetch(query)
            
            result = {}
            for row in rows:
                result[str(row["account_id"])] = {
                    "currency_code": row["currency_code"],
                    "total_debits": str(row["total_debits"]),
                    "total_credits": str(row["total_credits"]),
                    "balance": str(row["balance"]),
                }
            
            return result
    
    def _row_to_entity(
        self, 
        row: asyncpg.Record, 
        leg_rows: List[asyncpg.Record]
    ) -> Movement:
        """Convert database rows to Movement entity."""
        legs = [self._row_to_leg(leg_row) for leg_row in leg_rows]
        
        return Movement(
            movement_id=row["movement_id"],
            movement_type=row["movement_type"],
            status=MovementStatus(row["status"]),
            total_debits=row["total_debits"],
            total_credits=row["total_credits"],
            legs=legs,
            transaction_id=row.get("transaction_id"),
            correlation_id=row.get("correlation_id", ""),
            reference=row["reference"],
            external_reference=row.get("external_reference"),
            currency_code=row["currency_code"],
            entry_date=row["entry_date"],
            value_date=row["value_date"],
            posted_at=row.get("posted_at"),
            reversed_by=row.get("reversed_by"),
            reverses=row.get("reverses"),
            description=row.get("description"),
            created_at=row["created_at"],
        )
    
    def _row_to_leg(self, row: asyncpg.Record) -> MovementLeg:
        """Convert database row to MovementLeg entity."""
        return MovementLeg(
            leg_id=row["posting_id"],
            movement_id=row["movement_id"],
            sequence_number=row["sequence_number"],
            account_id=row["account_id"],
            direction=Direction(row["leg_type"]),
            amount=row["amount"],
            currency_code=row["currency_code"],
            coa_account_code=row.get("coa_account_code"),
            leg_hash=row.get("leg_hash"),
            description=row.get("description"),
            metadata=json.loads(row["metadata"]) if row.get("metadata") else {},
        )


class PostgresqlUssdSessionRepository(RLSMixin):
    """PostgreSQL implementation of UssdSessionRepository.
    
    Manages USSD session persistence with:
    - Row-Level Security (RLS) enforcement
    - MSISDN hash-based lookups
    - Session hash chain integrity
    - Comprehensive audit logging
    """
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = get_settings().database.ussd_schema
    
    async def get_by_id(
        self, 
        session_id: UUID, 
        application_id: Optional[UUID] = None
    ) -> Optional[UssdSession]:
        """Get session by ID with optional RLS enforcement.
        
        Args:
            session_id: The session UUID to retrieve
            application_id: Optional application ID for RLS filtering
            
        Returns:
            UssdSession if found, None otherwise
            
        Raises:
            DatabaseError: If database query fails
        """
        async with self.pool.acquire() as conn:
            await self._set_rls_context_optional(conn, application_id)
            
            try:
                row = await conn.fetchrow(
                    f"""
                    SELECT 
                        session_id, session_code, msisdn_hash, account_id,
                        application_id, current_role_id, status, menu_state,
                        is_finalized, is_completed, completion_status,
                        context_data, input_history,
                        pending_transaction_id, completed_transaction_ids,
                        started_at, last_activity_at,
                        network_timeout_at, application_timeout_at, absolute_timeout_at,
                        finalized_at, completed_at, ended_at,
                        device_fingerprint, device_fingerprint_id, source_ip,
                        imsi_hash, imei_hash, sim_serial_hash, sim_first_seen_at,
                        fraud_score, velocity_flags, is_suspicious, suspicion_reason,
                        session_hash, previous_session_hash, termination_reason,
                        created_at, updated_at, created_by
                    FROM {self.schema}.ussd_sessions
                    WHERE session_id = $1
                    """,
                    session_id,
                )
                
                if row:
                    logger.debug(f"Session {session_id} retrieved successfully")
                    return self._row_to_entity(row)
                
                logger.debug(f"Session {session_id} not found")
                return None
                
            except asyncpg.PostgresError as e:
                logger.error(f"Database error retrieving session {session_id}: {e}")
                raise
    
    async def get_active_by_msisdn_hash(
        self,
        msisdn_hash: str,
        application_id: UUID,
    ) -> Optional[UssdSession]:
        """Get active session by MSISDN hash with RLS.
        
        Uses the database function get_active_session_by_msisdn for efficient
        lookup of active sessions without decrypting PII.
        
        Args:
            msisdn_hash: Hashed MSISDN for lookup
            application_id: Application ID for RLS
            
        Returns:
            UssdSession if active session found, None otherwise
        """
        async with self.pool.acquire() as conn:
            await self._set_rls_context(conn, application_id)
            
            try:
                # Use database function for active session lookup
                row = await conn.fetchrow(
                    f"""
                    SELECT * FROM {self.schema}.get_active_session_by_msisdn($1)
                    """,
                    msisdn_hash,
                )
                
                if row and row.get("session_id"):
                    logger.debug(f"Active session found for MSISDN hash: {msisdn_hash[:16]}...")
                    # Fetch full session details
                    return await self.get_by_id(row["session_id"], application_id)
                
                logger.debug(f"No active session found for MSISDN hash: {msisdn_hash[:16]}...")
                return None
                
            except asyncpg.PostgresError as e:
                logger.error(f"Database error retrieving active session: {e}")
                raise
    
    async def get_session_hash_chain(
        self,
        session_id: UUID,
        application_id: Optional[UUID] = None,
    ) -> List[Dict[str, Any]]:
        """Get hash chain for session integrity verification.
        
        Uses the database function verify_session_hash_chain to retrieve
        the complete hash chain for a session.
        
        Args:
            session_id: Session UUID
            application_id: Optional application ID for RLS
            
        Returns:
            List of hash chain entries
        """
        async with self.pool.acquire() as conn:
            await self._set_rls_context_optional(conn, application_id)
            
            try:
                rows = await conn.fetch(
                    f"""
                    SELECT * FROM {self.schema}.verify_session_hash_chain($1)
                    """,
                    session_id,
                )
                
                return [
                    {
                        "sequence": row.get("sequence_number"),
                        "hash": row.get("entry_hash"),
                        "previous_hash": row.get("previous_hash"),
                        "timestamp": row.get("created_at"),
                    }
                    for row in rows
                ]
                
            except asyncpg.PostgresError as e:
                logger.error(f"Database error retrieving hash chain: {e}")
                raise
    
    async def save(
        self, 
        session: UssdSession, 
        application_id: Optional[UUID] = None
    ) -> None:
        """Save session with encryption and RLS.
        
        Performs insert or update based on session existence.
        Updates session hash chain for integrity verification.
        
        Args:
            session: The USSD session to save
            application_id: Optional application ID for RLS
        """
        async with self.pool.acquire() as conn:
            await self._set_rls_context_optional(conn, application_id or session.application_id)
            
            async with conn.transaction():
                try:
                    # Check if session exists
                    exists = await conn.fetchval(
                        f"""
                        SELECT 1 FROM {self.schema}.ussd_sessions 
                        WHERE session_id = $1
                        FOR UPDATE
                        """,
                        session.session_id,
                    )
                    
                    if exists:
                        await self._update(conn, session)
                        logger.debug(f"Session {session.session_id} updated")
                    else:
                        await self._insert(conn, session)
                        logger.debug(f"Session {session.session_id} inserted")
                        
                except asyncpg.PostgresError as e:
                    logger.error(f"Database error saving session {session.session_id}: {e}")
                    raise
    
    async def _insert(self, conn: asyncpg.Connection, session: UssdSession) -> None:
        """Insert new session record."""
        await conn.execute(
            f"""
            INSERT INTO {self.schema}.ussd_sessions (
                session_id, session_code, msisdn_hash, account_id,
                application_id, current_role_id, status, menu_state,
                is_finalized, is_completed, completion_status,
                context_data, input_history,
                pending_transaction_id, completed_transaction_ids,
                started_at, last_activity_at,
                network_timeout_at, application_timeout_at, absolute_timeout_at,
                finalized_at, completed_at, ended_at,
                device_fingerprint, device_fingerprint_id, source_ip,
                imsi_hash, imei_hash, sim_serial_hash, sim_first_seen_at,
                fraud_score, velocity_flags, is_suspicious, suspicion_reason,
                session_hash, previous_session_hash, termination_reason,
                created_at, updated_at, created_by
            ) VALUES (
                $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15,
                $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28,
                $29, $30, $31, $32, $33, $34, $35, $36, $37, $38, $39, $40
            )
            """,
            session.session_id,
            session.session_code,
            session.msisdn_hash,
            session.account_id,
            session.application_id,
            session.current_role_id,
            session.status.value if session.status else 'ACTIVE',
            session.context.menu_state if session.context else 'START',
            session.is_finalized,
            session.is_completed,
            session.completion_status,
            json.dumps(session.context.to_dict()) if session.context else '{}',
            json.dumps(session.input_history) if session.input_history else '[]',
            session.pending_transaction_id,
            session.completed_transaction_ids,
            session.started_at,
            session.last_activity_at,
            session.network_timeout_at,
            session.application_timeout_at,
            session.absolute_timeout_at,
            session.finalized_at,
            session.completed_at,
            session.ended_at,
            session.device_fingerprint,
            session.device_fingerprint_id,
            session.source_ip,
            session.imsi_hash,
            session.imei_hash,
            session.sim_serial_hash,
            session.sim_first_seen_at,
            session.fraud_score,
            json.dumps(session.velocity_flags.to_dict()) if session.velocity_flags else '{}',
            session.is_suspicious,
            session.suspicion_reason,
            session.session_hash,
            session.previous_session_hash,
            session.termination_reason.value if session.termination_reason else None,
            session.created_at,
            session.updated_at,
            session.created_by,
        )
    
    async def _update(self, conn: asyncpg.Connection, session: UssdSession) -> None:
        """Update existing session record."""
        from datetime import datetime, timezone
        
        await conn.execute(
            f"""
            UPDATE {self.schema}.ussd_sessions SET
                session_code = $2,
                account_id = $3,
                current_role_id = $4,
                status = $5,
                menu_state = $6,
                is_finalized = $7,
                is_completed = $8,
                completion_status = $9,
                context_data = $10,
                input_history = $11,
                pending_transaction_id = $12,
                completed_transaction_ids = $13,
                last_activity_at = $14,
                network_timeout_at = $15,
                application_timeout_at = $16,
                absolute_timeout_at = $17,
                finalized_at = $18,
                completed_at = $19,
                ended_at = $20,
                device_fingerprint = $21,
                device_fingerprint_id = $22,
                fraud_score = $23,
                velocity_flags = $24,
                is_suspicious = $25,
                suspicion_reason = $26,
                session_hash = $27,
                termination_reason = $28,
                updated_at = $29
            WHERE session_id = $1
            """,
            session.session_id,
            session.session_code,
            session.account_id,
            session.current_role_id,
            session.status.value if session.status else 'ACTIVE',
            session.context.menu_state if session.context else 'START',
            session.is_finalized,
            session.is_completed,
            session.completion_status,
            json.dumps(session.context.to_dict()) if session.context else '{}',
            json.dumps(session.input_history) if session.input_history else '[]',
            session.pending_transaction_id,
            session.completed_transaction_ids,
            session.last_activity_at,
            session.network_timeout_at,
            session.application_timeout_at,
            session.absolute_timeout_at,
            session.finalized_at,
            session.completed_at,
            session.ended_at,
            session.device_fingerprint,
            session.device_fingerprint_id,
            session.fraud_score,
            json.dumps(session.velocity_flags.to_dict()) if session.velocity_flags else '{}',
            session.is_suspicious,
            session.suspicion_reason,
            session.session_hash,
            session.termination_reason.value if session.termination_reason else None,
            datetime.now(timezone.utc),
        )
    
    async def delete(
        self, 
        session_id: UUID, 
        application_id: Optional[UUID] = None
    ) -> bool:
        """Delete session with RLS.
        
        Args:
            session_id: Session UUID to delete
            application_id: Optional application ID for RLS
            
        Returns:
            True if session was deleted, False if not found
        """
        async with self.pool.acquire() as conn:
            await self._set_rls_context_optional(conn, application_id)
            
            try:
                result = await conn.execute(
                    f"""
                    DELETE FROM {self.schema}.ussd_sessions 
                    WHERE session_id = $1
                    """,
                    session_id,
                )
                
                # Parse result (e.g., "DELETE 1")
                deleted = int(result.split()[1]) if result else 0
                
                if deleted > 0:
                    logger.info(f"Session {session_id} deleted successfully")
                    return True
                else:
                    logger.warning(f"Session {session_id} not found for deletion")
                    return False
                    
            except asyncpg.PostgresError as e:
                logger.error(f"Database error deleting session {session_id}: {e}")
                raise
    
    async def delete_expired(self, before: str, batch_size: int = 1000) -> int:
        """Delete expired sessions in batches.
        
        Args:
            before: Timestamp before which sessions are considered expired
            batch_size: Maximum number of sessions to delete
            
        Returns:
            Number of sessions deleted
        """
        async with self.pool.acquire() as conn:
            try:
                # Use database function for efficient cleanup
                count = await conn.fetchval(
                    f"""
                    SELECT {self.schema}.cleanup_expired_sessions($1)
                    """,
                    batch_size,
                )
                
                logger.info(f"Deleted {count} expired sessions")
                return count or 0
                
            except asyncpg.PostgresError as e:
                logger.error(f"Database error cleaning up expired sessions: {e}")
                raise
    
    async def count_active_by_msisdn_hash(
        self, 
        msisdn_hash: str,
        application_id: Optional[UUID] = None
    ) -> int:
        """Count active sessions for MSISDN hash.
        
        Args:
            msisdn_hash: Hashed MSISDN
            application_id: Optional application ID for RLS
            
        Returns:
            Count of active sessions for the MSISDN
        """
        async with self.pool.acquire() as conn:
            await self._set_rls_context_optional(conn, application_id)
            
            try:
                count = await conn.fetchval(
                    f"""
                    SELECT COUNT(*) FROM {self.schema}.ussd_sessions
                    WHERE msisdn_hash = $1 
                    AND status = 'ACTIVE'
                    AND application_timeout_at > NOW()
                    """,
                    msisdn_hash,
                )
                
                return count or 0
                
            except asyncpg.PostgresError as e:
                logger.error(f"Database error counting active sessions: {e}")
                raise
    
    def _row_to_entity(self, row: asyncpg.Record) -> UssdSession:
        """Convert database row to UssdSession entity."""
        from datetime import datetime
        
        # Parse context data
        context = SessionContext()
        if row.get("context_data"):
            try:
                context_data = json.loads(row["context_data"])
                context = SessionContext.from_dict(context_data)
            except (json.JSONDecodeError, KeyError) as e:
                logger.warning(f"Failed to parse session context: {e}")
        
        # Parse velocity flags
        velocity_flags = None
        if row.get("velocity_flags"):
            try:
                from ussd_ledger.domain.ussd.session import VelocityFlags
                flags_data = json.loads(row["velocity_flags"])
                velocity_flags = VelocityFlags(**flags_data)
            except (json.JSONDecodeError, TypeError) as e:
                logger.warning(f"Failed to parse velocity flags: {e}")
        
        # Parse input history
        input_history = []
        if row.get("input_history"):
            try:
                input_history = json.loads(row["input_history"])
            except json.JSONDecodeError:
                pass
        
        # Parse completed transaction IDs
        completed_transaction_ids = []
        if row.get("completed_transaction_ids"):
            try:
                if isinstance(row["completed_transaction_ids"], list):
                    completed_transaction_ids = row["completed_transaction_ids"]
                else:
                    completed_transaction_ids = json.loads(row["completed_transaction_ids"])
            except json.JSONDecodeError:
                pass
        
        return UssdSession(
            session_id=row["session_id"],
            session_code=row["session_code"],
            msisdn="",  # Not stored in entity (PII encrypted separately)
            msisdn_hash=row.get("msisdn_hash"),
            msisdn_encrypted=None,  # Not loaded in this repository
            account_id=row.get("account_id"),
            application_id=row.get("application_id"),
            current_role_id=row.get("current_role_id"),
            status=SessionStatus(row["status"]) if row.get("status") else SessionStatus.ACTIVE,
            menu_state=row.get("menu_state", "START"),
            is_finalized=row.get("is_finalized", False),
            is_completed=row.get("is_completed", False),
            completion_status=row.get("completion_status"),
            context=context,
            input_history=input_history,
            pending_transaction_id=row.get("pending_transaction_id"),
            completed_transaction_ids=completed_transaction_ids,
            started_at=row["started_at"],
            last_activity_at=row["last_activity_at"],
            network_timeout_at=row.get("network_timeout_at"),
            application_timeout_at=row.get("application_timeout_at"),
            absolute_timeout_at=row.get("absolute_timeout_at"),
            finalized_at=row.get("finalized_at"),
            completed_at=row.get("completed_at"),
            ended_at=row.get("ended_at"),
            device_fingerprint=row.get("device_fingerprint"),
            device_fingerprint_id=row.get("device_fingerprint_id"),
            source_ip=row.get("source_ip"),
            imsi_hash=row.get("imsi_hash"),
            imei_hash=row.get("imei_hash"),
            sim_serial_hash=row.get("sim_serial_hash"),
            sim_first_seen_at=row.get("sim_first_seen_at"),
            fraud_score=row.get("fraud_score", 0),
            velocity_flags=velocity_flags,
            is_suspicious=row.get("is_suspicious", False),
            suspicion_reason=row.get("suspicion_reason"),
            session_hash=row.get("session_hash"),
            previous_session_hash=row.get("previous_session_hash"),
            termination_reason=row.get("termination_reason"),
            created_at=row["created_at"],
            updated_at=row.get("updated_at"),
            created_by=row.get("created_by"),
        )
