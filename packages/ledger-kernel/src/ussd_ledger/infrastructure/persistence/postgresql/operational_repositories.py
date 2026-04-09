"""PostgreSQL operational repositories - Banking & Merchant Operations.

Implements repositories for:
- core_banking.* (accounts, customers, transactions)
- wallet.* (wallets, transactions, limits)
- merchant.* (merchants, terminals, settlements)
- mmo.* (mobile money operations)
- bank_integration.* (bank connections, transfers)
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


# =============================================================================
# Core Banking Repositories
# =============================================================================

class PostgresqlCoreBankingAccountRepository:
    """Repository for core_banking.customer_accounts."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core_banking"
    
    async def create_account(
        self,
        customer_id: UUID,
        account_number: str,
        account_type: str,  # savings, current, fixed_deposit
        currency_code: str,
        branch_code: str,
        opening_balance: Decimal = Decimal("0.00"),
        status: str = "active",
    ) -> UUID:
        """Create core banking account."""
        account_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.customer_accounts (
                    account_id, customer_id, account_number, account_type,
                    currency_code, branch_code, current_balance, available_balance,
                    hold_amount, status, opened_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $7, 0.00, $8, NOW())
                """,
                account_id, customer_id, account_number, account_type,
                currency_code, branch_code, opening_balance, status,
            )
        
        logger.info(f"Created core banking account: {account_number}")
        return account_id
    
    async def get_account(self, account_id: UUID) -> Optional[Dict[str, Any]]:
        """Get account by ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.customer_accounts WHERE account_id = $1",
                account_id,
            )
            return dict(row) if row else None
    
    async def get_account_by_number(self, account_number: str) -> Optional[Dict[str, Any]]:
        """Get account by account number."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.customer_accounts
                WHERE account_number = $1
                """,
                account_number,
            )
            return dict(row) if row else None
    
    async def update_balance(
        self,
        account_id: UUID,
        amount: Decimal,
        hold_amount: Optional[Decimal] = None,
    ) -> bool:
        """Update account balance."""
        async with self.pool.acquire() as conn:
            if hold_amount is not None:
                result = await conn.execute(
                    f"""
                    UPDATE {self.schema}.customer_accounts
                    SET current_balance = current_balance + $2,
                        hold_amount = hold_amount + $3,
                        available_balance = current_balance + $2 - hold_amount - $3,
                        updated_at = NOW()
                    WHERE account_id = $1
                    """,
                    account_id, amount, hold_amount,
                )
            else:
                result = await conn.execute(
                    f"""
                    UPDATE {self.schema}.customer_accounts
                    SET current_balance = current_balance + $2,
                        available_balance = available_balance + $2,
                        updated_at = NOW()
                    WHERE account_id = $1
                    """,
                    account_id, amount,
                )
            return "UPDATE 1" in result
    
    async def freeze_account(self, account_id: UUID, reason: str) -> bool:
        """Freeze account."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.customer_accounts
                SET status = 'frozen', frozen_reason = $2, frozen_at = NOW(), updated_at = NOW()
                WHERE account_id = $1
                """,
                account_id, reason,
            )
            return "UPDATE 1" in result
    
    async def unfreeze_account(self, account_id: UUID) -> bool:
        """Unfreeze account."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.customer_accounts
                SET status = 'active', frozen_reason = NULL, frozen_at = NULL, updated_at = NOW()
                WHERE account_id = $1
                """,
                account_id,
            )
            return "UPDATE 1" in result
    
    async def list_customer_accounts(
        self,
        customer_id: UUID,
        status: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """List customer accounts."""
        async with self.pool.acquire() as conn:
            query = f"SELECT * FROM {self.schema}.customer_accounts WHERE customer_id = $1"
            params = [customer_id]
            
            if status:
                query += f" AND status = ${len(params) + 1}"
                params.append(status)
            
            query += " ORDER BY opened_at DESC"
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]


class PostgresqlCoreBankingTransactionRepository:
    """Repository for core_banking.account_transactions."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core_banking"
    
    async def record_transaction(
        self,
        account_id: UUID,
        transaction_type: str,  # debit, credit
        amount: Decimal,
        currency_code: str,
        description: str,
        reference_number: str,
        channel: str,  # branch, atm, mobile, internet, ussd
        related_account: Optional[str] = None,
        value_date: Optional[datetime] = None,
    ) -> UUID:
        """Record core banking transaction."""
        tx_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.account_transactions (
                    transaction_id, account_id, transaction_type, amount,
                    currency_code, description, reference_number, channel,
                    related_account, value_date, status, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 'completed', NOW())
                """,
                tx_id, account_id, transaction_type, amount,
                currency_code, description, reference_number, channel,
                related_account, value_date or datetime.now(timezone.utc),
            )
        
        return tx_id
    
    async def get_transaction(self, transaction_id: UUID) -> Optional[Dict[str, Any]]:
        """Get transaction by ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.account_transactions WHERE transaction_id = $1",
                transaction_id,
            )
            return dict(row) if row else None
    
    async def list_account_transactions(
        self,
        account_id: UUID,
        start_date: Optional[datetime] = None,
        end_date: Optional[datetime] = None,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        """List account transactions."""
        async with self.pool.acquire() as conn:
            query = f"SELECT * FROM {self.schema}.account_transactions WHERE account_id = $1"
            params = [account_id]
            
            if start_date:
                query += f" AND created_at >= ${len(params) + 1}"
                params.append(start_date)
            
            if end_date:
                query += f" AND created_at <= ${len(params) + 1}"
                params.append(end_date)
            
            query += f" ORDER BY created_at DESC LIMIT ${len(params) + 1}"
            params.append(limit)
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]


# =============================================================================
# Wallet Repositories
# =============================================================================

class PostgresqlWalletRepository:
    """Repository for wallet.wallets - Digital wallet management."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "wallet"
    
    async def create_wallet(
        self,
        owner_id: UUID,
        owner_type: str,  # customer, merchant, agent
        wallet_type: str,  # standard, merchant, agent
        currency_code: str,
        daily_limit: Optional[Decimal] = None,
        monthly_limit: Optional[Decimal] = None,
    ) -> UUID:
        """Create digital wallet."""
        wallet_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.wallets (
                    wallet_id, owner_id, owner_type, wallet_type,
                    currency_code, balance, daily_limit, monthly_limit,
                    status, created_at
                ) VALUES ($1, $2, $3, $4, $5, 0.00, $6, $7, 'active', NOW())
                """,
                wallet_id, owner_id, owner_type, wallet_type,
                currency_code, daily_limit, monthly_limit,
            )
        
        logger.info(f"Created wallet: {wallet_id} for {owner_type}:{owner_id}")
        return wallet_id
    
    async def get_wallet(self, wallet_id: UUID) -> Optional[Dict[str, Any]]:
        """Get wallet by ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.wallets WHERE wallet_id = $1",
                wallet_id,
            )
            return dict(row) if row else None
    
    async def get_wallet_by_owner(
        self,
        owner_id: UUID,
        owner_type: str,
    ) -> Optional[Dict[str, Any]]:
        """Get wallet by owner."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.wallets
                WHERE owner_id = $1 AND owner_type = $2
                AND status = 'active'
                ORDER BY created_at DESC
                LIMIT 1
                """,
                owner_id, owner_type,
            )
            return dict(row) if row else None
    
    async def update_balance(
        self,
        wallet_id: UUID,
        amount: Decimal,
    ) -> bool:
        """Update wallet balance."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.wallets
                SET balance = balance + $2, updated_at = NOW()
                WHERE wallet_id = $1
                AND (balance + $2) >= 0
                """,
                wallet_id, amount,
            )
            return "UPDATE 1" in result
    
    async def freeze_wallet(self, wallet_id: UUID, reason: str) -> bool:
        """Freeze wallet."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.wallets
                SET status = 'frozen', updated_at = NOW()
                WHERE wallet_id = $1
                """,
                wallet_id,
            )
            return "UPDATE 1" in result
    
    async def update_limits(
        self,
        wallet_id: UUID,
        daily_limit: Optional[Decimal] = None,
        monthly_limit: Optional[Decimal] = None,
    ) -> bool:
        """Update wallet limits."""
        updates = []
        params = [wallet_id]
        
        if daily_limit is not None:
            updates.append(f"daily_limit = ${len(params) + 1}")
            params.append(daily_limit)
        
        if monthly_limit is not None:
            updates.append(f"monthly_limit = ${len(params) + 1}")
            params.append(monthly_limit)
        
        if not updates:
            return False
        
        updates.append("updated_at = NOW()")
        
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.wallets
                SET {', '.join(updates)}
                WHERE wallet_id = $1
                """,
                *params,
            )
            return "UPDATE 1" in result


class PostgresqlWalletTransactionRepository:
    """Repository for wallet.transactions - Wallet transaction history."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "wallet"
    
    async def record_transaction(
        self,
        wallet_id: UUID,
        transaction_type: str,  # deposit, withdrawal, transfer, payment
        amount: Decimal,
        currency_code: str,
        description: str,
        reference_id: Optional[str] = None,
        related_wallet_id: Optional[UUID] = None,
        metadata: Optional[Dict] = None,
    ) -> UUID:
        """Record wallet transaction."""
        tx_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.transactions (
                    transaction_id, wallet_id, transaction_type, amount,
                    currency_code, description, reference_id, related_wallet_id,
                    metadata, status, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'completed', NOW())
                """,
                tx_id, wallet_id, transaction_type, amount,
                currency_code, description, reference_id, related_wallet_id,
                json.dumps(metadata) if metadata else None,
            )
        
        return tx_id
    
    async def get_transaction(self, transaction_id: UUID) -> Optional[Dict[str, Any]]:
        """Get transaction by ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.transactions WHERE transaction_id = $1",
                transaction_id,
            )
            return dict(row) if row else None
    
    async def list_wallet_transactions(
        self,
        wallet_id: UUID,
        transaction_type: Optional[str] = None,
        start_date: Optional[datetime] = None,
        end_date: Optional[datetime] = None,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        """List wallet transactions."""
        async with self.pool.acquire() as conn:
            query = f"SELECT * FROM {self.schema}.transactions WHERE wallet_id = $1"
            params = [wallet_id]
            
            if transaction_type:
                query += f" AND transaction_type = ${len(params) + 1}"
                params.append(transaction_type)
            
            if start_date:
                query += f" AND created_at >= ${len(params) + 1}"
                params.append(start_date)
            
            if end_date:
                query += f" AND created_at <= ${len(params) + 1}"
                params.append(end_date)
            
            query += f" ORDER BY created_at DESC LIMIT ${len(params) + 1}"
            params.append(limit)
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]


# =============================================================================
# Merchant Repositories
# =============================================================================

class PostgresqlMerchantRepository:
    """Repository for merchant.merchants - Merchant management."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "merchant"
    
    async def create_merchant(
        self,
        merchant_name: str,
        business_type: str,
        registration_number: str,
        tax_id: str,
        contact_email: str,
        contact_phone: str,
        settlement_account: str,
        settlement_bank_code: str,
        mcc_code: str,  # Merchant Category Code
        settlement_frequency: str = "daily",  # daily, weekly, monthly
    ) -> UUID:
        """Create merchant."""
        merchant_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.merchants (
                    merchant_id, merchant_name, business_type, registration_number,
                    tax_id, contact_email, contact_phone, settlement_account,
                    settlement_bank_code, mcc_code, settlement_frequency,
                    status, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 'pending', NOW())
                """,
                merchant_id, merchant_name, business_type, registration_number,
                tax_id, contact_email, contact_phone, settlement_account,
                settlement_bank_code, mcc_code, settlement_frequency,
            )
        
        logger.info(f"Created merchant: {merchant_name} ({merchant_id})")
        return merchant_id
    
    async def get_merchant(self, merchant_id: UUID) -> Optional[Dict[str, Any]]:
        """Get merchant by ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.merchants WHERE merchant_id = $1",
                merchant_id,
            )
            return dict(row) if row else None
    
    async def get_merchant_by_registration(self, registration_number: str) -> Optional[Dict[str, Any]]:
        """Get merchant by registration number."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.merchants WHERE registration_number = $1",
                registration_number,
            )
            return dict(row) if row else None
    
    async def update_status(
        self,
        merchant_id: UUID,
        status: str,  # pending, active, suspended, terminated
        reason: Optional[str] = None,
    ) -> bool:
        """Update merchant status."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.merchants
                SET status = $2, status_reason = $3, updated_at = NOW()
                WHERE merchant_id = $1
                """,
                merchant_id, status, reason,
            )
            return "UPDATE 1" in result
    
    async def list_merchants(
        self,
        status: Optional[str] = None,
        business_type: Optional[str] = None,
        pagination: Optional[Pagination] = None,
    ) -> PaginatedResult:
        """List merchants."""
        async with self.pool.acquire() as conn:
            where_clause = "WHERE 1=1"
            params = []
            
            if status:
                where_clause += f" AND status = ${len(params) + 1}"
                params.append(status)
            
            if business_type:
                where_clause += f" AND business_type = ${len(params) + 1}"
                params.append(business_type)
            
            count = await conn.fetchval(
                f"SELECT COUNT(*) FROM {self.schema}.merchants {where_clause}",
                *params,
            )
            
            limit = pagination.limit if pagination else 50
            offset = pagination.offset if pagination else 0
            
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.merchants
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


class PostgresqlMerchantTerminalRepository:
    """Repository for merchant.terminals - POS terminal management."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "merchant"
    
    async def register_terminal(
        self,
        merchant_id: UUID,
        terminal_id: str,
        terminal_type: str,  # pos, mobile, web
        serial_number: str,
        model: str,
        location: Optional[str] = None,
    ) -> UUID:
        """Register merchant terminal."""
        terminal_uuid = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.terminals (
                    terminal_uuid, merchant_id, terminal_id, terminal_type,
                    serial_number, model, location, status, registered_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, 'active', NOW())
                """,
                terminal_uuid, merchant_id, terminal_id, terminal_type,
                serial_number, model, location,
            )
        
        return terminal_uuid
    
    async def get_terminal(self, terminal_uuid: UUID) -> Optional[Dict[str, Any]]:
        """Get terminal by UUID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.terminals WHERE terminal_uuid = $1",
                terminal_uuid,
            )
            return dict(row) if row else None
    
    async def get_terminal_by_id(self, terminal_id: str) -> Optional[Dict[str, Any]]:
        """Get terminal by terminal ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.terminals WHERE terminal_id = $1",
                terminal_id,
            )
            return dict(row) if row else None
    
    async def list_merchant_terminals(
        self,
        merchant_id: UUID,
        status: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """List merchant terminals."""
        async with self.pool.acquire() as conn:
            query = f"SELECT * FROM {self.schema}.terminals WHERE merchant_id = $1"
            params = [merchant_id]
            
            if status:
                query += f" AND status = ${len(params) + 1}"
                params.append(status)
            
            query += " ORDER BY registered_at DESC"
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]
    
    async def update_status(
        self,
        terminal_uuid: UUID,
        status: str,  # active, inactive, suspended, decommissioned
    ) -> bool:
        """Update terminal status."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.terminals
                SET status = $2, updated_at = NOW()
                WHERE terminal_uuid = $1
                """,
                terminal_uuid, status,
            )
            return "UPDATE 1" in result
    
    async def record_activity(self, terminal_uuid: UUID) -> bool:
        """Record terminal activity."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.terminals
                SET last_activity_at = NOW()
                WHERE terminal_uuid = $1
                """,
                terminal_uuid,
            )
            return "UPDATE 1" in result


class PostgresqlMerchantSettlementRepository:
    """Repository for merchant.settlements - Settlement processing."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "merchant"
    
    async def create_settlement(
        self,
        merchant_id: UUID,
        settlement_period_start: datetime,
        settlement_period_end: datetime,
        total_transactions: int,
        gross_amount: Decimal,
        fee_amount: Decimal,
        net_amount: Decimal,
        currency_code: str,
    ) -> UUID:
        """Create settlement batch."""
        settlement_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.settlements (
                    settlement_id, merchant_id, settlement_period_start,
                    settlement_period_end, total_transactions, gross_amount,
                    fee_amount, net_amount, currency_code, status, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'pending', NOW())
                """,
                settlement_id, merchant_id, settlement_period_start,
                settlement_period_end, total_transactions, gross_amount,
                fee_amount, net_amount, currency_code,
            )
        
        return settlement_id
    
    async def get_settlement(self, settlement_id: UUID) -> Optional[Dict[str, Any]]:
        """Get settlement by ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.settlements WHERE settlement_id = $1",
                settlement_id,
            )
            return dict(row) if row else None
    
    async def update_status(
        self,
        settlement_id: UUID,
        status: str,  # pending, processing, completed, failed
        reference_number: Optional[str] = None,
    ) -> bool:
        """Update settlement status."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.settlements
                SET status = $2, reference_number = $3, updated_at = NOW()
                WHERE settlement_id = $1
                """,
                settlement_id, status, reference_number,
            )
            return "UPDATE 1" in result
    
    async def mark_completed(
        self,
        settlement_id: UUID,
        settled_at: datetime,
        reference_number: str,
    ) -> bool:
        """Mark settlement as completed."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.settlements
                SET status = 'completed', settled_at = $2, reference_number = $3,
                    updated_at = NOW()
                WHERE settlement_id = $1
                """,
                settlement_id, settled_at, reference_number,
            )
            return "UPDATE 1" in result
    
    async def list_settlements(
        self,
        merchant_id: UUID,
        status: Optional[str] = None,
        pagination: Optional[Pagination] = None,
    ) -> PaginatedResult:
        """List merchant settlements."""
        async with self.pool.acquire() as conn:
            where_clause = "WHERE merchant_id = $1"
            params = [merchant_id]
            
            if status:
                where_clause += f" AND status = ${len(params) + 1}"
                params.append(status)
            
            count = await conn.fetchval(
                f"SELECT COUNT(*) FROM {self.schema}.settlements {where_clause}",
                *params,
            )
            
            limit = pagination.limit if pagination else 50
            offset = pagination.offset if pagination else 0
            
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.settlements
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


# =============================================================================
# Mobile Money Operator Repositories
# =============================================================================

class PostgresqlMmoTransactionRepository:
    """Repository for mmo.transactions - Mobile money operations."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "mmo"
    
    async def record_transaction(
        self,
        mmo_code: str,  # e.g., 'MPESA', 'MTN', 'AIRTEL'
        transaction_type: str,  # deposit, withdrawal, transfer, payment
        external_transaction_id: str,
        msisdn: str,
        amount: Decimal,
        currency_code: str,
        status: str = "pending",
        reference: Optional[str] = None,
        metadata: Optional[Dict] = None,
    ) -> UUID:
        """Record MMO transaction."""
        transaction_uuid = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.transactions (
                    transaction_id, mmo_code, transaction_type, external_transaction_id,
                    msisdn, amount, currency_code, status, reference,
                    metadata, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NOW())
                """,
                transaction_uuid, mmo_code, transaction_type, external_transaction_id,
                msisdn, amount, currency_code, status, reference,
                json.dumps(metadata) if metadata else None,
            )
        
        return transaction_uuid
    
    async def get_transaction(self, transaction_id: UUID) -> Optional[Dict[str, Any]]:
        """Get transaction by ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.transactions WHERE transaction_id = $1",
                transaction_id,
            )
            return dict(row) if row else None
    
    async def get_by_external_id(
        self,
        mmo_code: str,
        external_transaction_id: str,
    ) -> Optional[Dict[str, Any]]:
        """Get transaction by external ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.transactions
                WHERE mmo_code = $1 AND external_transaction_id = $2
                """,
                mmo_code, external_transaction_id,
            )
            return dict(row) if row else None
    
    async def update_status(
        self,
        transaction_id: UUID,
        status: str,  # pending, success, failed, reversed
        status_message: Optional[str] = None,
        external_reference: Optional[str] = None,
    ) -> bool:
        """Update transaction status."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.transactions
                SET status = $2, status_message = $3, external_reference = $4,
                    updated_at = NOW()
                WHERE transaction_id = $1
                """,
                transaction_id, status, status_message, external_reference,
            )
            return "UPDATE 1" in result
    
    async def list_transactions(
        self,
        mmo_code: Optional[str] = None,
        msisdn: Optional[str] = None,
        status: Optional[str] = None,
        start_date: Optional[datetime] = None,
        end_date: Optional[datetime] = None,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        """List MMO transactions."""
        async with self.pool.acquire() as conn:
            query = f"SELECT * FROM {self.schema}.transactions WHERE 1=1"
            params = []
            
            if mmo_code:
                query += f" AND mmo_code = ${len(params) + 1}"
                params.append(mmo_code)
            
            if msisdn:
                query += f" AND msisdn = ${len(params) + 1}"
                params.append(msisdn)
            
            if status:
                query += f" AND status = ${len(params) + 1}"
                params.append(status)
            
            if start_date:
                query += f" AND created_at >= ${len(params) + 1}"
                params.append(start_date)
            
            if end_date:
                query += f" AND created_at <= ${len(params) + 1}"
                params.append(end_date)
            
            query += f" ORDER BY created_at DESC LIMIT ${len(params) + 1}"
            params.append(limit)
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]


# =============================================================================
# Bank Integration Repositories
# =============================================================================

class PostgresqlBankConnectionRepository:
    """Repository for bank_integration.connections - Bank API connections."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "bank_integration"
    
    async def register_connection(
        self,
        bank_code: str,
        bank_name: str,
        api_base_url: str,
        auth_type: str,  # oauth2, api_key, certificate
        api_key: Optional[str] = None,
        client_id: Optional[str] = None,
        client_secret: Optional[str] = None,
        certificate_path: Optional[str] = None,
        is_active: bool = True,
    ) -> UUID:
        """Register bank connection."""
        connection_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.connections (
                    connection_id, bank_code, bank_name, api_base_url,
                    auth_type, api_key, client_id, client_secret,
                    certificate_path, is_active, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NOW())
                """,
                connection_id, bank_code, bank_name, api_base_url,
                auth_type, api_key, client_id, client_secret,
                certificate_path, is_active,
            )
        
        return connection_id
    
    async def get_connection(self, connection_id: UUID) -> Optional[Dict[str, Any]]:
        """Get connection by ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.connections WHERE connection_id = $1",
                connection_id,
            )
            return dict(row) if row else None
    
    async def get_connection_by_bank(self, bank_code: str) -> Optional[Dict[str, Any]]:
        """Get connection by bank code."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.connections
                WHERE bank_code = $1 AND is_active = true
                ORDER BY created_at DESC
                LIMIT 1
                """,
                bank_code,
            )
            return dict(row) if row else None
    
    async def update_connection(
        self,
        connection_id: UUID,
        **kwargs,
    ) -> bool:
        """Update bank connection."""
        allowed_fields = [
            "api_base_url", "api_key", "client_id", "client_secret",
            "certificate_path", "is_active"
        ]
        
        updates = []
        params = [connection_id]
        
        for key, value in kwargs.items():
            if key in allowed_fields and value is not None:
                updates.append(f"{key} = ${len(params) + 1}")
                params.append(value)
        
        if not updates:
            return False
        
        updates.append("updated_at = NOW()")
        
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.connections
                SET {', '.join(updates)}
                WHERE connection_id = $1
                """,
                *params,
            )
            return "UPDATE 1" in result


class PostgresqlBankTransferRepository:
    """Repository for bank_integration.transfers - Inter-bank transfers."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "bank_integration"
    
    async def create_transfer(
        self,
        connection_id: UUID,
        source_account: str,
        destination_bank_code: str,
        destination_account: str,
        destination_account_name: str,
        amount: Decimal,
        currency_code: str,
        transfer_type: str,  # rtgs, ach, swift
        reference: str,
        description: Optional[str] = None,
    ) -> UUID:
        """Create bank transfer."""
        transfer_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.transfers (
                    transfer_id, connection_id, source_account,
                    destination_bank_code, destination_account,
                    destination_account_name, amount, currency_code,
                    transfer_type, reference, description, status, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 'pending', NOW())
                """,
                transfer_id, connection_id, source_account,
                destination_bank_code, destination_account,
                destination_account_name, amount, currency_code,
                transfer_type, reference, description,
            )
        
        return transfer_id
    
    async def get_transfer(self, transfer_id: UUID) -> Optional[Dict[str, Any]]:
        """Get transfer by ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.transfers WHERE transfer_id = $1",
                transfer_id,
            )
            return dict(row) if row else None
    
    async def update_status(
        self,
        transfer_id: UUID,
        status: str,  # pending, processing, completed, failed, reversed
        external_reference: Optional[str] = None,
        status_message: Optional[str] = None,
    ) -> bool:
        """Update transfer status."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.transfers
                SET status = $2, external_reference = $3, status_message = $4,
                    updated_at = NOW()
                WHERE transfer_id = $1
                """,
                transfer_id, status, external_reference, status_message,
            )
            return "UPDATE 1" in result
    
    async def mark_completed(
        self,
        transfer_id: UUID,
        external_reference: str,
        settled_at: datetime,
    ) -> bool:
        """Mark transfer as completed."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.transfers
                SET status = 'completed', external_reference = $2,
                    settled_at = $3, updated_at = NOW()
                WHERE transfer_id = $1
                """,
                transfer_id, external_reference, settled_at,
            )
            return "UPDATE 1" in result
    
    async def list_transfers(
        self,
        connection_id: Optional[UUID] = None,
        status: Optional[str] = None,
        start_date: Optional[datetime] = None,
        end_date: Optional[datetime] = None,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        """List bank transfers."""
        async with self.pool.acquire() as conn:
            query = f"SELECT * FROM {self.schema}.transfers WHERE 1=1"
            params = []
            
            if connection_id:
                query += f" AND connection_id = ${len(params) + 1}"
                params.append(connection_id)
            
            if status:
                query += f" AND status = ${len(params) + 1}"
                params.append(status)
            
            if start_date:
                query += f" AND created_at >= ${len(params) + 1}"
                params.append(start_date)
            
            if end_date:
                query += f" AND created_at <= ${len(params) + 1}"
                params.append(end_date)
            
            query += f" ORDER BY created_at DESC LIMIT ${len(params) + 1}"
            params.append(limit)
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]


__all__ = [
    # Core Banking
    "PostgresqlCoreBankingAccountRepository",
    "PostgresqlCoreBankingTransactionRepository",
    # Wallet
    "PostgresqlWalletRepository",
    "PostgresqlWalletTransactionRepository",
    # Merchant
    "PostgresqlMerchantRepository",
    "PostgresqlMerchantTerminalRepository",
    "PostgresqlMerchantSettlementRepository",
    # MMO
    "PostgresqlMmoTransactionRepository",
    # Bank Integration
    "PostgresqlBankConnectionRepository",
    "PostgresqlBankTransferRepository",
]
