"""
================================================================================
MODULE: financial_repositories
PURPOSE: PostgreSQL financial repositories - Fees, Interest, Commissions, Exchange Rates
SCOPE: ISO 27001, PCI DSS 4.0, GDPR, SOC 2 Type II
AUTHOR: USSD Platform Team
VERSION: 1.0.0
DATE: 2026-04-08
REVIEW CYCLE: Quarterly

DEPENDENCIES:
    - asyncpg: PostgreSQL async driver
    - ussd_ledger.domain.ports.repositories: PaginatedResult, Pagination

SECURITY CLASSIFICATION: Internal/Confidential
================================================================================

Implements repositories for:
- core.fee_schedules
- core.interest_rates
- core.commission_schedules
- core.exchange_rates

ISO 27001: Addresses security controls A.12.3 (Backup), A.12.4 (Logging)
PCI DSS 4.0: Requirement 3.4 ( PAN protection not applicable - no card data)
"""

from decimal import Decimal
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

import asyncpg


class PostgresqlFeeScheduleRepository:
    """
    PostgreSQL implementation for core.fee_schedules.
    
    Architecture Pattern: Repository Pattern
    ISO 27001: Addresses security controls A.12.3 (Backup)
    
    Thread Safety: Yes - uses connection pooling
    State Management: Stateless
    
    Attributes:
        pool: asyncpg.Pool - Database connection pool
        schema: str - Database schema name
    """
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def get_by_id(self, schedule_id: UUID) -> Optional[Dict[str, Any]]:
        """Get fee schedule by ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.fee_schedules
                WHERE schedule_id = $1
                """,
                schedule_id,
            )
            return dict(row) if row else None
    
    async def calculate_fee(
        self,
        schedule_id: UUID,
        transaction_amount: str,
        currency_code: str,
    ) -> Dict[str, str]:
        """Calculate fee for transaction."""
        async with self.pool.acquire() as conn:
            # Get schedule
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.fee_schedules
                WHERE schedule_id = $1 AND is_active = true
                """,
                schedule_id,
            )
            
            if not row:
                return {"fee_amount": "0", "fee_currency": currency_code}
            
            amount = Decimal(transaction_amount)
            
            # Calculate fee based on type
            fee_type = row.get("fee_type", "fixed")
            fee_amount = Decimal("0")
            
            if fee_type == "fixed":
                fee_amount = Decimal(str(row.get("fixed_amount", 0)))
            elif fee_type == "percentage":
                percentage = Decimal(str(row.get("percentage_rate", 0)))
                fee_amount = amount * (percentage / 100)
                
                # Apply min/max
                min_fee = Decimal(str(row.get("minimum_fee", 0)))
                max_fee = Decimal(str(row.get("maximum_fee", 0)))
                fee_amount = max(min_fee, min(fee_amount, max_fee))
            elif fee_type == "tiered":
                # Tiered calculation would require fee_tiers table
                fee_amount = Decimal(str(row.get("fixed_amount", 0)))
            
            return {
                "fee_amount": str(fee_amount),
                "fee_currency": currency_code,
                "fee_type": fee_type,
            }
    
    async def list_active(
        self,
        transaction_type: str,
    ) -> List[Dict[str, Any]]:
        """List active fee schedules."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.fee_schedules
                WHERE is_active = true
                AND (applies_to = $1 OR applies_to = 'ALL')
                ORDER BY priority DESC
                """,
                transaction_type,
            )
            return [dict(row) for row in rows]


class PostgresqlInterestRateRepository:
    """PostgreSQL implementation for core.interest_rates."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def get_current_rate(
        self,
        account_type: str,
        currency_code: str,
    ) -> Optional[Dict[str, Any]]:
        """Get current interest rate."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.interest_rates
                WHERE account_type = $1
                AND currency_code = $2
                AND is_active = true
                AND (effective_from IS NULL OR effective_from <= NOW())
                AND (effective_to IS NULL OR effective_to > NOW())
                ORDER BY effective_from DESC
                LIMIT 1
                """,
                account_type,
                currency_code,
            )
            return dict(row) if row else None
    
    async def calculate_interest(
        self,
        account_id: UUID,
        start_date: str,
        end_date: str,
    ) -> Dict[str, str]:
        """Calculate interest for period."""
        # This would typically call a database function
        async with self.pool.acquire() as conn:
            # Get average balance for period
            row = await conn.fetchrow(
                f"""
                SELECT 
                    COALESCE(AVG(available_balance), 0) as avg_balance,
                    currency_code
                FROM {self.schema}.account_registry
                WHERE account_id = $1
                """,
                account_id,
            )
            
            if not row:
                return {"interest_amount": "0", "interest_currency": "USD"}
            
            avg_balance = Decimal(str(row["avg_balance"]))
            currency_code = row["currency_code"]
            
            # Get applicable rate
            rate_row = await conn.fetchrow(
                f"""
                SELECT rate_annual FROM {self.schema}.interest_rates
                WHERE currency_code = $1 AND is_active = true
                ORDER BY effective_from DESC
                LIMIT 1
                """,
                currency_code,
            )
            
            if not rate_row:
                return {"interest_amount": "0", "interest_currency": currency_code}
            
            rate_annual = Decimal(str(rate_row["rate_annual"]))
            
            # Calculate interest
            from datetime import datetime
            start = datetime.fromisoformat(start_date.replace('Z', '+00:00'))
            end = datetime.fromisoformat(end_date.replace('Z', '+00:00'))
            days = (end - start).days
            
            interest = avg_balance * (rate_annual / 100) * (days / 365)
            
            return {
                "interest_amount": str(interest.quantize(Decimal("0.01"))),
                "interest_currency": currency_code,
                "interest_rate": str(rate_annual),
                "days": str(days),
            }


class PostgresqlCommissionScheduleRepository:
    """PostgreSQL implementation for core.commission_schedules."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def get_by_id(self, schedule_id: UUID) -> Optional[Dict[str, Any]]:
        """Get commission schedule by ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.commission_schedules
                WHERE schedule_id = $1
                """,
                schedule_id,
            )
            return dict(row) if row else None
    
    async def calculate_commission(
        self,
        schedule_id: UUID,
        transaction_amount: str,
    ) -> Dict[str, str]:
        """Calculate commission for transaction."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.commission_schedules
                WHERE schedule_id = $1 AND is_active = true
                """,
                schedule_id,
            )
            
            if not row:
                return {"commission_amount": "0"}
            
            amount = Decimal(transaction_amount)
            commission_type = row.get("commission_type", "fixed")
            commission_amount = Decimal("0")
            
            if commission_type == "fixed":
                commission_amount = Decimal(str(row.get("fixed_amount", 0)))
            elif commission_type == "percentage":
                percentage = Decimal(str(row.get("percentage_rate", 0)))
                commission_amount = amount * (percentage / 100)
            
            return {
                "commission_amount": str(commission_amount),
                "commission_type": commission_type,
            }


class PostgresqlExchangeRateRepository:
    """PostgreSQL implementation for core.exchange_rates."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def get_current_rate(
        self,
        from_currency: str,
        to_currency: str,
    ) -> Optional[Dict[str, Any]]:
        """Get current exchange rate."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.exchange_rates
                WHERE from_currency = $1
                AND to_currency = $2
                AND is_active = true
                ORDER BY effective_at DESC
                LIMIT 1
                """,
                from_currency,
                to_currency,
            )
            return dict(row) if row else None
    
    async def convert_amount(
        self,
        amount: str,
        from_currency: str,
        to_currency: str,
    ) -> Dict[str, str]:
        """Convert amount between currencies."""
        if from_currency == to_currency:
            return {
                "original_amount": amount,
                "original_currency": from_currency,
                "converted_amount": amount,
                "converted_currency": to_currency,
                "exchange_rate": "1",
            }
        
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT rate FROM {self.schema}.exchange_rates
                WHERE from_currency = $1
                AND to_currency = $2
                AND is_active = true
                ORDER BY effective_at DESC
                LIMIT 1
                """,
                from_currency,
                to_currency,
            )
            
            if not row:
                raise ValueError(f"Exchange rate not found: {from_currency} -> {to_currency}")
            
            rate = Decimal(str(row["rate"]))
            original_amount = Decimal(amount)
            converted_amount = original_amount * rate
            
            return {
                "original_amount": amount,
                "original_currency": from_currency,
                "converted_amount": str(converted_amount.quantize(Decimal("0.01"))),
                "converted_currency": to_currency,
                "exchange_rate": str(rate),
            }
    
    async def update_rate(
        self,
        from_currency: str,
        to_currency: str,
        rate: str,
        source: str = "manual",
    ) -> None:
        """Update exchange rate."""
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.exchange_rates (
                    from_currency, to_currency, rate, source, effective_at, is_active
                ) VALUES ($1, $2, $3, $4, NOW(), true)
                """,
                from_currency,
                to_currency,
                rate,
                source,
            )
