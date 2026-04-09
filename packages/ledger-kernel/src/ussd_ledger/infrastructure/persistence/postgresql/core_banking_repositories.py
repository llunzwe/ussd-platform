"""PostgreSQL core banking repositories - Account Management & Banking Operations.

Implements repositories for critical CORE schema tables:
- account_balances, account_limits, accounts
- kyc_verifications, aml_alerts, sanctions_screenings
- liquidity_positions, virtual_accounts
- account_status_history, account_hierarchy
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


class PostgresqlAccountRepository:
    """Repository for accounts - Core account master data."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def create_account(
        self,
        account_number: str,
        account_type: str,  # savings, current, fixed_deposit, loan
        currency_code: str,
        customer_id: UUID,
        branch_code: str,
        status: str = "active",
        opened_at: Optional[datetime] = None,
    ) -> UUID:
        """Create core account."""
        account_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.accounts (
                    account_id, account_number, account_type, currency_code,
                    customer_id, branch_code, status, opened_at, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, COALESCE($8, NOW()), NOW())
                """,
                account_id, account_number, account_type, currency_code,
                customer_id, branch_code, status, opened_at,
            )
        
        logger.info(f"Created account: {account_number} ({account_id})")
        return account_id
    
    async def get_account(self, account_id: UUID) -> Optional[Dict[str, Any]]:
        """Get account by ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.accounts WHERE account_id = $1",
                account_id,
            )
            return dict(row) if row else None
    
    async def get_account_by_number(self, account_number: str) -> Optional[Dict[str, Any]]:
        """Get account by account number."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.accounts WHERE account_number = $1",
                account_number,
            )
            return dict(row) if row else None
    
    async def update_status(
        self,
        account_id: UUID,
        status: str,  # active, inactive, frozen, closed
        reason: Optional[str] = None,
    ) -> bool:
        """Update account status."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.accounts
                SET status = $2, status_reason = $3, updated_at = NOW()
                WHERE account_id = $1
                """,
                account_id, status, reason,
            )
            return "UPDATE 1" in result
    
    async def list_customer_accounts(
        self,
        customer_id: UUID,
        status: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """List customer accounts."""
        async with self.pool.acquire() as conn:
            query = f"SELECT * FROM {self.schema}.accounts WHERE customer_id = $1"
            params = [customer_id]
            
            if status:
                query += f" AND status = ${len(params) + 1}"
                params.append(status)
            
            query += " ORDER BY opened_at DESC"
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]
    
    async def search_accounts(
        self,
        account_number: Optional[str] = None,
        account_type: Optional[str] = None,
        status: Optional[str] = None,
        branch_code: Optional[str] = None,
        pagination: Optional[Pagination] = None,
    ) -> PaginatedResult:
        """Search accounts."""
        async with self.pool.acquire() as conn:
            where_clause = "WHERE 1=1"
            params = []
            
            if account_number:
                where_clause += f" AND account_number ILIKE ${len(params) + 1}"
                params.append(f"%{account_number}%")
            
            if account_type:
                where_clause += f" AND account_type = ${len(params) + 1}"
                params.append(account_type)
            
            if status:
                where_clause += f" AND status = ${len(params) + 1}"
                params.append(status)
            
            if branch_code:
                where_clause += f" AND branch_code = ${len(params) + 1}"
                params.append(branch_code)
            
            count = await conn.fetchval(
                f"SELECT COUNT(*) FROM {self.schema}.accounts {where_clause}",
                *params,
            )
            
            limit = pagination.limit if pagination else 50
            offset = pagination.offset if pagination else 0
            
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.accounts
                {where_clause}
                ORDER BY opened_at DESC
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


class PostgresqlAccountBalanceRepository:
    """Repository for account_balances - Real-time balance tracking."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def initialize_balance(
        self,
        account_id: UUID,
        currency_code: str,
        opening_balance: Decimal = Decimal("0.00"),
    ) -> UUID:
        """Initialize account balance record."""
        balance_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.account_balances (
                    balance_id, account_id, currency_code,
                    current_balance, available_balance, hold_amount,
                    last_updated_at, created_at
                ) VALUES ($1, $2, $3, $4, $4, 0.00, NOW(), NOW())
                ON CONFLICT (account_id, currency_code) DO NOTHING
                """,
                balance_id, account_id, currency_code, opening_balance,
            )
        
        return balance_id
    
    async def get_balance(
        self,
        account_id: UUID,
        currency_code: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """Get account balance."""
        async with self.pool.acquire() as conn:
            if currency_code:
                row = await conn.fetchrow(
                    f"""
                    SELECT * FROM {self.schema}.account_balances
                    WHERE account_id = $1 AND currency_code = $2
                    """,
                    account_id, currency_code,
                )
            else:
                row = await conn.fetchrow(
                    f"""
                    SELECT * FROM {self.schema}.account_balances
                    WHERE account_id = $1
                    ORDER BY last_updated_at DESC
                    LIMIT 1
                    """,
                    account_id,
                )
            return dict(row) if row else None
    
    async def update_balance(
        self,
        account_id: UUID,
        currency_code: str,
        amount: Decimal,
        update_type: str = "current",  # current, available, hold
    ) -> bool:
        """Update account balance."""
        async with self.pool.acquire() as conn:
            if update_type == "current":
                result = await conn.execute(
                    f"""
                    UPDATE {self.schema}.account_balances
                    SET current_balance = current_balance + $3,
                        available_balance = available_balance + $3,
                        last_updated_at = NOW()
                    WHERE account_id = $1 AND currency_code = $2
                    AND (current_balance + $3) >= 0
                    """,
                    account_id, currency_code, amount,
                )
            elif update_type == "hold":
                result = await conn.execute(
                    f"""
                    UPDATE {self.schema}.account_balances
                    SET hold_amount = hold_amount + $3,
                        available_balance = available_balance - $3,
                        last_updated_at = NOW()
                    WHERE account_id = $1 AND currency_code = $2
                    AND (hold_amount + $3) >= 0
                    AND (available_balance - $3) >= 0
                    """,
                    account_id, currency_code, amount,
                )
            else:
                return False
            
            return "UPDATE 1" in result
    
    async def place_hold(
        self,
        account_id: UUID,
        currency_code: str,
        hold_amount: Decimal,
        hold_reason: str,
        hold_expires_at: Optional[datetime] = None,
    ) -> UUID:
        """Place hold on account balance."""
        hold_id = uuid4()
        
        async with self.pool.acquire() as conn:
            # Insert hold record
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.balance_holds (
                    hold_id, account_id, currency_code, hold_amount,
                    hold_reason, hold_expires_at, status, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, 'active', NOW())
                """,
                hold_id, account_id, currency_code, hold_amount,
                hold_reason, hold_expires_at,
            )
            
            # Update available balance
            await conn.execute(
                f"""
                UPDATE {self.schema}.account_balances
                SET hold_amount = hold_amount + $3,
                    available_balance = available_balance - $3,
                    last_updated_at = NOW()
                WHERE account_id = $1 AND currency_code = $2
                AND (available_balance - $3) >= 0
                """,
                account_id, currency_code, hold_amount,
            )
        
        return hold_id
    
    async def release_hold(self, hold_id: UUID) -> bool:
        """Release balance hold."""
        async with self.pool.acquire() as conn:
            # Get hold details
            hold = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.balance_holds
                WHERE hold_id = $1 AND status = 'active'
                """,
                hold_id,
            )
            
            if not hold:
                return False
            
            # Release hold
            await conn.execute(
                f"""
                UPDATE {self.schema}.balance_holds
                SET status = 'released', released_at = NOW()
                WHERE hold_id = $1
                """,
                hold_id,
            )
            
            # Restore available balance
            await conn.execute(
                f"""
                UPDATE {self.schema}.account_balances
                SET hold_amount = hold_amount - $3,
                    available_balance = available_balance + $3,
                    last_updated_at = NOW()
                WHERE account_id = $1 AND currency_code = $2
                """,
                hold["account_id"], hold["currency_code"], hold["hold_amount"],
            )
            
            return True


class PostgresqlAccountLimitRepository:
    """Repository for account_limits - Account restrictions & limits."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def set_limit(
        self,
        account_id: UUID,
        limit_type: str,  # daily_transfer, monthly_withdrawal, single_transaction
        limit_amount: Decimal,
        currency_code: str,
        period: Optional[str] = None,  # daily, weekly, monthly
        effective_from: Optional[datetime] = None,
        effective_to: Optional[datetime] = None,
    ) -> UUID:
        """Set account limit."""
        limit_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.account_limits (
                    limit_id, account_id, limit_type, limit_amount,
                    currency_code, period, effective_from, effective_to,
                    is_active, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, COALESCE($7, NOW()), $8, true, NOW())
                ON CONFLICT (account_id, limit_type, currency_code) DO UPDATE
                SET limit_amount = EXCLUDED.limit_amount,
                    period = EXCLUDED.period,
                    effective_from = EXCLUDED.effective_from,
                    effective_to = EXCLUDED.effective_to,
                    updated_at = NOW()
                """,
                limit_id, account_id, limit_type, limit_amount,
                currency_code, period, effective_from, effective_to,
            )
        
        return limit_id
    
    async def get_limits(
        self,
        account_id: UUID,
        limit_type: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Get account limits."""
        async with self.pool.acquire() as conn:
            query = f"""
                SELECT * FROM {self.schema}.account_limits
                WHERE account_id = $1
                AND is_active = true
                AND (effective_to IS NULL OR effective_to > NOW())
            """
            params = [account_id]
            
            if limit_type:
                query += f" AND limit_type = ${len(params) + 1}"
                params.append(limit_type)
            
            query += " ORDER BY created_at DESC"
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]
    
    async def check_limit(
        self,
        account_id: UUID,
        limit_type: str,
        amount: Decimal,
        currency_code: str,
    ) -> Dict[str, Any]:
        """Check if transaction exceeds limit."""
        async with self.pool.acquire() as conn:
            limit = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.account_limits
                WHERE account_id = $1
                AND limit_type = $2
                AND currency_code = $3
                AND is_active = true
                AND (effective_to IS NULL OR effective_to > NOW())
                ORDER BY effective_from DESC
                LIMIT 1
                """,
                account_id, limit_type, currency_code,
            )
            
            if not limit:
                return {"allowed": True, "reason": "No limit set"}
            
            # Get current period usage
            period = limit.get("period", "daily")
            period_start = self._get_period_start(period)
            
            used = await conn.fetchval(
                f"""
                SELECT COALESCE(SUM(amount), 0)
                FROM {self.schema}.limit_usage_log
                WHERE account_id = $1
                AND limit_type = $2
                AND currency_code = $3
                AND created_at >= $4
                """,
                account_id, limit_type, currency_code, period_start,
            )
            
            limit_amount = limit["limit_amount"]
            remaining = limit_amount - used
            
            return {
                "allowed": (used + amount) <= limit_amount,
                "limit_amount": limit_amount,
                "current_usage": used,
                "remaining": remaining,
                "requested": amount,
                "period": period,
            }
    
    def _get_period_start(self, period: str) -> datetime:
        """Get start of period."""
        now = datetime.now(timezone.utc)
        if period == "daily":
            return now.replace(hour=0, minute=0, second=0, microsecond=0)
        elif period == "weekly":
            return now - __import__('datetime').timedelta(days=now.weekday())
        elif period == "monthly":
            return now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        return now
    
    async def log_limit_usage(
        self,
        account_id: UUID,
        limit_type: str,
        amount: Decimal,
        currency_code: str,
        transaction_id: Optional[UUID] = None,
    ) -> UUID:
        """Log limit usage."""
        usage_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.limit_usage_log (
                    usage_id, account_id, limit_type, amount,
                    currency_code, transaction_id, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, NOW())
                """,
                usage_id, account_id, limit_type, amount,
                currency_code, transaction_id,
            )
        
        return usage_id


class PostgresqlKycVerificationRepository:
    """Repository for kyc_verifications - KYC/AML identity verification."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def create_verification(
        self,
        customer_id: UUID,
        verification_type: str,  # identity, address, income, pep
        document_type: str,  # passport, national_id, utility_bill
        document_number: str,
        document_country: str,
        document_expiry: Optional[datetime] = None,
        submitted_by: Optional[UUID] = None,
    ) -> UUID:
        """Create KYC verification request."""
        verification_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.kyc_verifications (
                    verification_id, customer_id, verification_type,
                    document_type, document_number, document_country,
                    document_expiry, status, submitted_by, submitted_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, 'pending', $8, NOW())
                """,
                verification_id, customer_id, verification_type,
                document_type, document_number, document_country,
                document_expiry, submitted_by,
            )
        
        logger.info(f"Created KYC verification: {verification_id}")
        return verification_id
    
    async def get_verification(self, verification_id: UUID) -> Optional[Dict[str, Any]]:
        """Get verification by ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.kyc_verifications WHERE verification_id = $1",
                verification_id,
            )
            return dict(row) if row else None
    
    async def update_status(
        self,
        verification_id: UUID,
        status: str,  # pending, under_review, approved, rejected, expired
        reviewed_by: Optional[UUID] = None,
        review_notes: Optional[str] = None,
        risk_score: Optional[int] = None,
    ) -> bool:
        """Update verification status."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.kyc_verifications
                SET status = $2, reviewed_by = $3, review_notes = $4,
                    risk_score = $5, reviewed_at = NOW(), updated_at = NOW()
                WHERE verification_id = $1
                """,
                verification_id, status, reviewed_by, review_notes, risk_score,
            )
            return "UPDATE 1" in result
    
    async def list_customer_verifications(
        self,
        customer_id: UUID,
        status: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """List customer KYC verifications."""
        async with self.pool.acquire() as conn:
            query = f"SELECT * FROM {self.schema}.kyc_verifications WHERE customer_id = $1"
            params = [customer_id]
            
            if status:
                query += f" AND status = ${len(params) + 1}"
                params.append(status)
            
            query += " ORDER BY submitted_at DESC"
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]
    
    async def get_pending_verifications(
        self,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        """Get pending verifications for review."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.kyc_verifications
                WHERE status = 'pending'
                ORDER BY submitted_at ASC
                LIMIT $1
                """,
                limit,
            )
            return [dict(row) for row in rows]


class PostgresqlAmlAlertRepository:
    """Repository for aml_alerts - Anti-money laundering alerts."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def create_alert(
        self,
        customer_id: UUID,
        account_id: Optional[UUID],
        alert_type: str,  # suspicious_transaction, structuring, rapid_movement
        risk_level: str,  # low, medium, high, critical
        triggered_by: str,  # rule_name or model_name
        trigger_details: Dict[str, Any],
        related_transactions: Optional[List[UUID]] = None,
    ) -> UUID:
        """Create AML alert."""
        alert_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.aml_alerts (
                    alert_id, customer_id, account_id, alert_type,
                    risk_level, triggered_by, trigger_details,
                    related_transactions, status, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'open', NOW())
                """,
                alert_id, customer_id, account_id, alert_type,
                risk_level, triggered_by, json.dumps(trigger_details),
                related_transactions,
            )
        
        logger.warning(f"AML Alert created: {alert_id} ({risk_level} - {alert_type})")
        return alert_id
    
    async def get_alert(self, alert_id: UUID) -> Optional[Dict[str, Any]]:
        """Get alert by ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.aml_alerts WHERE alert_id = $1",
                alert_id,
            )
            return dict(row) if row else None
    
    async def update_status(
        self,
        alert_id: UUID,
        status: str,  # open, under_investigation, closed_true_positive, closed_false_positive
        assigned_to: Optional[UUID] = None,
        resolution_notes: Optional[str] = None,
    ) -> bool:
        """Update alert status."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.aml_alerts
                SET status = $2, assigned_to = $3, resolution_notes = $4,
                    closed_at = CASE WHEN $2 LIKE 'closed_%' THEN NOW() ELSE closed_at END,
                    updated_at = NOW()
                WHERE alert_id = $1
                """,
                alert_id, status, assigned_to, resolution_notes,
            )
            return "UPDATE 1" in result
    
    async def list_alerts(
        self,
        status: Optional[str] = None,
        risk_level: Optional[str] = None,
        assigned_to: Optional[UUID] = None,
        pagination: Optional[Pagination] = None,
    ) -> PaginatedResult:
        """List AML alerts."""
        async with self.pool.acquire() as conn:
            where_clause = "WHERE 1=1"
            params = []
            
            if status:
                where_clause += f" AND status = ${len(params) + 1}"
                params.append(status)
            
            if risk_level:
                where_clause += f" AND risk_level = ${len(params) + 1}"
                params.append(risk_level)
            
            if assigned_to:
                where_clause += f" AND assigned_to = ${len(params) + 1}"
                params.append(assigned_to)
            
            count = await conn.fetchval(
                f"SELECT COUNT(*) FROM {self.schema}.aml_alerts {where_clause}",
                *params,
            )
            
            limit = pagination.limit if pagination else 50
            offset = pagination.offset if pagination else 0
            
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.aml_alerts
                {where_clause}
                ORDER BY 
                    CASE risk_level 
                        WHEN 'critical' THEN 1 
                        WHEN 'high' THEN 2 
                        WHEN 'medium' THEN 3 
                        ELSE 4 
                    END,
                    created_at DESC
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
    
    async def get_alert_stats(self) -> Dict[str, Any]:
        """Get alert statistics."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT 
                    COUNT(*) as total,
                    COUNT(*) FILTER (WHERE status = 'open') as open_count,
                    COUNT(*) FILTER (WHERE status = 'under_investigation') as investigating,
                    COUNT(*) FILTER (WHERE risk_level = 'critical') as critical_count,
                    COUNT(*) FILTER (WHERE risk_level = 'high') as high_count,
                    COUNT(*) FILTER (WHERE created_at >= NOW() - INTERVAL '24 hours') as last_24h
                FROM {self.schema}.aml_alerts
                """
            )
            return dict(row) if row else {}


class PostgresqlSanctionsScreeningRepository:
    """Repository for sanctions_screenings - Sanctions list screening."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def create_screening(
        self,
        entity_type: str,  # individual, entity, vessel
        entity_name: str,
        entity_id: Optional[UUID] = None,
        screening_lists: Optional[List[str]] = None,  # OFAC, UN, EU, etc.
    ) -> UUID:
        """Create sanctions screening request."""
        screening_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.sanctions_screenings (
                    screening_id, entity_type, entity_name, entity_id,
                    screening_lists, status, created_at
                ) VALUES ($1, $2, $3, $4, $5, 'pending', NOW())
                """,
                screening_id, entity_type, entity_name, entity_id,
                screening_lists or ["OFAC", "UN", "EU"],
            )
        
        return screening_id
    
    async def record_match(
        self,
        screening_id: UUID,
        list_name: str,
        matched_name: str,
        match_score: Decimal,
        match_details: Dict[str, Any],
    ) -> UUID:
        """Record a sanctions list match."""
        match_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.sanctions_matches (
                    match_id, screening_id, list_name, matched_name,
                    match_score, match_details, status, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, 'pending_review', NOW())
                """,
                match_id, screening_id, list_name, matched_name,
                match_score, json.dumps(match_details),
            )
            
            # Update screening status
            await conn.execute(
                f"""
                UPDATE {self.schema}.sanctions_screenings
                SET status = 'match_found', match_count = match_count + 1,
                    updated_at = NOW()
                WHERE screening_id = $1
                """,
                screening_id,
            )
        
        if match_score > Decimal("0.8"):
            logger.critical(f"High-confidence sanctions match: {match_id} ({match_score})")
        
        return match_id
    
    async def review_match(
        self,
        match_id: UUID,
        decision: str,  # confirmed_match, false_positive, inconclusive
        reviewed_by: UUID,
        notes: Optional[str] = None,
    ) -> bool:
        """Review sanctions match."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.sanctions_matches
                SET status = $2, reviewed_by = $3, review_notes = $4,
                    reviewed_at = NOW(), updated_at = NOW()
                WHERE match_id = $1
                """,
                match_id, decision, reviewed_by, notes,
            )
            return "UPDATE 1" in result


class PostgresqlLiquidityPositionRepository:
    """Repository for liquidity_positions - Treasury liquidity management."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def record_position(
        self,
        currency_code: str,
        position_type: str,  # nostro, vostro, correspondent
        bank_code: str,
        account_number: str,
        balance: Decimal,
        available_balance: Decimal,
        threshold_amount: Decimal,
    ) -> UUID:
        """Record liquidity position."""
        position_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.liquidity_positions (
                    position_id, currency_code, position_type, bank_code,
                    account_number, balance, available_balance, threshold_amount,
                    alert_triggered, recorded_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, false, NOW())
                ON CONFLICT (currency_code, position_type, bank_code, account_number)
                DO UPDATE SET
                    balance = EXCLUDED.balance,
                    available_balance = EXCLUDED.available_balance,
                    threshold_amount = EXCLUDED.threshold_amount,
                    alert_triggered = (EXCLUDED.available_balance < EXCLUDED.threshold_amount),
                    recorded_at = NOW()
                """,
                position_id, currency_code, position_type, bank_code,
                account_number, balance, available_balance, threshold_amount,
            )
        
        # Check if below threshold
        if available_balance < threshold_amount:
            logger.warning(
                f"Liquidity below threshold: {currency_code} {bank_code} "
                f"({available_balance} < {threshold_amount})"
            )
        
        return position_id
    
    async def get_position(
        self,
        currency_code: str,
        position_type: str,
        bank_code: str,
        account_number: str,
    ) -> Optional[Dict[str, Any]]:
        """Get liquidity position."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.liquidity_positions
                WHERE currency_code = $1
                AND position_type = $2
                AND bank_code = $3
                AND account_number = $4
                """,
                currency_code, position_type, bank_code, account_number,
            )
            return dict(row) if row else None
    
    async def get_low_liquidity_positions(self) -> List[Dict[str, Any]]:
        """Get positions below threshold."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.liquidity_positions
                WHERE alert_triggered = true
                OR available_balance < threshold_amount
                ORDER BY (available_balance - threshold_amount) ASC
                """
            )
            return [dict(row) for row in rows]


class PostgresqlVirtualAccountRepository:
    """Repository for virtual_accounts - Virtual account management."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def create_virtual_account(
        self,
        parent_account_id: UUID,
        virtual_account_number: str,
        virtual_account_name: str,
        purpose: Optional[str] = None,
        expiry_date: Optional[datetime] = None,
    ) -> UUID:
        """Create virtual account."""
        virtual_account_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.virtual_accounts (
                    virtual_account_id, parent_account_id, virtual_account_number,
                    virtual_account_name, purpose, status, expiry_date, created_at
                ) VALUES ($1, $2, $3, $4, $5, 'active', $6, NOW())
                """,
                virtual_account_id, parent_account_id, virtual_account_number,
                virtual_account_name, purpose, expiry_date,
            )
        
        return virtual_account_id
    
    async def get_virtual_account(self, virtual_account_id: UUID) -> Optional[Dict[str, Any]]:
        """Get virtual account by ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.virtual_accounts WHERE virtual_account_id = $1",
                virtual_account_id,
            )
            return dict(row) if row else None
    
    async def get_by_virtual_number(self, virtual_account_number: str) -> Optional[Dict[str, Any]]:
        """Get virtual account by number."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.virtual_accounts
                WHERE virtual_account_number = $1
                AND status = 'active'
                """,
                virtual_account_number,
            )
            return dict(row) if row else None
    
    async def list_parent_virtual_accounts(
        self,
        parent_account_id: UUID,
        status: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """List virtual accounts for parent."""
        async with self.pool.acquire() as conn:
            query = f"SELECT * FROM {self.schema}.virtual_accounts WHERE parent_account_id = $1"
            params = [parent_account_id]
            
            if status:
                query += f" AND status = ${len(params) + 1}"
                params.append(status)
            
            query += " ORDER BY created_at DESC"
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]
    
    async def update_status(
        self,
        virtual_account_id: UUID,
        status: str,  # active, suspended, closed
    ) -> bool:
        """Update virtual account status."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.virtual_accounts
                SET status = $2, updated_at = NOW()
                WHERE virtual_account_id = $1
                """,
                virtual_account_id, status,
            )
            return "UPDATE 1" in result


__all__ = [
    "PostgresqlAccountRepository",
    "PostgresqlAccountBalanceRepository",
    "PostgresqlAccountLimitRepository",
    "PostgresqlKycVerificationRepository",
    "PostgresqlAmlAlertRepository",
    "PostgresqlSanctionsScreeningRepository",
    "PostgresqlLiquidityPositionRepository",
    "PostgresqlVirtualAccountRepository",
]
