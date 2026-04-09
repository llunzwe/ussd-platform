"""PostgreSQL core account extended repositories.

Implements remaining CORE schema account tables:
- account_status_history, account_hierarchy, account_freeze_log
- account_holder, account_joint_holders, account_ip_allowlist
- account_delegations, account_time_restrictions, account_maintenance_windows
- period_end_balances, currency_codes, chart_of_accounts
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


class PostgresqlAccountStatusHistoryRepository:
    """Repository for account_status_history - Account lifecycle tracking."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def record_status_change(
        self,
        account_id: UUID,
        old_status: str,
        new_status: str,
        changed_by: Optional[UUID] = None,
        change_reason: Optional[str] = None,
        metadata: Optional[Dict] = None,
    ) -> UUID:
        """Record account status change."""
        history_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.account_status_history (
                    history_id, account_id, old_status, new_status,
                    changed_by, change_reason, metadata, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
                """,
                history_id, account_id, old_status, new_status,
                changed_by, change_reason,
                json.dumps(metadata) if metadata else None,
            )
        
        return history_id
    
    async def get_status_history(
        self,
        account_id: UUID,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        """Get status history for account."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.account_status_history
                WHERE account_id = $1
                ORDER BY created_at DESC
                LIMIT $2
                """,
                account_id, limit,
            )
            return [dict(row) for row in rows]


class PostgresqlAccountHierarchyRepository:
    """Repository for account_hierarchy - Parent-child account relationships."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def create_relationship(
        self,
        parent_account_id: UUID,
        child_account_id: UUID,
        relationship_type: str,  # subsidiary, branch, department
        allocation_percentage: Optional[Decimal] = None,
    ) -> UUID:
        """Create account hierarchy relationship."""
        hierarchy_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.account_hierarchy (
                    hierarchy_id, parent_account_id, child_account_id,
                    relationship_type, allocation_percentage, created_at
                ) VALUES ($1, $2, $3, $4, $5, NOW())
                ON CONFLICT (parent_account_id, child_account_id) DO UPDATE
                SET relationship_type = EXCLUDED.relationship_type,
                    allocation_percentage = EXCLUDED.allocation_percentage,
                    updated_at = NOW()
                """,
                hierarchy_id, parent_account_id, child_account_id,
                relationship_type, allocation_percentage,
            )
        
        return hierarchy_id
    
    async def get_children(
        self,
        parent_account_id: UUID,
    ) -> List[Dict[str, Any]]:
        """Get child accounts."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT h.*, a.account_number, a.account_name
                FROM {self.schema}.account_hierarchy h
                JOIN {self.schema}.accounts a ON h.child_account_id = a.account_id
                WHERE h.parent_account_id = $1
                ORDER BY h.created_at
                """,
                parent_account_id,
            )
            return [dict(row) for row in rows]
    
    async def get_parent(self, child_account_id: UUID) -> Optional[Dict[str, Any]]:
        """Get parent account."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT h.*, a.account_number, a.account_name
                FROM {self.schema}.account_hierarchy h
                JOIN {self.schema}.accounts a ON h.parent_account_id = a.account_id
                WHERE h.child_account_id = $1
                LIMIT 1
                """,
                child_account_id,
            )
            return dict(row) if row else None


class PostgresqlAccountFreezeLogRepository:
    """Repository for account_freeze_log - Account freeze audit trail."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def record_freeze(
        self,
        account_id: UUID,
        freeze_type: str,  # regulatory, fraud, customer_request, system
        freeze_reason: str,
        frozen_by: UUID,
        legal_reference: Optional[str] = None,
        metadata: Optional[Dict] = None,
    ) -> UUID:
        """Record account freeze."""
        freeze_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.account_freeze_log (
                    freeze_id, account_id, freeze_type, freeze_reason,
                    frozen_by, legal_reference, metadata, frozen_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
                """,
                freeze_id, account_id, freeze_type, freeze_reason,
                frozen_by, legal_reference,
                json.dumps(metadata) if metadata else None,
            )
        
        logger.warning(f"Account frozen: {account_id} - {freeze_type}")
        return freeze_id
    
    async def record_unfreeze(
        self,
        freeze_id: UUID,
        unfrozen_by: UUID,
        unfreeze_reason: str,
    ) -> bool:
        """Record account unfreeze."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.account_freeze_log
                SET unfrozen_by = $2, unfreeze_reason = $3, unfrozen_at = NOW()
                WHERE freeze_id = $1 AND unfrozen_at IS NULL
                """,
                freeze_id, unfrozen_by, unfreeze_reason,
            )
            return "UPDATE 1" in result
    
    async def get_active_freezes(self) -> List[Dict[str, Any]]:
        """Get currently frozen accounts."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.account_freeze_log
                WHERE unfrozen_at IS NULL
                ORDER BY frozen_at DESC
                """
            )
            return [dict(row) for row in rows]


class PostgresqlAccountHolderRepository:
    """Repository for account_holder - Primary account holder information."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def create_holder(
        self,
        account_id: UUID,
        customer_id: UUID,
        holder_type: str = "primary",  # primary, secondary
        ownership_percentage: Decimal = Decimal("100.00"),
    ) -> UUID:
        """Create account holder record."""
        holder_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.account_holder (
                    holder_id, account_id, customer_id, holder_type,
                    ownership_percentage, created_at
                ) VALUES ($1, $2, $3, $4, $5, NOW())
                ON CONFLICT (account_id, customer_id) DO UPDATE
                SET holder_type = EXCLUDED.holder_type,
                    ownership_percentage = EXCLUDED.ownership_percentage,
                    updated_at = NOW()
                """,
                holder_id, account_id, customer_id, holder_type,
                ownership_percentage,
            )
        
        return holder_id
    
    async def get_account_holders(self, account_id: UUID) -> List[Dict[str, Any]]:
        """Get all holders for account."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT ah.*, c.full_name, c.email, c.phone
                FROM {self.schema}.account_holder ah
                JOIN {self.schema}.customers c ON ah.customer_id = c.customer_id
                WHERE ah.account_id = $1
                ORDER BY 
                    CASE ah.holder_type 
                        WHEN 'primary' THEN 1 
                        ELSE 2 
                    END
                """,
                account_id,
            )
            return [dict(row) for row in rows]
    
    async def update_ownership(
        self,
        holder_id: UUID,
        ownership_percentage: Decimal,
    ) -> bool:
        """Update ownership percentage."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.account_holder
                SET ownership_percentage = $2, updated_at = NOW()
                WHERE holder_id = $1
                """,
                holder_id, ownership_percentage,
            )
            return "UPDATE 1" in result


class PostgresqlAccountJointHoldersRepository:
    """Repository for account_joint_holders - Joint account management."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def add_joint_holder(
        self,
        account_id: UUID,
        customer_id: UUID,
        authorization_type: str,  # any, all, specific_amount
        authorization_limit: Optional[Decimal] = None,
    ) -> UUID:
        """Add joint holder to account."""
        joint_holder_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.account_joint_holders (
                    joint_holder_id, account_id, customer_id,
                    authorization_type, authorization_limit, status, created_at
                ) VALUES ($1, $2, $3, $4, $5, 'active', NOW())
                """,
                joint_holder_id, account_id, customer_id,
                authorization_type, authorization_limit,
            )
        
        return joint_holder_id
    
    async def remove_joint_holder(
        self,
        joint_holder_id: UUID,
        removed_by: UUID,
        reason: Optional[str] = None,
    ) -> bool:
        """Remove joint holder."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.account_joint_holders
                SET status = 'removed', removed_by = $2, removal_reason = $3,
                    removed_at = NOW(), updated_at = NOW()
                WHERE joint_holder_id = $1
                """,
                joint_holder_id, removed_by, reason,
            )
            return "UPDATE 1" in result
    
    async def get_joint_holders(self, account_id: UUID) -> List[Dict[str, Any]]:
        """Get joint holders for account."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT jh.*, c.full_name, c.email, c.phone
                FROM {self.schema}.account_joint_holders jh
                JOIN {self.schema}.customers c ON jh.customer_id = c.customer_id
                WHERE jh.account_id = $1
                AND jh.status = 'active'
                ORDER BY jh.created_at
                """,
                account_id,
            )
            return [dict(row) for row in rows]
    
    async def check_authorization(
        self,
        account_id: UUID,
        customer_id: UUID,
        amount: Decimal,
    ) -> Dict[str, Any]:
        """Check if joint holder can authorize transaction."""
        async with self.pool.acquire() as conn:
            holder = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.account_joint_holders
                WHERE account_id = $1
                AND customer_id = $2
                AND status = 'active'
                """,
                account_id, customer_id,
            )
            
            if not holder:
                return {"authorized": False, "reason": "Not a joint holder"}
            
            auth_type = holder["authorization_type"]
            
            if auth_type == "any":
                return {"authorized": True, "limit": None}
            
            if auth_type == "all":
                return {"authorized": False, "reason": "Requires all holders authorization"}
            
            if auth_type == "specific_amount":
                limit = holder.get("authorization_limit", Decimal("0"))
                if amount <= limit:
                    return {"authorized": True, "limit": limit}
                else:
                    return {"authorized": False, "reason": f"Exceeds limit of {limit}"}
            
            return {"authorized": False, "reason": "Unknown authorization type"}


class PostgresqlAccountIpAllowlistRepository:
    """Repository for account_ip_allowlist - IP-based access control."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def add_ip(
        self,
        account_id: UUID,
        ip_address: str,
        ip_range: Optional[str] = None,
        description: Optional[str] = None,
        expires_at: Optional[datetime] = None,
    ) -> UUID:
        """Add IP to allowlist."""
        allowlist_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.account_ip_allowlist (
                    allowlist_id, account_id, ip_address, ip_range,
                    description, expires_at, is_active, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, true, NOW())
                """,
                allowlist_id, account_id, ip_address, ip_range,
                description, expires_at,
            )
        
        return allowlist_id
    
    async def check_ip_allowed(
        self,
        account_id: UUID,
        ip_address: str,
    ) -> bool:
        """Check if IP is allowed for account."""
        async with self.pool.acquire() as conn:
            # Check specific IP
            allowed = await conn.fetchval(
                f"""
                SELECT EXISTS (
                    SELECT 1 FROM {self.schema}.account_ip_allowlist
                    WHERE account_id = $1
                    AND is_active = true
                    AND (expires_at IS NULL OR expires_at > NOW())
                    AND (
                        ip_address = $2
                        OR ($2::inet <<= ip_range::inet)
                    )
                )
                """,
                account_id, ip_address,
            )
            
            return allowed
    
    async def remove_ip(self, allowlist_id: UUID) -> bool:
        """Remove IP from allowlist."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.account_ip_allowlist
                SET is_active = false, updated_at = NOW()
                WHERE allowlist_id = $1
                """,
                allowlist_id,
            )
            return "UPDATE 1" in result
    
    async def get_account_allowlist(self, account_id: UUID) -> List[Dict[str, Any]]:
        """Get IP allowlist for account."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.account_ip_allowlist
                WHERE account_id = $1
                AND is_active = true
                AND (expires_at IS NULL OR expires_at > NOW())
                ORDER BY created_at DESC
                """,
                account_id,
            )
            return [dict(row) for row in rows]


class PostgresqlAccountDelegationRepository:
    """Repository for account_delegations - Account access delegation."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def create_delegation(
        self,
        account_id: UUID,
        delegator_id: UUID,
        delegate_id: UUID,
        permissions: List[str],
        valid_from: datetime,
        valid_until: Optional[datetime] = None,
    ) -> UUID:
        """Create account delegation."""
        delegation_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.account_delegations (
                    delegation_id, account_id, delegator_id, delegate_id,
                    permissions, valid_from, valid_until, status, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, 'active', NOW())
                """,
                delegation_id, account_id, delegator_id, delegate_id,
                permissions, valid_from, valid_until,
            )
        
        return delegation_id
    
    async def revoke_delegation(
        self,
        delegation_id: UUID,
        revoked_by: UUID,
        reason: Optional[str] = None,
    ) -> bool:
        """Revoke delegation."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.account_delegations
                SET status = 'revoked', revoked_by = $2, revocation_reason = $3,
                    revoked_at = NOW(), updated_at = NOW()
                WHERE delegation_id = $1
                """,
                delegation_id, revoked_by, reason,
            )
            return "UPDATE 1" in result
    
    async def get_active_delegations(
        self,
        account_id: UUID,
    ) -> List[Dict[str, Any]]:
        """Get active delegations for account."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT d.*, 
                       u1.full_name as delegator_name,
                       u2.full_name as delegate_name
                FROM {self.schema}.account_delegations d
                JOIN {self.schema}.users u1 ON d.delegator_id = u1.user_id
                JOIN {self.schema}.users u2 ON d.delegate_id = u2.user_id
                WHERE d.account_id = $1
                AND d.status = 'active'
                AND d.valid_from <= NOW()
                AND (d.valid_until IS NULL OR d.valid_until > NOW())
                ORDER BY d.valid_from DESC
                """,
                account_id,
            )
            return [dict(row) for row in rows]
    
    async def check_delegation_permission(
        self,
        account_id: UUID,
        delegate_id: UUID,
        required_permission: str,
    ) -> bool:
        """Check if delegate has permission."""
        async with self.pool.acquire() as conn:
            has_permission = await conn.fetchval(
                f"""
                SELECT EXISTS (
                    SELECT 1 FROM {self.schema}.account_delegations
                    WHERE account_id = $1
                    AND delegate_id = $2
                    AND status = 'active'
                    AND valid_from <= NOW()
                    AND (valid_until IS NULL OR valid_until > NOW())
                    AND $3 = ANY(permissions)
                )
                """,
                account_id, delegate_id, required_permission,
            )
            return has_permission


class PostgresqlAccountTimeRestrictionRepository:
    """Repository for account_time_restrictions - Time-based access control."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def create_restriction(
        self,
        account_id: UUID,
        restriction_type: str,  # transaction, access, transfer
        day_of_week: int,  # 0=Monday, 6=Sunday
        start_time: str,  # "HH:MM"
        end_time: str,  # "HH:MM"
        timezone: str = "UTC",
        action: str = "allow",  # allow, deny
    ) -> UUID:
        """Create time restriction."""
        restriction_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.account_time_restrictions (
                    restriction_id, account_id, restriction_type,
                    day_of_week, start_time, end_time, timezone,
                    action, is_active, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, true, NOW())
                """,
                restriction_id, account_id, restriction_type,
                day_of_week, start_time, end_time, timezone, action,
            )
        
        return restriction_id
    
    async def check_time_allowed(
        self,
        account_id: UUID,
        restriction_type: str,
        check_datetime: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """Check if action is allowed at given time."""
        check_datetime = check_datetime or datetime.now(timezone.utc)
        
        # Convert to account timezone (simplified - would need proper timezone handling)
        day_of_week = check_datetime.weekday()
        time_str = check_datetime.strftime("%H:%M")
        
        async with self.pool.acquire() as conn:
            # Check for denying restrictions
            denying = await conn.fetchval(
                f"""
                SELECT EXISTS (
                    SELECT 1 FROM {self.schema}.account_time_restrictions
                    WHERE account_id = $1
                    AND restriction_type = $2
                    AND is_active = true
                    AND day_of_week = $3
                    AND $4::time BETWEEN start_time AND end_time
                    AND action = 'deny'
                )
                """,
                account_id, restriction_type, day_of_week, time_str,
            )
            
            if denying:
                return {"allowed": False, "reason": "Time restriction in effect"}
            
            # Check if any allowing restrictions exist
            has_restrictions = await conn.fetchval(
                f"""
                SELECT EXISTS (
                    SELECT 1 FROM {self.schema}.account_time_restrictions
                    WHERE account_id = $1
                    AND restriction_type = $2
                    AND is_active = true
                )
                """,
                account_id, restriction_type,
            )
            
            if not has_restrictions:
                return {"allowed": True, "reason": "No restrictions defined"}
            
            # Check if current time is in allowed window
            allowed = await conn.fetchval(
                f"""
                SELECT EXISTS (
                    SELECT 1 FROM {self.schema}.account_time_restrictions
                    WHERE account_id = $1
                    AND restriction_type = $2
                    AND is_active = true
                    AND day_of_week = $3
                    AND $4::time BETWEEN start_time AND end_time
                    AND action = 'allow'
                )
                """,
                account_id, restriction_type, day_of_week, time_str,
            )
            
            if allowed:
                return {"allowed": True, "reason": "Within allowed time window"}
            else:
                return {"allowed": False, "reason": "Outside allowed time window"}


class PostgresqlPeriodEndBalanceRepository:
    """Repository for period_end_balances - Monthly/quarterly/annual balance snapshots."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def record_period_balance(
        self,
        account_id: UUID,
        period_type: str,  # month, quarter, year
        period_start: datetime,
        period_end: datetime,
        opening_balance: Decimal,
        closing_balance: Decimal,
        total_credits: Decimal,
        total_debits: Decimal,
        currency_code: str,
    ) -> UUID:
        """Record period end balance."""
        period_balance_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.period_end_balances (
                    period_balance_id, account_id, period_type,
                    period_start, period_end, opening_balance,
                    closing_balance, total_credits, total_debits,
                    currency_code, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NOW())
                ON CONFLICT (account_id, period_type, period_start, currency_code)
                DO UPDATE SET
                    closing_balance = EXCLUDED.closing_balance,
                    total_credits = EXCLUDED.total_credits,
                    total_debits = EXCLUDED.total_debits,
                    updated_at = NOW()
                """,
                period_balance_id, account_id, period_type,
                period_start, period_end, opening_balance,
                closing_balance, total_credits, total_debits,
                currency_code,
            )
        
        return period_balance_id
    
    async def get_period_balance(
        self,
        account_id: UUID,
        period_type: str,
        period_start: datetime,
        currency_code: str,
    ) -> Optional[Dict[str, Any]]:
        """Get period balance."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.period_end_balances
                WHERE account_id = $1
                AND period_type = $2
                AND period_start = $3
                AND currency_code = $4
                """,
                account_id, period_type, period_start, currency_code,
            )
            return dict(row) if row else None
    
    async def get_balance_history(
        self,
        account_id: UUID,
        period_type: str,
        currency_code: str,
        limit: int = 12,
    ) -> List[Dict[str, Any]]:
        """Get balance history."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.period_end_balances
                WHERE account_id = $1
                AND period_type = $2
                AND currency_code = $3
                ORDER BY period_start DESC
                LIMIT $4
                """,
                account_id, period_type, currency_code, limit,
            )
            return [dict(row) for row in rows]


class PostgresqlCurrencyCodeRepository:
    """Repository for currency_codes - Currency reference data."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def create_currency(
        self,
        currency_code: str,
        currency_name: str,
        numeric_code: int,
        decimal_places: int = 2,
        symbol: Optional[str] = None,
        is_active: bool = True,
    ) -> UUID:
        """Create currency definition."""
        currency_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.currency_codes (
                    currency_id, currency_code, currency_name,
                    numeric_code, decimal_places, symbol, is_active, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
                ON CONFLICT (currency_code) DO UPDATE
                SET currency_name = EXCLUDED.currency_name,
                    is_active = EXCLUDED.is_active,
                    updated_at = NOW()
                """,
                currency_id, currency_code, currency_name,
                numeric_code, decimal_places, symbol, is_active,
            )
        
        return currency_id
    
    async def get_currency(self, currency_code: str) -> Optional[Dict[str, Any]]:
        """Get currency by code."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.currency_codes
                WHERE currency_code = $1 AND is_active = true
                """,
                currency_code,
            )
            return dict(row) if row else None
    
    async def list_currencies(self, active_only: bool = True) -> List[Dict[str, Any]]:
        """List currencies."""
        async with self.pool.acquire() as conn:
            query = f"SELECT * FROM {self.schema}.currency_codes"
            params = []
            
            if active_only:
                query += " WHERE is_active = true"
            
            query += " ORDER BY currency_code"
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]
    
    async def update_exchange_rate(
        self,
        from_currency: str,
        to_currency: str,
        rate: Decimal,
        source: str = "manual",
    ) -> bool:
        """Update exchange rate."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                INSERT INTO {self.schema}.exchange_rates (
                    from_currency, to_currency, rate, source, effective_at
                ) VALUES ($1, $2, $3, $4, NOW())
                ON CONFLICT (from_currency, to_currency) DO UPDATE
                SET rate = EXCLUDED.rate,
                    source = EXCLUDED.source,
                    effective_at = NOW()
                """,
                from_currency, to_currency, rate, source,
            )
            return "INSERT" in result or "UPDATE" in result
    
    async def get_exchange_rate(
        self,
        from_currency: str,
        to_currency: str,
    ) -> Optional[Decimal]:
        """Get current exchange rate."""
        async with self.pool.acquire() as conn:
            rate = await conn.fetchval(
                f"""
                SELECT rate FROM {self.schema}.exchange_rates
                WHERE from_currency = $1 AND to_currency = $2
                ORDER BY effective_at DESC
                LIMIT 1
                """,
                from_currency, to_currency,
            )
            return rate
    
    async def convert_amount(
        self,
        amount: Decimal,
        from_currency: str,
        to_currency: str,
    ) -> Optional[Decimal]:
        """Convert amount between currencies."""
        if from_currency == to_currency:
            return amount
        
        rate = await self.get_exchange_rate(from_currency, to_currency)
        if rate is None:
            return None
        
        return amount * rate


class PostgresqlChartOfAccountsRepository:
    """Repository for chart_of_accounts - GL account structure."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def create_account(
        self,
        account_code: str,
        account_name: str,
        account_type: str,  # asset, liability, equity, revenue, expense
        parent_account_code: Optional[str] = None,
        level: int = 1,
        is_posting_account: bool = True,
        description: Optional[str] = None,
    ) -> UUID:
        """Create chart of accounts entry."""
        coa_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.chart_of_accounts (
                    coa_id, account_code, account_name, account_type,
                    parent_account_code, level, is_posting_account,
                    description, is_active, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, true, NOW())
                ON CONFLICT (account_code) DO UPDATE
                SET account_name = EXCLUDED.account_name,
                    account_type = EXCLUDED.account_type,
                    is_active = EXCLUDED.is_active,
                    updated_at = NOW()
                """,
                coa_id, account_code, account_name, account_type,
                parent_account_code, level, is_posting_account, description,
            )
        
        return coa_id
    
    async def get_account(self, account_code: str) -> Optional[Dict[str, Any]]:
        """Get COA account."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.chart_of_accounts
                WHERE account_code = $1 AND is_active = true
                """,
                account_code,
            )
            return dict(row) if row else None
    
    async def get_account_tree(
        self,
        root_account_code: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Get hierarchical account tree."""
        async with self.pool.acquire() as conn:
            if root_account_code:
                # Get root first
                root = await conn.fetchrow(
                    f"""
                    SELECT * FROM {self.schema}.chart_of_accounts
                    WHERE account_code = $1 AND is_active = true
                    """,
                    root_account_code,
                )
                
                if not root:
                    return []
                
                # Get all children
                rows = await conn.fetch(
                    f"""
                    SELECT * FROM {self.schema}.chart_of_accounts
                    WHERE account_code LIKE $1 || '%'
                    AND is_active = true
                    ORDER BY account_code
                    """,
                    root_account_code,
                )
                
                return [dict(row) for row in rows]
            else:
                rows = await conn.fetch(
                    f"""
                    SELECT * FROM {self.schema}.chart_of_accounts
                    WHERE is_active = true
                    ORDER BY account_code
                    """
                )
                return [dict(row) for row in rows]
    
    async def list_by_type(self, account_type: str) -> List[Dict[str, Any]]:
        """List accounts by type."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.chart_of_accounts
                WHERE account_type = $1 AND is_active = true
                ORDER BY account_code
                """,
                account_type,
            )
            return [dict(row) for row in rows]


__all__ = [
    "PostgresqlAccountStatusHistoryRepository",
    "PostgresqlAccountHierarchyRepository",
    "PostgresqlAccountFreezeLogRepository",
    "PostgresqlAccountHolderRepository",
    "PostgresqlAccountJointHoldersRepository",
    "PostgresqlAccountIpAllowlistRepository",
    "PostgresqlAccountDelegationRepository",
    "PostgresqlAccountTimeRestrictionRepository",
    "PostgresqlPeriodEndBalanceRepository",
    "PostgresqlCurrencyCodeRepository",
    "PostgresqlChartOfAccountsRepository",
]
