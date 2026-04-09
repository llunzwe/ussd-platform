"""PostgreSQL core reference repositories.

Implements reference data and configuration tables:
- transaction_types, movement_types
- exchange_rates, commission_schedules, interest_rates
- bad_debt_provision, blocks
- geographic_anchors, regions, currency_codes
- ledger_security_config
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


class PostgresqlTransactionTypeRepository:
    """Repository for transaction_types - Transaction type definitions."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def create_type(
        self,
        type_code: str,
        type_name: str,
        category: str,  # debit, credit, transfer, fee, interest
        description: Optional[str] = None,
        requires_approval: bool = False,
        default_fee_schedule_id: Optional[UUID] = None,
        accounting_entries: Optional[List[Dict]] = None,
        is_active: bool = True,
    ) -> UUID:
        """Create transaction type."""
        type_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.transaction_types (
                    type_id, type_code, type_name, category, description,
                    requires_approval, default_fee_schedule_id, accounting_entries,
                    is_active, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NOW())
                ON CONFLICT (type_code) DO UPDATE
                SET type_name = EXCLUDED.type_name,
                    description = EXCLUDED.description,
                    is_active = EXCLUDED.is_active,
                    updated_at = NOW()
                """,
                type_id, type_code, type_name, category, description,
                requires_approval, default_fee_schedule_id,
                json.dumps(accounting_entries) if accounting_entries else None,
                is_active,
            )
        
        return type_id
    
    async def get_type(self, type_code: str) -> Optional[Dict[str, Any]]:
        """Get transaction type by code."""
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
        include_inactive: bool = False,
    ) -> List[Dict[str, Any]]:
        """List transaction types."""
        async with self.pool.acquire() as conn:
            query = f"SELECT * FROM {self.schema}.transaction_types WHERE 1=1"
            params = []
            
            if not include_inactive:
                query += " AND is_active = true"
            
            if category:
                query += f" AND category = ${len(params) + 1}"
                params.append(category)
            
            query += " ORDER BY type_name"
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]
    
    async def update_type(
        self,
        type_code: str,
        **kwargs,
    ) -> bool:
        """Update transaction type."""
        allowed = ["type_name", "description", "requires_approval", 
                   "default_fee_schedule_id", "accounting_entries", "is_active"]
        
        updates = []
        params = [type_code]
        
        for key, value in kwargs.items():
            if key in allowed and value is not None:
                updates.append(f"{key} = ${len(params) + 1}")
                if key == "accounting_entries":
                    params.append(json.dumps(value))
                else:
                    params.append(value)
        
        if not updates:
            return False
        
        updates.append("updated_at = NOW()")
        
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.transaction_types
                SET {', '.join(updates)}
                WHERE type_code = $1
                """,
                *params,
            )
            return "UPDATE 1" in result


class PostgresqlMovementTypeRepository:
    """Repository for movement_types - Ledger movement classifications."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def create_type(
        self,
        type_code: str,
        type_name: str,
        debit_credit_indicator: str,  # debit, credit
        account_type_impact: str,  # asset, liability, equity, revenue, expense
        description: Optional[str] = None,
        is_active: bool = True,
    ) -> UUID:
        """Create movement type."""
        movement_type_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.movement_types (
                    movement_type_id, type_code, type_name, debit_credit_indicator,
                    account_type_impact, description, is_active, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
                ON CONFLICT (type_code) DO UPDATE
                SET type_name = EXCLUDED.type_name,
                    description = EXCLUDED.description,
                    is_active = EXCLUDED.is_active,
                    updated_at = NOW()
                """,
                movement_type_id, type_code, type_name, debit_credit_indicator,
                account_type_impact, description, is_active,
            )
        
        return movement_type_id
    
    async def get_type(self, type_code: str) -> Optional[Dict[str, Any]]:
        """Get movement type."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.movement_types
                WHERE type_code = $1 AND is_active = true
                """,
                type_code,
            )
            return dict(row) if row else None
    
    async def list_types(
        self,
        account_type_impact: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """List movement types."""
        async with self.pool.acquire() as conn:
            query = f"SELECT * FROM {self.schema}.movement_types WHERE is_active = true"
            params = []
            
            if account_type_impact:
                query += f" AND account_type_impact = ${len(params) + 1}"
                params.append(account_type_impact)
            
            query += " ORDER BY type_code"
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]


class PostgresqlExchangeRateRepository:
    """Repository for exchange_rates - Currency exchange rates."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def set_rate(
        self,
        from_currency: str,
        to_currency: str,
        rate: Decimal,
        source: str = "manual",  # manual, ecb, bloomberg, central_bank
        valid_from: Optional[datetime] = None,
        valid_until: Optional[datetime] = None,
    ) -> UUID:
        """Set exchange rate."""
        rate_id = uuid4()
        valid_from = valid_from or datetime.now(timezone.utc)
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.exchange_rates (
                    rate_id, from_currency, to_currency, rate,
                    source, valid_from, valid_until, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
                """,
                rate_id, from_currency, to_currency, rate,
                source, valid_from, valid_until,
            )
        
        return rate_id
    
    async def get_current_rate(
        self,
        from_currency: str,
        to_currency: str,
    ) -> Optional[Decimal]:
        """Get current exchange rate."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT rate FROM {self.schema}.exchange_rates
                WHERE from_currency = $1
                AND to_currency = $2
                AND valid_from <= NOW()
                AND (valid_until IS NULL OR valid_until > NOW())
                ORDER BY valid_from DESC
                LIMIT 1
                """,
                from_currency, to_currency,
            )
            return row["rate"] if row else None
    
    async def get_rate_history(
        self,
        from_currency: str,
        to_currency: str,
        start_date: datetime,
        end_date: datetime,
    ) -> List[Dict[str, Any]]:
        """Get exchange rate history."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.exchange_rates
                WHERE from_currency = $1
                AND to_currency = $2
                AND valid_from >= $3
                AND valid_from <= $4
                ORDER BY valid_from ASC
                """,
                from_currency, to_currency, start_date, end_date,
            )
            return [dict(row) for row in rows]
    
    async def convert_amount(
        self,
        amount: Decimal,
        from_currency: str,
        to_currency: str,
    ) -> Optional[Decimal]:
        """Convert amount using current rate."""
        if from_currency == to_currency:
            return amount
        
        rate = await self.get_current_rate(from_currency, to_currency)
        if rate is None:
            # Try inverse rate
            inverse_rate = await self.get_current_rate(to_currency, from_currency)
            if inverse_rate:
                return amount / inverse_rate
            return None
        
        return amount * rate


class PostgresqlCommissionScheduleRepository:
    """Repository for commission_schedules - Commission structure definitions."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def create_schedule(
        self,
        schedule_name: str,
        schedule_type: str,  # percentage, fixed, tiered
        base_rate: Decimal,
        min_amount: Optional[Decimal] = None,
        max_amount: Optional[Decimal] = None,
        tier_config: Optional[List[Dict]] = None,
        effective_from: Optional[datetime] = None,
        effective_until: Optional[datetime] = None,
    ) -> UUID:
        """Create commission schedule."""
        schedule_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.commission_schedules (
                    schedule_id, schedule_name, schedule_type, base_rate,
                    min_amount, max_amount, tier_config,
                    effective_from, effective_until, is_active, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, true, NOW())
                """,
                schedule_id, schedule_name, schedule_type, base_rate,
                min_amount, max_amount,
                json.dumps(tier_config) if tier_config else None,
                effective_from or datetime.now(timezone.utc), effective_until,
            )
        
        return schedule_id
    
    async def get_schedule(self, schedule_id: UUID) -> Optional[Dict[str, Any]]:
        """Get commission schedule."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.commission_schedules
                WHERE schedule_id = $1
                AND is_active = true
                AND effective_from <= NOW()
                AND (effective_until IS NULL OR effective_until > NOW())
                """,
                schedule_id,
            )
            return dict(row) if row else None
    
    async def calculate_commission(
        self,
        schedule_id: UUID,
        base_amount: Decimal,
    ) -> Optional[Decimal]:
        """Calculate commission based on schedule."""
        schedule = await self.get_schedule(schedule_id)
        if not schedule:
            return None
        
        schedule_type = schedule["schedule_type"]
        
        if schedule_type == "percentage":
            commission = base_amount * schedule["base_rate"] / 100
        elif schedule_type == "fixed":
            commission = schedule["base_rate"]
        elif schedule_type == "tiered":
            tier_config = schedule.get("tier_config", [])
            commission = Decimal("0")
            remaining = base_amount
            
            for tier in sorted(tier_config, key=lambda x: x["min_amount"]):
                if remaining <= 0:
                    break
                tier_min = Decimal(str(tier["min_amount"]))
                tier_max = Decimal(str(tier["max_amount"])) if tier.get("max_amount") else base_amount
                tier_rate = Decimal(str(tier["rate"]))
                
                tier_amount = min(remaining, tier_max - tier_min)
                if tier_amount > 0:
                    commission += tier_amount * tier_rate / 100
                    remaining -= tier_amount
        else:
            return None
        
        # Apply min/max
        if schedule.get("min_amount") and commission < schedule["min_amount"]:
            commission = schedule["min_amount"]
        if schedule.get("max_amount") and commission > schedule["max_amount"]:
            commission = schedule["max_amount"]
        
        return commission


class PostgresqlBadDebtProvisionRepository:
    """Repository for bad_debt_provision - Loan loss provisioning."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def create_provision(
        self,
        account_id: UUID,
        provision_type: str,  # specific, portfolio
        days_past_due: int,
        outstanding_balance: Decimal,
        provision_rate: Decimal,
        provision_amount: Decimal,
        currency_code: str,
    ) -> UUID:
        """Create bad debt provision."""
        provision_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.bad_debt_provision (
                    provision_id, account_id, provision_type, days_past_due,
                    outstanding_balance, provision_rate, provision_amount,
                    currency_code, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())
                """,
                provision_id, account_id, provision_type, days_past_due,
                outstanding_balance, provision_rate, provision_amount,
                currency_code,
            )
        
        return provision_id
    
    async def get_provision_summary(
        self,
        as_of_date: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """Get provision summary."""
        as_of_date = as_of_date or datetime.now(timezone.utc)
        
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT 
                    COUNT(*) as total_accounts,
                    SUM(outstanding_balance) as total_outstanding,
                    SUM(provision_amount) as total_provision,
                    AVG(provision_rate) as avg_provision_rate,
                    SUM(provision_amount) FILTER (WHERE days_past_due > 90) as high_risk_provision
                FROM {self.schema}.bad_debt_provision
                WHERE created_at <= $1
                AND (reversed_at IS NULL OR reversed_at > $1)
                """,
                as_of_date,
            )
            return dict(row) if row else {}
    
    async def reverse_provision(
        self,
        provision_id: UUID,
        reversed_by: UUID,
        reason: str,
    ) -> bool:
        """Reverse a provision."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.bad_debt_provision
                SET reversed_by = $2, reversal_reason = $3, reversed_at = NOW()
                WHERE provision_id = $1
                """,
                provision_id, reversed_by, reason,
            )
            return "UPDATE 1" in result


class PostgresqlBlockRepository:
    """Repository for blocks - Account/transaction blocks."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def create_block(
        self,
        entity_type: str,  # account, customer, transaction_type
        entity_id: str,
        block_type: str,  # debit, credit, all, specific_channel
        block_reason: str,
        blocked_by: UUID,
        legal_reference: Optional[str] = None,
        expires_at: Optional[datetime] = None,
    ) -> UUID:
        """Create block."""
        block_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.blocks (
                    block_id, entity_type, entity_id, block_type,
                    block_reason, blocked_by, legal_reference,
                    expires_at, is_active, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, true, NOW())
                """,
                block_id, entity_type, entity_id, block_type,
                block_reason, blocked_by, legal_reference, expires_at,
            )
        
        logger.warning(f"Block created: {block_type} on {entity_type}:{entity_id}")
        return block_id
    
    async def remove_block(
        self,
        block_id: UUID,
        removed_by: UUID,
        removal_reason: str,
    ) -> bool:
        """Remove block."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.blocks
                SET is_active = false, removed_by = $2,
                    removal_reason = $3, removed_at = NOW()
                WHERE block_id = $1
                """,
                block_id, removed_by, removal_reason,
            )
            return "UPDATE 1" in result
    
    async def check_blocked(
        self,
        entity_type: str,
        entity_id: str,
        operation: str,  # debit, credit
    ) -> Dict[str, Any]:
        """Check if entity is blocked for operation."""
        async with self.pool.acquire() as conn:
            block = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.blocks
                WHERE entity_type = $1
                AND entity_id = $2
                AND is_active = true
                AND (expires_at IS NULL OR expires_at > NOW())
                AND (
                    block_type = 'all'
                    OR block_type = $3
                    OR (block_type = 'debit' AND $3 IN ('debit', 'withdrawal'))
                    OR (block_type = 'credit' AND $3 IN ('credit', 'deposit'))
                )
                ORDER BY created_at DESC
                LIMIT 1
                """,
                entity_type, entity_id, operation,
            )
            
            if block:
                return {
                    "blocked": True,
                    "block_id": block["block_id"],
                    "block_type": block["block_type"],
                    "block_reason": block["block_reason"],
                    "legal_reference": block.get("legal_reference"),
                }
            
            return {"blocked": False}
    
    async def get_active_blocks(
        self,
        entity_type: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Get active blocks."""
        async with self.pool.acquire() as conn:
            query = f"""
                SELECT * FROM {self.schema}.blocks
                WHERE is_active = true
                AND (expires_at IS NULL OR expires_at > NOW())
            """
            params = []
            
            if entity_type:
                query += f" AND entity_type = ${len(params) + 1}"
                params.append(entity_type)
            
            query += " ORDER BY created_at DESC"
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]


class PostgresqlGeographicAnchorRepository:
    """Repository for geographic_anchors - Geographic restrictions."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def create_anchor(
        self,
        anchor_name: str,
        anchor_type: str,  # country, region, city, coordinates
        country_code: str,
        region_code: Optional[str] = None,
        city: Optional[str] = None,
        latitude: Optional[Decimal] = None,
        longitude: Optional[Decimal] = None,
        radius_km: Optional[Decimal] = None,
        restriction_level: str = "monitor",  # allow, block, monitor
    ) -> UUID:
        """Create geographic anchor."""
        anchor_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.geographic_anchors (
                    anchor_id, anchor_name, anchor_type, country_code,
                    region_code, city, latitude, longitude, radius_km,
                    restriction_level, is_active, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, true, NOW())
                """,
                anchor_id, anchor_name, anchor_type, country_code,
                region_code, city, latitude, longitude, radius_km,
                restriction_level,
            )
        
        return anchor_id
    
    async def check_location(
        self,
        country_code: str,
        latitude: Optional[Decimal] = None,
        longitude: Optional[Decimal] = None,
    ) -> Dict[str, Any]:
        """Check location against geographic anchors."""
        async with self.pool.acquire() as conn:
            # Check country-level restriction
            country_anchor = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.geographic_anchors
                WHERE anchor_type = 'country'
                AND country_code = $1
                AND is_active = true
                ORDER BY created_at DESC
                LIMIT 1
                """,
                country_code,
            )
            
            if country_anchor:
                return {
                    "allowed": country_anchor["restriction_level"] != "block",
                    "level": "country",
                    "restriction": country_anchor["restriction_level"],
                    "anchor_id": country_anchor["anchor_id"],
                }
            
            # Check coordinate-based if provided
            if latitude and longitude:
                # This would use PostGIS in production
                coord_anchor = await conn.fetchrow(
                    f"""
                    SELECT * FROM {self.schema}.geographic_anchors
                    WHERE anchor_type = 'coordinates'
                    AND is_active = true
                    ORDER BY created_at DESC
                    LIMIT 1
                    """,
                )
                
                if coord_anchor:
                    # Simple distance calculation (would use PostGIS in production)
                    return {
                        "allowed": coord_anchor["restriction_level"] != "block",
                        "level": "coordinates",
                        "restriction": coord_anchor["restriction_level"],
                        "anchor_id": coord_anchor["anchor_id"],
                    }
            
            return {"allowed": True, "level": None, "restriction": None}


class PostgresqlRegionRepository:
    """Repository for regions - Regional configuration."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def create_region(
        self,
        region_code: str,
        region_name: str,
        parent_region_id: Optional[UUID] = None,
        timezone: str = "UTC",
        currency_code: Optional[str] = None,
        regulatory_authority: Optional[str] = None,
    ) -> UUID:
        """Create region."""
        region_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.regions (
                    region_id, region_code, region_name, parent_region_id,
                    timezone, currency_code, regulatory_authority,
                    is_active, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, true, NOW())
                ON CONFLICT (region_code) DO UPDATE
                SET region_name = EXCLUDED.region_name,
                    timezone = EXCLUDED.timezone,
                    updated_at = NOW()
                """,
                region_id, region_code, region_name, parent_region_id,
                timezone, currency_code, regulatory_authority,
            )
        
        return region_id
    
    async def get_region(self, region_code: str) -> Optional[Dict[str, Any]]:
        """Get region by code."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.regions
                WHERE region_code = $1 AND is_active = true
                """,
                region_code,
            )
            return dict(row) if row else None
    
    async def get_region_hierarchy(self, region_id: UUID) -> List[Dict[str, Any]]:
        """Get region hierarchy."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                WITH RECURSIVE region_tree AS (
                    SELECT * FROM {self.schema}.regions
                    WHERE region_id = $1
                    UNION ALL
                    SELECT r.* FROM {self.schema}.regions r
                    JOIN region_tree rt ON r.parent_region_id = rt.region_id
                )
                SELECT * FROM region_tree
                ORDER BY created_at
                """,
                region_id,
            )
            return [dict(row) for row in rows]


class PostgresqlLedgerSecurityConfigRepository:
    """Repository for ledger_security_config - Security policies."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def set_config(
        self,
        config_key: str,
        config_value: str,
        config_type: str = "string",  # string, number, boolean, json
        description: Optional[str] = None,
        encrypted: bool = False,
        valid_from: Optional[datetime] = None,
        valid_until: Optional[datetime] = None,
    ) -> UUID:
        """Set security configuration."""
        config_id = uuid4()
        valid_from = valid_from or datetime.now(timezone.utc)
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.ledger_security_config (
                    config_id, config_key, config_value, config_type,
                    description, encrypted, valid_from, valid_until, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())
                ON CONFLICT (config_key, valid_from) DO UPDATE
                SET config_value = EXCLUDED.config_value,
                    config_type = EXCLUDED.config_type,
                    description = EXCLUDED.description,
                    updated_at = NOW()
                """,
                config_id, config_key, config_value, config_type,
                description, encrypted, valid_from, valid_until,
            )
        
        return config_id
    
    async def get_config(
        self,
        config_key: str,
        default: Any = None,
    ) -> Any:
        """Get configuration value."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT config_value, config_type FROM {self.schema}.ledger_security_config
                WHERE config_key = $1
                AND valid_from <= NOW()
                AND (valid_until IS NULL OR valid_until > NOW())
                ORDER BY valid_from DESC
                LIMIT 1
                """,
                config_key,
            )
            
            if not row:
                return default
            
            value = row["config_value"]
            config_type = row["config_type"]
            
            if config_type == "number":
                return Decimal(value)
            elif config_type == "boolean":
                return value.lower() in ("true", "1", "yes")
            elif config_type == "json":
                return json.loads(value)
            else:
                return value
    
    async def get_all_configs(self) -> Dict[str, Any]:
        """Get all active configurations."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT DISTINCT ON (config_key)
                    config_key, config_value, config_type
                FROM {self.schema}.ledger_security_config
                WHERE valid_from <= NOW()
                AND (valid_until IS NULL OR valid_until > NOW())
                ORDER BY config_key, valid_from DESC
                """
            )
            
            configs = {}
            for row in rows:
                key = row["config_key"]
                value = row["config_value"]
                config_type = row["config_type"]
                
                if config_type == "number":
                    configs[key] = Decimal(value)
                elif config_type == "boolean":
                    configs[key] = value.lower() in ("true", "1", "yes")
                elif config_type == "json":
                    configs[key] = json.loads(value)
                else:
                    configs[key] = value
            
            return configs


__all__ = [
    "PostgresqlTransactionTypeRepository",
    "PostgresqlMovementTypeRepository",
    "PostgresqlExchangeRateRepository",
    "PostgresqlCommissionScheduleRepository",
    "PostgresqlBadDebtProvisionRepository",
    "PostgresqlBlockRepository",
    "PostgresqlGeographicAnchorRepository",
    "PostgresqlRegionRepository",
    "PostgresqlLedgerSecurityConfigRepository",
]
