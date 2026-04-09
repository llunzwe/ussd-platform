"""PostgreSQL feature flag repositories - Feature Flag Management.

Implements repositories for:
- app.feature_flags
- app.feature_flag_evaluations
"""

import json
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Union
from uuid import UUID, uuid4

import asyncpg

from ussd_ledger.domain.ports.repositories import PaginatedResult, Pagination

logger = logging.getLogger(__name__)


class PostgresqlFeatureFlagRepository:
    """PostgreSQL implementation for feature flag management.
    
    Manages feature flags and their evaluations.
    """
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "app"
    
    # =============================================================================
    # Feature Flag Management
    # =============================================================================
    
    async def create_flag(
        self,
        flag_key: str,
        flag_name: str,
        description: Optional[str] = None,
        default_value: bool = False,
        rules: Optional[List[Dict]] = None,
        targeting: Optional[Dict] = None,
        is_active: bool = True,
    ) -> UUID:
        """Create new feature flag.
        
        Args:
            flag_key: Unique identifier (e.g., "new-payment-flow")
            flag_name: Human-readable name
            description: Optional description
            default_value: Default state (True/False)
            rules: List of rules for gradual rollout
                [{"attribute": "user_id", "operator": "in", "values": ["123", "456"]}]
            targeting: Geo/device targeting
                {"countries": ["KE"], "percentage": 50}
        """
        flag_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.feature_flags (
                    flag_id, flag_key, flag_name, description,
                    default_value, rules, targeting, is_active, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())
                ON CONFLICT (flag_key) DO UPDATE
                SET flag_name = EXCLUDED.flag_name,
                    description = EXCLUDED.description,
                    default_value = EXCLUDED.default_value,
                    rules = EXCLUDED.rules,
                    targeting = EXCLUDED.targeting,
                    is_active = EXCLUDED.is_active,
                    updated_at = NOW()
                """,
                flag_id,
                flag_key,
                flag_name,
                description,
                default_value,
                json.dumps(rules) if rules else None,
                json.dumps(targeting) if targeting else None,
                is_active,
            )
        
        logger.info(f"Created feature flag: {flag_key} = {default_value}")
        return flag_id
    
    async def get_flag(
        self,
        flag_key: str,
        include_inactive: bool = False,
    ) -> Optional[Dict[str, Any]]:
        """Get feature flag by key."""
        async with self.pool.acquire() as conn:
            query = f"""
                SELECT * FROM {self.schema}.feature_flags
                WHERE flag_key = $1
            """
            if not include_inactive:
                query += " AND is_active = true"
            
            row = await conn.fetchrow(query, flag_key)
            return dict(row) if row else None
    
    async def list_flags(
        self,
        is_active: Optional[bool] = True,
        pagination: Optional[Pagination] = None,
    ) -> PaginatedResult:
        """List feature flags."""
        async with self.pool.acquire() as conn:
            where_clause = "WHERE 1=1"
            params = []
            
            if is_active is not None:
                where_clause += f" AND is_active = ${len(params) + 1}"
                params.append(is_active)
            
            count = await conn.fetchval(
                f"SELECT COUNT(*) FROM {self.schema}.feature_flags {where_clause}",
                *params,
            )
            
            limit = pagination.limit if pagination else 50
            offset = pagination.offset if pagination else 0
            
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.feature_flags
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
    
    async def update_flag(
        self,
        flag_key: str,
        flag_name: Optional[str] = None,
        description: Optional[str] = None,
        default_value: Optional[bool] = None,
        rules: Optional[List[Dict]] = None,
        targeting: Optional[Dict] = None,
        is_active: Optional[bool] = None,
    ) -> bool:
        """Update feature flag."""
        updates = []
        params = [flag_key]
        
        if flag_name is not None:
            updates.append(f"flag_name = ${len(params) + 1}")
            params.append(flag_name)
        
        if description is not None:
            updates.append(f"description = ${len(params) + 1}")
            params.append(description)
        
        if default_value is not None:
            updates.append(f"default_value = ${len(params) + 1}")
            params.append(default_value)
        
        if rules is not None:
            updates.append(f"rules = ${len(params) + 1}")
            params.append(json.dumps(rules))
        
        if targeting is not None:
            updates.append(f"targeting = ${len(params) + 1}")
            params.append(json.dumps(targeting))
        
        if is_active is not None:
            updates.append(f"is_active = ${len(params) + 1}")
            params.append(is_active)
        
        if not updates:
            return False
        
        updates.append("updated_at = NOW()")
        
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.feature_flags
                SET {', '.join(updates)}
                WHERE flag_key = $1
                """,
                *params,
            )
            return "UPDATE 1" in result
    
    async def delete_flag(self, flag_key: str) -> bool:
        """Soft delete feature flag."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.feature_flags
                SET is_active = false, updated_at = NOW()
                WHERE flag_key = $1
                """,
                flag_key,
            )
            return "UPDATE 1" in result
    
    async def toggle_flag(self, flag_key: str, value: bool) -> bool:
        """Toggle feature flag default value."""
        return await self.update_flag(flag_key, default_value=value)
    
    # =============================================================================
    # Feature Flag Evaluation
    # =============================================================================
    
    async def evaluate_flag(
        self,
        flag_key: str,
        context: Optional[Dict[str, Any]] = None,
    ) -> bool:
        """Evaluate feature flag for given context.
        
        Args:
            flag_key: Feature flag identifier
            context: Evaluation context (user_id, country, device, etc.)
        
        Returns:
            True if feature is enabled, False otherwise
        """
        flag = await self.get_flag(flag_key)
        
        if not flag:
            return False
        
        if not flag.get("is_active", True):
            return False
        
        # Start with default value
        result = flag.get("default_value", False)
        
        # Apply rules if context provided
        if context:
            rules = flag.get("rules", [])
            for rule in rules:
                if self._evaluate_rule(rule, context):
                    # Rule matched, use its value
                    result = rule.get("value", result)
                    break
            
            # Apply targeting
            targeting = flag.get("targeting", {})
            if targeting:
                result = self._apply_targeting(targeting, context, result)
        
        # Log evaluation
        await self._log_evaluation(flag["flag_id"], context, result)
        
        return result
    
    def _evaluate_rule(self, rule: Dict, context: Dict) -> bool:
        """Evaluate a single rule against context."""
        attribute = rule.get("attribute")
        operator = rule.get("operator")
        values = rule.get("values", [])
        
        if not attribute or attribute not in context:
            return False
        
        context_value = context[attribute]
        
        if operator == "equals":
            return str(context_value) == str(values)
        elif operator == "in":
            return str(context_value) in [str(v) for v in values]
        elif operator == "not_in":
            return str(context_value) not in [str(v) for v in values]
        elif operator == "contains":
            return str(values) in str(context_value)
        elif operator == "starts_with":
            return str(context_value).startswith(str(values))
        elif operator == "ends_with":
            return str(context_value).endswith(str(values))
        elif operator == "greater_than":
            try:
                return float(context_value) > float(values)
            except (ValueError, TypeError):
                return False
        elif operator == "less_than":
            try:
                return float(context_value) < float(values)
            except (ValueError, TypeError):
                return False
        elif operator == "percentage":
            # Use user_id hash for consistent bucketing
            import hashlib
            user_id = context.get("user_id", "")
            hash_val = int(hashlib.md5(f"{user_id}:{rule.get('flag_key', '')}".encode()).hexdigest(), 16)
            bucket = hash_val % 100
            return bucket < int(values)
        
        return False
    
    def _apply_targeting(
        self,
        targeting: Dict,
        context: Dict,
        default_value: bool,
    ) -> bool:
        """Apply targeting rules."""
        # Check country targeting
        countries = targeting.get("countries", [])
        if countries:
            user_country = context.get("country", "")
            if user_country not in countries:
                return False
        
        # Check percentage rollout
        percentage = targeting.get("percentage", 100)
        if percentage < 100:
            import hashlib
            user_id = context.get("user_id", "")
            hash_val = int(hashlib.md5(user_id.encode()).hexdigest(), 16)
            bucket = hash_val % 100
            if bucket >= percentage:
                return False
        
        # Check device targeting
        devices = targeting.get("devices", [])
        if devices:
            user_device = context.get("device", "")
            if user_device not in devices:
                return False
        
        return default_value
    
    async def _log_evaluation(
        self,
        flag_id: UUID,
        context: Optional[Dict],
        result: bool,
    ) -> None:
        """Log feature flag evaluation."""
        try:
            async with self.pool.acquire() as conn:
                await conn.execute(
                    f"""
                    INSERT INTO {self.schema}.feature_flag_evaluations (
                        evaluation_id, flag_id, context, result, created_at
                    ) VALUES ($1, $2, $3, $4, NOW())
                    """,
                    uuid4(),
                    flag_id,
                    json.dumps(context) if context else None,
                    result,
                )
        except Exception as e:
            # Don't fail evaluation if logging fails
            logger.warning(f"Failed to log flag evaluation: {e}")
    
    async def get_evaluation_stats(
        self,
        flag_key: str,
        hours: int = 24,
    ) -> Dict[str, Any]:
        """Get feature flag evaluation statistics."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT 
                    COUNT(*) as total_evaluations,
                    COUNT(*) FILTER (WHERE result = true) as enabled_count,
                    COUNT(*) FILTER (WHERE result = false) as disabled_count
                FROM {self.schema}.feature_flag_evaluations e
                JOIN {self.schema}.feature_flags f ON e.flag_id = f.flag_id
                WHERE f.flag_key = $1
                AND e.created_at >= NOW() - ($2 * INTERVAL '1 hour')
                """,
                flag_key,
                hours,
            )
            
            if not row:
                return {}
            
            total = row["total_evaluations"] or 0
            enabled = row["enabled_count"] or 0
            
            return {
                "flag_key": flag_key,
                "period_hours": hours,
                "total_evaluations": total,
                "enabled_count": enabled,
                "disabled_count": row["disabled_count"] or 0,
                "enabled_percentage": (enabled / total * 100) if total > 0 else 0,
            }
    
    # =============================================================================
    # Bulk Operations
    # =============================================================================
    
    async def evaluate_flags(
        self,
        flag_keys: List[str],
        context: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, bool]:
        """Evaluate multiple feature flags at once."""
        results = {}
        for key in flag_keys:
            results[key] = await self.evaluate_flag(key, context)
        return results
    
    async def get_all_enabled_flags(
        self,
        context: Optional[Dict[str, Any]] = None,
    ) -> List[str]:
        """Get all enabled feature flags for context."""
        flags = await self.list_flags(is_active=True)
        
        enabled = []
        for flag in flags.items:
            if await self.evaluate_flag(flag["flag_key"], context):
                enabled.append(flag["flag_key"])
        
        return enabled


__all__ = ["PostgresqlFeatureFlagRepository"]
