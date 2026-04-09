"""USSD routing and menu configuration repositories.

Manages USSD shortcode routing, menu trees, and navigation flows
for dynamic USSD application configuration.
"""

import json
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

import asyncpg

from ussd_ledger.config import get_settings
from ussd_ledger.domain.ports.repositories import PaginatedResult, Pagination

logger = logging.getLogger(__name__)


class RoutingResult:
    """Result of shortcode resolution."""
    
    def __init__(
        self,
        found: bool,
        application_id: Optional[UUID] = None,
        route_type: Optional[str] = None,
        device_profile: Optional[str] = None,
        menu_id: Optional[UUID] = None,
        circuit_breaker_status: str = "closed",
        error_message: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ):
        self.found = found
        self.application_id = application_id
        self.route_type = route_type
        self.device_profile = device_profile
        self.menu_id = menu_id
        self.circuit_breaker_status = circuit_breaker_status
        self.error_message = error_message
        self.metadata = metadata or {}


class MenuConfiguration:
    """USSD menu configuration."""
    
    def __init__(
        self,
        menu_id: UUID,
        application_id: UUID,
        menu_name: str,
        menu_code: str,
        version: int,
        is_active: bool,
        menu_tree: Dict[str, Any],
        languages: List[str],
        created_at: datetime,
        updated_at: datetime,
    ):
        self.menu_id = menu_id
        self.application_id = application_id
        self.menu_name = menu_name
        self.menu_code = menu_code
        self.version = version
        self.is_active = is_active
        self.menu_tree = menu_tree
        self.languages = languages
        self.created_at = created_at
        self.updated_at = updated_at


class PostgresqlShortcodeRoutingRepository:
    """Shortcode routing repository for USSD request routing.
    
    Implements:
    - Shortcode to application resolution
    - Circuit breaker pattern for failing routes
    - A/B testing support
    - Canary deployments
    - Geographic routing
    """
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = get_settings().database.ussd_schema
    
    async def resolve_shortcode(
        self,
        ussd_string: str,
        operator_code: str,
        device_type: str = "feature_phone",
        msisdn: Optional[str] = None,
    ) -> RoutingResult:
        """Resolve USSD string to application.
        
        Uses database function for complex routing logic including:
        - Pattern matching on USSD string
        - Operator-specific routing
        - Circuit breaker checks
        - Geographic routing
        
        Args:
            ussd_string: Full USSD string (e.g., "*384*123#")
            operator_code: Mobile operator code
            device_type: Device type (feature_phone, smartphone)
            msisdn: Optional MSISDN for geographic routing
            
        Returns:
            RoutingResult with application mapping
        """
        async with self.pool.acquire() as conn:
            # Use database function for routing resolution
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.resolve_shortcode(
                    p_ussd_string := $1,
                    p_operator_code := $2,
                    p_device_type := $3
                )
                """,
                ussd_string,
                operator_code,
                device_type,
            )
            
            if row and row.get("application_id"):
                return RoutingResult(
                    found=True,
                    application_id=UUID(row["application_id"]),
                    route_type=row.get("route_type", "direct"),
                    device_profile=row.get("device_profile", "default"),
                    menu_id=UUID(row["menu_id"]) if row.get("menu_id") else None,
                    circuit_breaker_status=row.get("circuit_breaker_status", "closed"),
                )
            
            # No route found
            return RoutingResult(
                found=False,
                error_message="Service not available for this USSD code",
                circuit_breaker_status="open",
            )
    
    async def create_route(
        self,
        ussd_pattern: str,
        application_id: UUID,
        operator_codes: List[str],
        priority: int = 100,
        is_active: bool = True,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> UUID:
        """Create shortcode routing rule.
        
        Args:
            ussd_pattern: USSD pattern (e.g., "*384*", "*123#")
            application_id: Target application
            operator_codes: List of applicable operators
            priority: Routing priority (lower = higher priority)
            is_active: Whether route is active
            metadata: Additional routing metadata
            
        Returns:
            Routing ID
        """
        routing_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.shortcode_routing (
                    routing_id, ussd_pattern, application_id,
                    operator_codes, priority, is_active,
                    circuit_breaker_state, metadata, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, 'closed', $7, NOW())
                """,
                routing_id,
                ussd_pattern,
                application_id,
                operator_codes,
                priority,
                is_active,
                json.dumps(metadata) if metadata else None,
            )
        
        logger.info(
            f"Created routing rule: {ussd_pattern} -> {application_id} "
            f"(operators: {', '.join(operator_codes)})"
        )
        return routing_id
    
    async def record_routing_decision(
        self,
        routing_id: UUID,
        application_id: UUID,
        success: bool,
        response_time_ms: int,
        error_type: Optional[str] = None,
    ) -> None:
        """Record routing metrics for circuit breaker.
        
        This feeds into the circuit breaker pattern to detect
        failing routes and automatically disable them.
        """
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.routing_metrics (
                    routing_id, application_id, timestamp,
                    success, response_time_ms, error_type
                ) VALUES ($1, $2, NOW(), $3, $4, $5)
                """,
                routing_id,
                application_id,
                success,
                response_time_ms,
                error_type,
            )
        
        # Log slow responses
        if response_time_ms > 5000:
            logger.warning(
                f"Slow routing response: {routing_id} took {response_time_ms}ms"
            )
    
    async def update_circuit_breaker(
        self,
        routing_id: UUID,
        state: str,
        reason: Optional[str] = None,
    ) -> None:
        """Update circuit breaker state for route.
        
        States: closed (normal), open (failing), half_open (testing)
        """
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                UPDATE {self.schema}.shortcode_routing
                SET circuit_breaker_state = $2,
                    circuit_breaker_changed_at = NOW(),
                    circuit_breaker_reason = $3
                WHERE routing_id = $1
                """,
                routing_id,
                state,
                reason,
            )
        
        logger.info(f"Circuit breaker for {routing_id}: {state} - {reason}")
    
    async def list_routes(
        self,
        application_id: Optional[UUID] = None,
        is_active: Optional[bool] = None,
        pagination: Optional[Pagination] = None,
    ) -> PaginatedResult:
        """List routing rules."""
        async with self.pool.acquire() as conn:
            where_clause = "WHERE 1=1"
            params = []
            
            if application_id:
                where_clause += f" AND application_id = ${len(params) + 1}"
                params.append(application_id)
            
            if is_active is not None:
                where_clause += f" AND is_active = ${len(params) + 1}"
                params.append(is_active)
            
            count = await conn.fetchval(
                f"SELECT COUNT(*) FROM {self.schema}.shortcode_routing {where_clause}",
                *params,
            )
            
            limit = pagination.limit if pagination else 50
            offset = pagination.offset if pagination else 0
            
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.shortcode_routing
                {where_clause}
                ORDER BY priority ASC, created_at DESC
                LIMIT ${len(params) + 1} OFFSET ${len(params) + 2}
                """,
                *params,
                limit,
                offset,
            )
            
            items = [dict(row) for row in rows]
            
            return PaginatedResult(
                items=items,
                total_count=count,
                next_cursor=None,
                previous_cursor=None,
            )
    
    async def get_route_metrics(
        self,
        routing_id: UUID,
        hours: int = 24,
    ) -> Dict[str, Any]:
        """Get routing metrics for circuit breaker decisions."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT 
                    COUNT(*) as total_requests,
                    SUM(CASE WHEN success THEN 1 ELSE 0 END) as successful,
                    SUM(CASE WHEN NOT success THEN 1 ELSE 0 END) as failed,
                    AVG(response_time_ms) as avg_response_time,
                    PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY response_time_ms) as p95_response_time
                FROM {self.schema}.routing_metrics
                WHERE routing_id = $1
                AND timestamp >= NOW() - ($2 * INTERVAL '1 hour')
                """,
                routing_id,
                hours,
            )
            
            if not row:
                return {
                    "total_requests": 0,
                    "success_rate": 1.0,
                    "avg_response_time": 0,
                    "p95_response_time": 0,
                }
            
            total = row["total_requests"]
            successful = row["successful"]
            
            return {
                "total_requests": total,
                "successful": successful,
                "failed": row["failed"],
                "success_rate": successful / total if total > 0 else 1.0,
                "avg_response_time": row["avg_response_time"] or 0,
                "p95_response_time": row["p95_response_time"] or 0,
            }


class PostgresqlMenuConfigurationRepository:
    """Menu configuration repository for USSD menu trees.
    
    Manages:
    - Menu tree definitions
    - Multi-language support
    - A/B testing variants
    - Version control
    """
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = get_settings().database.ussd_schema
    
    async def create_menu(
        self,
        application_id: UUID,
        menu_name: str,
        menu_code: str,
        menu_tree: Dict[str, Any],
        languages: List[str],
    ) -> UUID:
        """Create menu configuration.
        
        Args:
            application_id: Owning application
            menu_name: Human-readable name
            menu_code: Unique code for menu
            menu_tree: Menu tree structure
            languages: Supported languages
            
        Returns:
            Menu ID
        """
        menu_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.menu_configurations (
                    menu_id, application_id, menu_name, menu_code,
                    version, is_active, menu_tree, languages,
                    created_at, updated_at
                ) VALUES ($1, $2, $3, $4, 1, true, $5, $6, NOW(), NOW())
                """,
                menu_id,
                application_id,
                menu_name,
                menu_code,
                json.dumps(menu_tree),
                languages,
            )
        
        logger.info(f"Created menu configuration: {menu_name} ({menu_code})")
        return menu_id
    
    async def get_menu(
        self,
        menu_id: UUID,
        version: Optional[int] = None,
    ) -> Optional[MenuConfiguration]:
        """Get menu configuration."""
        async with self.pool.acquire() as conn:
            if version:
                row = await conn.fetchrow(
                    f"""
                    SELECT * FROM {self.schema}.menu_configurations
                    WHERE menu_id = $1 AND version = $2
                    """,
                    menu_id,
                    version,
                )
            else:
                # Get latest active version
                row = await conn.fetchrow(
                    f"""
                    SELECT * FROM {self.schema}.menu_configurations
                    WHERE menu_id = $1 AND is_active = true
                    ORDER BY version DESC
                    LIMIT 1
                    """,
                    menu_id,
                )
            
            if not row:
                return None
            
            return self._row_to_menu(row)
    
    async def get_menu_by_code(
        self,
        menu_code: str,
        application_id: UUID,
    ) -> Optional[MenuConfiguration]:
        """Get menu by code."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.menu_configurations
                WHERE menu_code = $1 AND application_id = $2 AND is_active = true
                ORDER BY version DESC
                LIMIT 1
                """,
                menu_code,
                application_id,
            )
            
            if not row:
                return None
            
            return self._row_to_menu(row)
    
    async def update_menu(
        self,
        menu_id: UUID,
        menu_tree: Dict[str, Any],
        languages: Optional[List[str]] = None,
    ) -> int:
        """Update menu (creates new version).
        
        Returns:
            New version number
        """
        async with self.pool.acquire() as conn:
            async with conn.transaction():
                # Get current version
                current = await conn.fetchrow(
                    f"SELECT version, is_active FROM {self.schema}.menu_configurations WHERE menu_id = $1",
                    menu_id,
                )
                
                if not current:
                    raise ValueError(f"Menu not found: {menu_id}")
                
                new_version = current["version"] + 1
                
                # Deactivate old version
                await conn.execute(
                    f"""
                    UPDATE {self.schema}.menu_configurations
                    SET is_active = false
                    WHERE menu_id = $1 AND version = $2
                    """,
                    menu_id,
                    current["version"],
                )
                
                # Insert new version
                await conn.execute(
                    f"""
                    INSERT INTO {self.schema}.menu_configurations (
                        menu_id, application_id, menu_name, menu_code,
                        version, is_active, menu_tree, languages,
                        created_at, updated_at
                    )
                    SELECT 
                        menu_id, application_id, menu_name, menu_code,
                        $2, true, $3, COALESCE($4, languages),
                        created_at, NOW()
                    FROM {self.schema}.menu_configurations
                    WHERE menu_id = $1 AND version = $5
                    """,
                    menu_id,
                    new_version,
                    json.dumps(menu_tree),
                    languages,
                    current["version"],
                )
        
        logger.info(f"Updated menu {menu_id} to version {new_version}")
        return new_version
    
    async def record_navigation(
        self,
        session_id: UUID,
        menu_id: UUID,
        from_state: str,
        to_state: str,
        user_input: str,
        response_time_ms: int,
    ) -> None:
        """Record menu navigation for analytics."""
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.menu_navigation_history (
                    navigation_id, session_id, menu_id,
                    from_state, to_state, user_input,
                    response_time_ms, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
                """,
                uuid4(),
                session_id,
                menu_id,
                from_state,
                to_state,
                user_input,
                response_time_ms,
            )
    
    async def get_menu_analytics(
        self,
        menu_id: UUID,
        days: int = 7,
    ) -> Dict[str, Any]:
        """Get menu usage analytics."""
        async with self.pool.acquire() as conn:
            # Navigation statistics
            nav_row = await conn.fetchrow(
                f"""
                SELECT 
                    COUNT(*) as total_navigations,
                    COUNT(DISTINCT session_id) as unique_sessions,
                    AVG(response_time_ms) as avg_response_time
                FROM {self.schema}.menu_navigation_history
                WHERE menu_id = $1
                AND created_at >= NOW() - ($2 * INTERVAL '1 day')
                """,
                menu_id,
                days,
            )
            
            # Most used states
            state_rows = await conn.fetch(
                f"""
                SELECT 
                    to_state,
                    COUNT(*) as count
                FROM {self.schema}.menu_navigation_history
                WHERE menu_id = $1
                AND created_at >= NOW() - ($2 * INTERVAL '1 day')
                GROUP BY to_state
                ORDER BY count DESC
                LIMIT 10
                """,
                menu_id,
                days,
            )
            
            return {
                "total_navigations": nav_row["total_navigations"] if nav_row else 0,
                "unique_sessions": nav_row["unique_sessions"] if nav_row else 0,
                "avg_response_time": nav_row["avg_response_time"] if nav_row else 0,
                "top_states": [
                    {"state": row["to_state"], "count": row["count"]}
                    for row in state_rows
                ],
            }
    
    def _row_to_menu(self, row: asyncpg.Record) -> MenuConfiguration:
        """Convert database row to MenuConfiguration."""
        return MenuConfiguration(
            menu_id=row["menu_id"],
            application_id=row["application_id"],
            menu_name=row["menu_name"],
            menu_code=row["menu_code"],
            version=row["version"],
            is_active=row["is_active"],
            menu_tree=json.loads(row["menu_tree"]),
            languages=row["languages"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )
