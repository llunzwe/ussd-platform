"""PostgreSQL High Availability and Disaster Recovery repositories.

Implements HA/DR tables:
- cluster_nodes, cluster_configuration
- failover_history, health_check_results
- region_configuration, replication_status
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


class PostgresqlClusterNodeRepository:
    """Repository for ha.cluster_nodes - Cluster node management."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "ha"
    
    async def register_node(
        self,
        node_name: str,
        node_type: str,  # primary, standby, witness
        host_address: str,
        port: int,
        region: str,
        data_center: Optional[str] = None,
        priority: int = 100,
    ) -> UUID:
        """Register cluster node."""
        node_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.cluster_nodes (
                    node_id, node_name, node_type, host_address, port,
                    region, data_center, priority, status, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'online', NOW())
                ON CONFLICT (node_name) DO UPDATE
                SET node_type = EXCLUDED.node_type,
                    host_address = EXCLUDED.host_address,
                    port = EXCLUDED.port,
                    updated_at = NOW()
                """,
                node_id, node_name, node_type, host_address, port,
                region, data_center, priority,
            )
        
        return node_id
    
    async def get_node(self, node_id: UUID) -> Optional[Dict[str, Any]]:
        """Get node by ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.cluster_nodes WHERE node_id = $1",
                node_id,
            )
            return dict(row) if row else None
    
    async def get_node_by_name(self, node_name: str) -> Optional[Dict[str, Any]]:
        """Get node by name."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.cluster_nodes WHERE node_name = $1",
                node_name,
            )
            return dict(row) if row else None
    
    async def update_status(
        self,
        node_id: UUID,
        status: str,  # online, offline, recovering, maintenance
        last_seen_at: Optional[datetime] = None,
    ) -> bool:
        """Update node status."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.cluster_nodes
                SET status = $2, last_seen_at = COALESCE($3, NOW()), updated_at = NOW()
                WHERE node_id = $1
                """,
                node_id, status, last_seen_at,
            )
            return "UPDATE 1" in result
    
    async def list_nodes(
        self,
        status: Optional[str] = None,
        region: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """List cluster nodes."""
        async with self.pool.acquire() as conn:
            query = f"SELECT * FROM {self.schema}.cluster_nodes WHERE 1=1"
            params = []
            
            if status:
                query += f" AND status = ${len(params) + 1}"
                params.append(status)
            
            if region:
                query += f" AND region = ${len(params) + 1}"
                params.append(region)
            
            query += " ORDER BY priority ASC, node_name"
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]
    
    async def get_primary_node(self) -> Optional[Dict[str, Any]]:
        """Get current primary node."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.cluster_nodes
                WHERE node_type = 'primary'
                AND status = 'online'
                ORDER BY last_seen_at DESC NULLS LAST
                LIMIT 1
                """
            )
            return dict(row) if row else None
    
    async def get_standby_nodes(self) -> List[Dict[str, Any]]:
        """Get healthy standby nodes."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.cluster_nodes
                WHERE node_type = 'standby'
                AND status = 'online'
                ORDER BY priority ASC
                """
            )
            return [dict(row) for row in rows]


class PostgresqlClusterConfigurationRepository:
    """Repository for ha.cluster_configuration - Cluster settings."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "ha"
    
    async def set_config(
        self,
        config_key: str,
        config_value: str,
        config_type: str = "string",  # string, number, boolean, json
        description: Optional[str] = None,
        node_specific: bool = False,
        node_id: Optional[UUID] = None,
    ) -> UUID:
        """Set cluster configuration."""
        config_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.cluster_configuration (
                    config_id, config_key, config_value, config_type,
                    description, node_specific, node_id, updated_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
                ON CONFLICT (config_key, COALESCE(node_id, '00000000-0000-0000-0000-000000000000'::uuid))
                DO UPDATE SET
                    config_value = EXCLUDED.config_value,
                    config_type = EXCLUDED.config_type,
                    updated_at = NOW()
                """,
                config_id, config_key, config_value, config_type,
                description, node_specific, node_id,
            )
        
        return config_id
    
    async def get_config(
        self,
        config_key: str,
        node_id: Optional[UUID] = None,
        default: Any = None,
    ) -> Any:
        """Get configuration value."""
        async with self.pool.acquire() as conn:
            # Try node-specific first
            if node_id:
                row = await conn.fetchrow(
                    f"""
                    SELECT config_value, config_type FROM {self.schema}.cluster_configuration
                    WHERE config_key = $1
                    AND node_specific = true
                    AND node_id = $2
                    """,
                    config_key, node_id,
                )
                
                if row:
                    return self._convert_value(row["config_value"], row["config_type"])
            
            # Fall back to global
            row = await conn.fetchrow(
                f"""
                SELECT config_value, config_type FROM {self.schema}.cluster_configuration
                WHERE config_key = $1
                AND node_specific = false
                """,
                config_key,
            )
            
            if row:
                return self._convert_value(row["config_value"], row["config_type"])
            
            return default
    
    def _convert_value(self, value: str, config_type: str) -> Any:
        """Convert config value to appropriate type."""
        if config_type == "number":
            return Decimal(value)
        elif config_type == "boolean":
            return value.lower() in ("true", "1", "yes")
        elif config_type == "json":
            return json.loads(value)
        return value


class PostgresqlFailoverHistoryRepository:
    """Repository for ha.failover_history - Failover event tracking."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "ha"
    
    async def record_failover(
        self,
        old_primary_node_id: UUID,
        new_primary_node_id: UUID,
        failover_type: str,  # automatic, manual, forced
        failover_reason: str,
        triggered_by: Optional[UUID] = None,
        replication_lag_at_failover: Optional[int] = None,
        data_loss_seconds: Optional[int] = None,
    ) -> UUID:
        """Record failover event."""
        failover_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.failover_history (
                    failover_id, old_primary_node_id, new_primary_node_id,
                    failover_type, failover_reason, triggered_by,
                    replication_lag_at_failover, data_loss_seconds,
                    started_at, status
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW(), 'in_progress')
                """,
                failover_id, old_primary_node_id, new_primary_node_id,
                failover_type, failover_reason, triggered_by,
                replication_lag_at_failover, data_loss_seconds,
            )
        
        logger.critical(
            f"Failover initiated: {old_primary_node_id} -> {new_primary_node_id}"
        )
        return failover_id
    
    async def complete_failover(
        self,
        failover_id: UUID,
        status: str,  # completed, failed, rolled_back
        completed_at: Optional[datetime] = None,
        error_message: Optional[str] = None,
    ) -> bool:
        """Mark failover as completed."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.failover_history
                SET status = $2, completed_at = COALESCE($3, NOW()),
                    error_message = $4, updated_at = NOW()
                WHERE failover_id = $1
                """,
                failover_id, status, completed_at, error_message,
            )
            return "UPDATE 1" in result
    
    async def get_failover_history(
        self,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        """Get failover history."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT fh.*, 
                       op.node_name as old_primary_name,
                       np.node_name as new_primary_name
                FROM {self.schema}.failover_history fh
                JOIN {self.schema}.cluster_nodes op ON fh.old_primary_node_id = op.node_id
                JOIN {self.schema}.cluster_nodes np ON fh.new_primary_node_id = np.node_id
                ORDER BY fh.started_at DESC
                LIMIT $1
                """,
                limit,
            )
            return [dict(row) for row in rows]
    
    async def get_failover_stats(self, days: int = 30) -> Dict[str, Any]:
        """Get failover statistics."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT 
                    COUNT(*) as total_failovers,
                    COUNT(*) FILTER (WHERE status = 'completed') as successful_failovers,
                    COUNT(*) FILTER (WHERE status = 'failed') as failed_failovers,
                    COUNT(*) FILTER (WHERE failover_type = 'automatic') as automatic_failovers,
                    AVG(EXTRACT(EPOCH FROM (completed_at - started_at))) as avg_duration_seconds,
                    COALESCE(SUM(data_loss_seconds), 0) as total_data_loss_seconds
                FROM {self.schema}.failover_history
                WHERE started_at >= NOW() - ($1 * INTERVAL '1 day')
                """,
                days,
            )
            return dict(row) if row else {}
    
    async def get_last_successful_failover(self) -> Optional[Dict[str, Any]]:
        """Get last successful failover."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.failover_history
                WHERE status = 'completed'
                ORDER BY completed_at DESC
                LIMIT 1
                """
            )
            return dict(row) if row else None


class PostgresqlHealthCheckResultRepository:
    """Repository for ha.health_check_results - Node health monitoring."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "ha"
    
    async def record_check(
        self,
        node_id: UUID,
        check_type: str,  # connectivity, replication, disk_space, memory, cpu
        status: str,  # healthy, warning, critical
        response_time_ms: Optional[int] = None,
        details: Optional[Dict] = None,
    ) -> UUID:
        """Record health check result."""
        check_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.health_check_results (
                    check_id, node_id, check_type, status,
                    response_time_ms, details, checked_at
                ) VALUES ($1, $2, $3, $4, $5, $6, NOW())
                """,
                check_id, node_id, check_type, status,
                response_time_ms, json.dumps(details) if details else None,
            )
        
        if status == "critical":
            logger.error(f"Critical health check: {node_id} - {check_type}")
        elif status == "warning":
            logger.warning(f"Warning health check: {node_id} - {check_type}")
        
        return check_id
    
    async def get_latest_checks(
        self,
        node_id: Optional[UUID] = None,
    ) -> List[Dict[str, Any]]:
        """Get latest health check for each type."""
        async with self.pool.acquire() as conn:
            query = f"""
                SELECT DISTINCT ON (node_id, check_type)
                    hcr.*, cn.node_name
                FROM {self.schema}.health_check_results hcr
                JOIN {self.schema}.cluster_nodes cn ON hcr.node_id = cn.node_id
                WHERE 1=1
            """
            params = []
            
            if node_id:
                query += f" AND hcr.node_id = ${len(params) + 1}"
                params.append(node_id)
            
            query += " ORDER BY node_id, check_type, checked_at DESC"
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]
    
    async def get_unhealthy_nodes(self) -> List[Dict[str, Any]]:
        """Get nodes with unhealthy checks."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT DISTINCT ON (hcr.node_id)
                    hcr.*, cn.node_name, cn.node_type
                FROM {self.schema}.health_check_results hcr
                JOIN {self.schema}.cluster_nodes cn ON hcr.node_id = cn.node_id
                WHERE hcr.status IN ('warning', 'critical')
                AND hcr.checked_at >= NOW() - INTERVAL '5 minutes'
                ORDER BY hcr.node_id, hcr.checked_at DESC
                """
            )
            return [dict(row) for row in rows]
    
    async def get_node_health_summary(self, node_id: UUID) -> Dict[str, Any]:
        """Get health summary for node."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT 
                    COUNT(*) FILTER (WHERE status = 'healthy') as healthy_checks,
                    COUNT(*) FILTER (WHERE status = 'warning') as warning_checks,
                    COUNT(*) FILTER (WHERE status = 'critical') as critical_checks,
                    AVG(response_time_ms) as avg_response_time,
                    MAX(checked_at) as last_check
                FROM {self.schema}.health_check_results
                WHERE node_id = $1
                AND checked_at >= NOW() - INTERVAL '1 hour'
                """,
                node_id,
            )
            
            summary = dict(row) if row else {}
            total = (summary.get("healthy_checks", 0) + 
                    summary.get("warning_checks", 0) + 
                    summary.get("critical_checks", 0))
            
            if total > 0:
                healthy_pct = summary.get("healthy_checks", 0) / total * 100
                summary["health_percentage"] = round(healthy_pct, 2)
            else:
                summary["health_percentage"] = 0
            
            return summary


class PostgresqlRegionConfigurationRepository:
    """Repository for ha.region_configuration - Multi-region setup."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "ha"
    
    async def configure_region(
        self,
        region_name: str,
        region_code: str,
        is_primary: bool = False,
        replication_mode: str = "async",  # sync, async
        failover_priority: int = 100,
        latency_threshold_ms: int = 100,
    ) -> UUID:
        """Configure region."""
        region_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.region_configuration (
                    region_id, region_name, region_code, is_primary,
                    replication_mode, failover_priority, latency_threshold_ms,
                    is_active, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, true, NOW())
                ON CONFLICT (region_code) DO UPDATE
                SET region_name = EXCLUDED.region_name,
                    is_primary = EXCLUDED.is_primary,
                    updated_at = NOW()
                """,
                region_id, region_name, region_code, is_primary,
                replication_mode, failover_priority, latency_threshold_ms,
            )
        
        return region_id
    
    async def get_region(self, region_code: str) -> Optional[Dict[str, Any]]:
        """Get region configuration."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.region_configuration
                WHERE region_code = $1 AND is_active = true
                """,
                region_code,
            )
            return dict(row) if row else None
    
    async def get_primary_region(self) -> Optional[Dict[str, Any]]:
        """Get primary region."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.region_configuration
                WHERE is_primary = true
                AND is_active = true
                LIMIT 1
                """
            )
            return dict(row) if row else None
    
    async def list_regions(self) -> List[Dict[str, Any]]:
        """List all active regions."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.region_configuration
                WHERE is_active = true
                ORDER BY failover_priority ASC
                """
            )
            return [dict(row) for row in rows]
    
    async def update_region_status(
        self,
        region_id: UUID,
        is_active: bool,
    ) -> bool:
        """Update region active status."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.region_configuration
                SET is_active = $2, updated_at = NOW()
                WHERE region_id = $1
                """,
                region_id, is_active,
            )
            return "UPDATE 1" in result


__all__ = [
    "PostgresqlClusterNodeRepository",
    "PostgresqlClusterConfigurationRepository",
    "PostgresqlFailoverHistoryRepository",
    "PostgresqlHealthCheckResultRepository",
    "PostgresqlRegionConfigurationRepository",
]
