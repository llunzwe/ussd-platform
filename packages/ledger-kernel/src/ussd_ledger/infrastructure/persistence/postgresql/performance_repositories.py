"""PostgreSQL performance monitoring repositories.

Implements performance monitoring tables:
- slow_queries, query_performance
- index_usage, table_statistics
- cache_configuration, connection_pool_stats
- performance_alerts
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


class PostgresqlSlowQueryRepository:
    """Repository for performance.slow_queries - Slow query tracking."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "performance"
    
    async def record_slow_query(
        self,
        query_text: str,
        query_hash: str,
        execution_time_ms: int,
        rows_affected: int,
        rows_returned: int,
        database_name: str,
        user_name: str,
        application_name: Optional[str] = None,
        query_plan: Optional[Dict] = None,
    ) -> UUID:
        """Record slow query."""
        slow_query_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.slow_queries (
                    slow_query_id, query_text, query_hash, execution_time_ms,
                    rows_affected, rows_returned, database_name, user_name,
                    application_name, query_plan, recorded_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NOW())
                ON CONFLICT (query_hash, DATE(recorded_at)) DO UPDATE
                SET execution_time_ms = GREATEST({self.schema}.slow_queries.execution_time_ms, EXCLUDED.execution_time_ms),
                    call_count = {self.schema}.slow_queries.call_count + 1,
                    updated_at = NOW()
                """,
                slow_query_id, query_text, query_hash, execution_time_ms,
                rows_affected, rows_returned, database_name, user_name,
                application_name, json.dumps(query_plan) if query_plan else None,
            )
        
        if execution_time_ms > 10000:  # 10 seconds
            logger.warning(f"Very slow query detected: {execution_time_ms}ms - {query_hash}")
        
        return slow_query_id
    
    async def get_slow_queries(
        self,
        min_duration_ms: int = 1000,
        start_date: Optional[datetime] = None,
        end_date: Optional[datetime] = None,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        """Get slow queries."""
        async with self.pool.acquire() as conn:
            query = f"""
                SELECT * FROM {self.schema}.slow_queries
                WHERE execution_time_ms >= $1
            """
            params = [min_duration_ms]
            
            if start_date:
                query += f" AND recorded_at >= ${len(params) + 1}"
                params.append(start_date)
            
            if end_date:
                query += f" AND recorded_at <= ${len(params) + 1}"
                params.append(end_date)
            
            query += f" ORDER BY execution_time_ms DESC LIMIT ${len(params) + 1}"
            params.append(limit)
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]
    
    async def get_query_stats(self, days: int = 7) -> Dict[str, Any]:
        """Get slow query statistics."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT 
                    COUNT(*) as total_slow_queries,
                    AVG(execution_time_ms) as avg_time_ms,
                    MAX(execution_time_ms) as max_time_ms,
                    COUNT(DISTINCT query_hash) as unique_queries,
                    SUM(call_count) as total_calls
                FROM {self.schema}.slow_queries
                WHERE recorded_at >= NOW() - ($1 * INTERVAL '1 day')
                """,
                days,
            )
            return dict(row) if row else {}
    
    async def get_recurring_slow_queries(
        self,
        min_occurrences: int = 5,
        days: int = 7,
    ) -> List[Dict[str, Any]]:
        """Get queries that are frequently slow."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT 
                    query_hash,
                    MIN(query_text) as sample_query,
                    COUNT(*) as occurrence_count,
                    AVG(execution_time_ms) as avg_time_ms,
                    MAX(execution_time_ms) as max_time_ms,
                    SUM(call_count) as total_calls
                FROM {self.schema}.slow_queries
                WHERE recorded_at >= NOW() - ($2 * INTERVAL '1 day')
                GROUP BY query_hash
                HAVING COUNT(*) >= $1
                ORDER BY occurrence_count DESC
                """,
                min_occurrences, days,
            )
            return [dict(row) for row in rows]


class PostgresqlQueryPerformanceRepository:
    """Repository for performance.query_performance - Query performance metrics."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "performance"
    
    async def record_metrics(
        self,
        query_hash: str,
        query_text: str,
        calls: int,
        total_time: Decimal,
        avg_time: Decimal,
        max_time: Decimal,
        rows_affected: int,
        database_name: str,
    ) -> UUID:
        """Record query performance metrics."""
        metrics_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.query_performance (
                    metrics_id, query_hash, query_text, calls, total_time,
                    avg_time, max_time, rows_affected, database_name, recorded_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NOW())
                ON CONFLICT (query_hash, DATE(recorded_at)) DO UPDATE
                SET calls = {self.schema}.query_performance.calls + EXCLUDED.calls,
                    total_time = {self.schema}.query_performance.total_time + EXCLUDED.total_time,
                    avg_time = ({self.schema}.query_performance.avg_time + EXCLUDED.avg_time) / 2,
                    max_time = GREATEST({self.schema}.query_performance.max_time, EXCLUDED.max_time),
                    updated_at = NOW()
                """,
                metrics_id, query_hash, query_text, calls, total_time,
                avg_time, max_time, rows_affected, database_name,
            )
        
        return metrics_id
    
    async def get_top_queries(
        self,
        order_by: str = "total_time",  # total_time, avg_time, calls
        limit: int = 20,
        days: int = 7,
    ) -> List[Dict[str, Any]]:
        """Get top queries by metric."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT 
                    query_hash,
                    MIN(query_text) as sample_query,
                    SUM(calls) as total_calls,
                    SUM(total_time) as total_time_sum,
                    AVG(avg_time) as avg_time_avg,
                    MAX(max_time) as max_time_peak
                FROM {self.schema}.query_performance
                WHERE recorded_at >= NOW() - ($2 * INTERVAL '1 day')
                GROUP BY query_hash
                ORDER BY {order_by} DESC
                LIMIT $1
                """,
                limit, days,
            )
            return [dict(row) for row in rows]


class PostgresqlIndexUsageRepository:
    """Repository for performance.index_usage - Index utilization."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "performance"
    
    async def record_usage(
        self,
        table_name: str,
        index_name: str,
        index_scans: int,
        index_reads: int,
        index_fetches: int,
        index_size_bytes: int,
    ) -> UUID:
        """Record index usage statistics."""
        usage_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.index_usage (
                    usage_id, table_name, index_name, index_scans,
                    index_reads, index_fetches, index_size_bytes, recorded_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
                ON CONFLICT (table_name, index_name, DATE(recorded_at)) DO UPDATE
                SET index_scans = EXCLUDED.index_scans,
                    index_reads = EXCLUDED.index_reads,
                    index_fetches = EXCLUDED.index_fetches,
                    updated_at = NOW()
                """,
                usage_id, table_name, index_name, index_scans,
                index_reads, index_fetches, index_size_bytes,
            )
        
        return usage_id
    
    async def get_unused_indexes(
        self,
        min_size_mb: int = 10,
        days: int = 7,
    ) -> List[Dict[str, Any]]:
        """Get potentially unused indexes."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT 
                    table_name,
                    index_name,
                    index_size_bytes / 1024 / 1024 as size_mb,
                    index_scans
                FROM {self.schema}.index_usage
                WHERE index_scans < 10
                AND index_size_bytes >= $1 * 1024 * 1024
                AND recorded_at >= NOW() - ($2 * INTERVAL '1 day')
                ORDER BY index_size_bytes DESC
                """,
                min_size_mb, days,
            )
            return [dict(row) for row in rows]
    
    async def get_index_efficiency(self) -> List[Dict[str, Any]]:
        """Get index efficiency metrics."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT 
                    table_name,
                    COUNT(*) as index_count,
                    SUM(index_size_bytes) as total_size,
                    SUM(index_scans) as total_scans,
                    AVG(index_scans) as avg_scans_per_index
                FROM {self.schema}.index_usage
                WHERE recorded_at >= NOW() - INTERVAL '1 day'
                GROUP BY table_name
                ORDER BY total_size DESC
                """
            )
            return [dict(row) for row in rows]


class PostgresqlTableStatisticsRepository:
    """Repository for performance.table_statistics - Table metrics."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "performance"
    
    async def record_stats(
        self,
        table_name: str,
        row_count: int,
        table_size_bytes: int,
        index_size_bytes: int,
        dead_tuple_count: int,
        last_vacuum: Optional[datetime] = None,
        last_analyze: Optional[datetime] = None,
    ) -> UUID:
        """Record table statistics."""
        stats_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.table_statistics (
                    stats_id, table_name, row_count, table_size_bytes,
                    index_size_bytes, dead_tuple_count, last_vacuum,
                    last_analyze, recorded_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())
                ON CONFLICT (table_name, DATE(recorded_at)) DO UPDATE
                SET row_count = EXCLUDED.row_count,
                    table_size_bytes = EXCLUDED.table_size_bytes,
                    index_size_bytes = EXCLUDED.index_size_bytes,
                    dead_tuple_count = EXCLUDED.dead_tuple_count,
                    updated_at = NOW()
                """,
                stats_id, table_name, row_count, table_size_bytes,
                index_size_bytes, dead_tuple_count, last_vacuum, last_analyze,
            )
        
        return stats_id
    
    async def get_table_growth(
        self,
        table_name: str,
        days: int = 30,
    ) -> List[Dict[str, Any]]:
        """Get table growth over time."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT 
                    DATE(recorded_at) as date,
                    row_count,
                    table_size_bytes,
                    index_size_bytes
                FROM {self.schema}.table_statistics
                WHERE table_name = $1
                AND recorded_at >= NOW() - ($2 * INTERVAL '1 day')
                ORDER BY recorded_at ASC
                """,
                table_name, days,
            )
            return [dict(row) for row in rows]
    
    async def get_large_tables(self, min_size_gb: int = 1) -> List[Dict[str, Any]]:
        """Get large tables."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT DISTINCT ON (table_name)
                    table_name,
                    row_count,
                    table_size_bytes / 1024 / 1024 / 1024 as size_gb,
                    index_size_bytes / 1024 / 1024 / 1024 as index_size_gb
                FROM {self.schema}.table_statistics
                WHERE table_size_bytes >= $1 * 1024 * 1024 * 1024
                ORDER BY table_name, recorded_at DESC
                """,
                min_size_gb,
            )
            return [dict(row) for row in rows]
    
    async def get_tables_needing_maintenance(self) -> List[Dict[str, Any]]:
        """Get tables needing vacuum/analyze."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT DISTINCT ON (table_name)
                    table_name,
                    row_count,
                    dead_tuple_count,
                    last_vacuum,
                    last_analyze,
                    CASE 
                        WHEN last_vacuum < NOW() - INTERVAL '7 days' THEN true
                        ELSE false
                    END as needs_vacuum,
                    CASE 
                        WHEN last_analyze < NOW() - INTERVAL '7 days' THEN true
                        ELSE false
                    END as needs_analyze
                FROM {self.schema}.table_statistics
                WHERE (
                    last_vacuum < NOW() - INTERVAL '7 days'
                    OR last_analyze < NOW() - INTERVAL '7 days'
                    OR dead_tuple_count > row_count * 0.1
                )
                ORDER BY table_name, recorded_at DESC
                """
            )
            return [dict(row) for row in rows]


class PostgresqlCacheConfigurationRepository:
    """Repository for performance.cache_configuration - Cache settings."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "performance"
    
    async def configure_cache(
        self,
        cache_name: str,
        cache_type: str,  # redis, memcached, in_memory
        max_size_mb: int,
        ttl_seconds: int,
        eviction_policy: str = "lru",  # lru, lfu, fifo
        node_id: Optional[UUID] = None,
    ) -> UUID:
        """Configure cache."""
        config_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.cache_configuration (
                    config_id, cache_name, cache_type, max_size_mb,
                    ttl_seconds, eviction_policy, node_id, is_active, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, true, NOW())
                ON CONFLICT (cache_name, COALESCE(node_id, '00000000-0000-0000-0000-000000000000'::uuid))
                DO UPDATE
                SET max_size_mb = EXCLUDED.max_size_mb,
                    ttl_seconds = EXCLUDED.ttl_seconds,
                    eviction_policy = EXCLUDED.eviction_policy,
                    updated_at = NOW()
                """,
                config_id, cache_name, cache_type, max_size_mb,
                ttl_seconds, eviction_policy, node_id,
            )
        
        return config_id
    
    async def get_cache_config(
        self,
        cache_name: str,
        node_id: Optional[UUID] = None,
    ) -> Optional[Dict[str, Any]]:
        """Get cache configuration."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.cache_configuration
                WHERE cache_name = $1
                AND is_active = true
                AND (node_id = $2 OR node_id IS NULL)
                ORDER BY node_id NULLS LAST
                LIMIT 1
                """,
                cache_name, node_id,
            )
            return dict(row) if row else None


class PostgresqlConnectionPoolStatsRepository:
    """Repository for performance.connection_pool_stats - Pool monitoring."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "performance"
    
    async def record_stats(
        self,
        pool_name: str,
        node_id: Optional[UUID],
        total_connections: int,
        active_connections: int,
        idle_connections: int,
        waiting_clients: int,
        max_connections: int,
    ) -> UUID:
        """Record connection pool statistics."""
        stats_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.connection_pool_stats (
                    stats_id, pool_name, node_id, total_connections,
                    active_connections, idle_connections, waiting_clients,
                    max_connections, utilization_percent, recorded_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NOW())
                """,
                stats_id, pool_name, node_id, total_connections,
                active_connections, idle_connections, waiting_clients,
                max_connections,
                (active_connections / max_connections * 100) if max_connections > 0 else 0,
            )
        
        if waiting_clients > 10:
            logger.warning(f"High connection pool wait: {pool_name} - {waiting_clients} waiting")
        
        return stats_id
    
    async def get_pool_utilization(
        self,
        pool_name: Optional[str] = None,
        hours: int = 24,
    ) -> List[Dict[str, Any]]:
        """Get pool utilization trends."""
        async with self.pool.acquire() as conn:
            query = f"""
                SELECT 
                    pool_name,
                    AVG(utilization_percent) as avg_utilization,
                    MAX(utilization_percent) as peak_utilization,
                    MAX(waiting_clients) as max_waiting,
                    COUNT(*) as sample_count
                FROM {self.schema}.connection_pool_stats
                WHERE recorded_at >= NOW() - ($2 * INTERVAL '1 hour')
            """
            params = [hours]
            
            if pool_name:
                query += f" AND pool_name = ${len(params) + 1}"
                params.append(pool_name)
            
            query += " GROUP BY pool_name ORDER BY avg_utilization DESC"
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]


class PostgresqlPerformanceAlertRepository:
    """Repository for performance.performance_alerts - Performance issues."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "performance"
    
    async def create_alert(
        self,
        alert_type: str,  # slow_query, high_cpu, memory_pressure, disk_space
        severity: str,  # warning, critical
        message: str,
        metric_name: Optional[str] = None,
        metric_value: Optional[Decimal] = None,
        threshold: Optional[Decimal] = None,
        node_id: Optional[UUID] = None,
    ) -> UUID:
        """Create performance alert."""
        alert_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.performance_alerts (
                    alert_id, alert_type, severity, message, metric_name,
                    metric_value, threshold, node_id, status, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'active', NOW())
                """,
                alert_id, alert_type, severity, message, metric_name,
                metric_value, threshold, node_id,
            )
        
        logger.warning(f"Performance alert: {alert_type} - {message}")
        return alert_id
    
    async def resolve_alert(
        self,
        alert_id: UUID,
        resolution_notes: Optional[str] = None,
    ) -> bool:
        """Resolve performance alert."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.performance_alerts
                SET status = 'resolved', resolution_notes = $2,
                    resolved_at = NOW(), updated_at = NOW()
                WHERE alert_id = $1
                """,
                alert_id, resolution_notes,
            )
            return "UPDATE 1" in result
    
    async def get_active_alerts(
        self,
        severity: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Get active performance alerts."""
        async with self.pool.acquire() as conn:
            query = f"""
                SELECT * FROM {self.schema}.performance_alerts
                WHERE status = 'active'
            """
            params = []
            
            if severity:
                query += f" AND severity = ${len(params) + 1}"
                params.append(severity)
            
            query += " ORDER BY severity DESC, created_at DESC"
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]


__all__ = [
    "PostgresqlSlowQueryRepository",
    "PostgresqlQueryPerformanceRepository",
    "PostgresqlIndexUsageRepository",
    "PostgresqlTableStatisticsRepository",
    "PostgresqlCacheConfigurationRepository",
    "PostgresqlConnectionPoolStatsRepository",
    "PostgresqlPerformanceAlertRepository",
]
