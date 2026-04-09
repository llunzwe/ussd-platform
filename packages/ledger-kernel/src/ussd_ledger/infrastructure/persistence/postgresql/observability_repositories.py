"""PostgreSQL observability repositories.

Implements observability tables:
- alert_rules, alerts
- business_metrics, dashboards, system_metrics, traces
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


class PostgresqlAlertRuleRepository:
    """Repository for observability.alert_rules - Alert definitions."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "observability"
    
    async def create_rule(
        self,
        rule_name: str,
        metric_name: str,
        condition: str,  # >, <, ==, >=, <=, !=
        threshold: Decimal,
        duration_minutes: int,
        severity: str,  # info, warning, critical
        notification_channels: List[str],
        description: Optional[str] = None,
        is_active: bool = True,
    ) -> UUID:
        """Create alert rule."""
        rule_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.alert_rules (
                    rule_id, rule_name, metric_name, condition, threshold,
                    duration_minutes, severity, notification_channels,
                    description, is_active, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NOW())
                ON CONFLICT (rule_name) DO UPDATE
                SET metric_name = EXCLUDED.metric_name,
                    condition = EXCLUDED.condition,
                    threshold = EXCLUDED.threshold,
                    updated_at = NOW()
                """,
                rule_id, rule_name, metric_name, condition, threshold,
                duration_minutes, severity, notification_channels,
                description, is_active,
            )
        
        return rule_id
    
    async def get_rule(self, rule_id: UUID) -> Optional[Dict[str, Any]]:
        """Get alert rule."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.alert_rules WHERE rule_id = $1",
                rule_id,
            )
            return dict(row) if row else None
    
    async def list_rules(
        self,
        severity: Optional[str] = None,
        is_active: bool = True,
    ) -> List[Dict[str, Any]]:
        """List alert rules."""
        async with self.pool.acquire() as conn:
            query = f"SELECT * FROM {self.schema}.alert_rules WHERE is_active = $1"
            params = [is_active]
            
            if severity:
                query += f" AND severity = ${len(params) + 1}"
                params.append(severity)
            
            query += " ORDER BY severity DESC, rule_name"
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]
    
    async def update_rule(
        self,
        rule_id: UUID,
        **kwargs,
    ) -> bool:
        """Update alert rule."""
        allowed = ["rule_name", "metric_name", "condition", "threshold",
                   "duration_minutes", "severity", "notification_channels",
                   "description", "is_active"]
        
        updates = []
        params = [rule_id]
        
        for key, value in kwargs.items():
            if key in allowed and value is not None:
                updates.append(f"{key} = ${len(params) + 1}")
                params.append(value)
        
        if not updates:
            return False
        
        updates.append("updated_at = NOW()")
        
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.alert_rules
                SET {', '.join(updates)}
                WHERE rule_id = $1
                """,
                *params,
            )
            return "UPDATE 1" in result
    
    async def toggle_rule(self, rule_id: UUID, is_active: bool) -> bool:
        """Enable/disable alert rule."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.alert_rules
                SET is_active = $2, updated_at = NOW()
                WHERE rule_id = $1
                """,
                rule_id, is_active,
            )
            return "UPDATE 1" in result


class PostgresqlAlertRepository:
    """Repository for observability.alerts - Alert instances."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "observability"
    
    async def create_alert(
        self,
        rule_id: UUID,
        alert_name: str,
        severity: str,
        message: str,
        metric_value: Optional[Decimal] = None,
        threshold_value: Optional[Decimal] = None,
        labels: Optional[Dict] = None,
    ) -> UUID:
        """Create alert instance."""
        alert_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.alerts (
                    alert_id, rule_id, alert_name, severity, message,
                    metric_value, threshold_value, labels, status, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'firing', NOW())
                """,
                alert_id, rule_id, alert_name, severity, message,
                metric_value, threshold_value,
                json.dumps(labels) if labels else None,
            )
        
        logger.warning(f"Alert firing: {alert_name} ({severity})")
        return alert_id
    
    async def get_alert(self, alert_id: UUID) -> Optional[Dict[str, Any]]:
        """Get alert by ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.alerts WHERE alert_id = $1",
                alert_id,
            )
            return dict(row) if row else None
    
    async def resolve_alert(
        self,
        alert_id: UUID,
        resolved_by: Optional[UUID] = None,
        resolution_notes: Optional[str] = None,
    ) -> bool:
        """Resolve alert."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.alerts
                SET status = 'resolved', resolved_by = $2,
                    resolution_notes = $3, resolved_at = NOW(), updated_at = NOW()
                WHERE alert_id = $1
                """,
                alert_id, resolved_by, resolution_notes,
            )
            return "UPDATE 1" in result
    
    async def acknowledge_alert(
        self,
        alert_id: UUID,
        acknowledged_by: UUID,
    ) -> bool:
        """Acknowledge alert."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.alerts
                SET status = 'acknowledged', acknowledged_by = $2,
                    acknowledged_at = NOW(), updated_at = NOW()
                WHERE alert_id = $1
                """,
                alert_id, acknowledged_by,
            )
            return "UPDATE 1" in result
    
    async def get_active_alerts(
        self,
        severity: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Get active (firing) alerts."""
        async with self.pool.acquire() as conn:
            query = f"""
                SELECT a.*, ar.rule_name, ar.notification_channels
                FROM {self.schema}.alerts a
                JOIN {self.schema}.alert_rules ar ON a.rule_id = ar.rule_id
                WHERE a.status = 'firing'
            """
            params = []
            
            if severity:
                query += f" AND a.severity = ${len(params) + 1}"
                params.append(severity)
            
            query += " ORDER BY a.severity DESC, a.created_at DESC"
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]
    
    async def get_alert_history(
        self,
        start_date: datetime,
        end_date: datetime,
        status: Optional[str] = None,
        pagination: Optional[Pagination] = None,
    ) -> PaginatedResult:
        """Get alert history."""
        async with self.pool.acquire() as conn:
            where_clause = "WHERE a.created_at >= $1 AND a.created_at <= $2"
            params = [start_date, end_date]
            
            if status:
                where_clause += f" AND a.status = ${len(params) + 1}"
                params.append(status)
            
            count = await conn.fetchval(
                f"""
                SELECT COUNT(*) FROM {self.schema}.alerts a
                {where_clause}
                """,
                *params,
            )
            
            limit = pagination.limit if pagination else 50
            offset = pagination.offset if pagination else 0
            
            rows = await conn.fetch(
                f"""
                SELECT a.*, ar.rule_name
                FROM {self.schema}.alerts a
                JOIN {self.schema}.alert_rules ar ON a.rule_id = ar.rule_id
                {where_clause}
                ORDER BY a.created_at DESC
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
    
    async def get_alert_stats(self, hours: int = 24) -> Dict[str, Any]:
        """Get alert statistics."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT 
                    COUNT(*) as total_alerts,
                    COUNT(*) FILTER (WHERE status = 'firing') as active_alerts,
                    COUNT(*) FILTER (WHERE status = 'resolved') as resolved_alerts,
                    COUNT(*) FILTER (WHERE severity = 'critical') as critical_alerts,
                    COUNT(*) FILTER (WHERE severity = 'warning') as warning_alerts,
                    AVG(EXTRACT(EPOCH FROM (resolved_at - created_at))) 
                        FILTER (WHERE status = 'resolved') as avg_resolution_time
                FROM {self.schema}.alerts
                WHERE created_at >= NOW() - ($1 * INTERVAL '1 hour')
                """,
                hours,
            )
            return dict(row) if row else {}


class PostgresqlSystemMetricRepository:
    """Repository for observability.system_metrics - System monitoring."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "observability"
    
    async def record_metric(
        self,
        metric_name: str,
        metric_value: Decimal,
        unit: str,  # percentage, bytes, count, milliseconds
        labels: Optional[Dict] = None,
        node_id: Optional[UUID] = None,
    ) -> UUID:
        """Record system metric."""
        metric_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.system_metrics (
                    metric_id, metric_name, metric_value, unit,
                    labels, node_id, recorded_at
                ) VALUES ($1, $2, $3, $4, $5, $6, NOW())
                """,
                metric_id, metric_name, metric_value, unit,
                json.dumps(labels) if labels else None, node_id,
            )
        
        return metric_id
    
    async def get_metric_history(
        self,
        metric_name: str,
        start_date: datetime,
        end_date: datetime,
        node_id: Optional[UUID] = None,
    ) -> List[Dict[str, Any]]:
        """Get metric history."""
        async with self.pool.acquire() as conn:
            query = f"""
                SELECT * FROM {self.schema}.system_metrics
                WHERE metric_name = $1
                AND recorded_at >= $2
                AND recorded_at <= $3
            """
            params = [metric_name, start_date, end_date]
            
            if node_id:
                query += f" AND node_id = ${len(params) + 1}"
                params.append(node_id)
            
            query += " ORDER BY recorded_at ASC"
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]
    
    async def get_latest_metrics(
        self,
        metric_names: Optional[List[str]] = None,
    ) -> List[Dict[str, Any]]:
        """Get latest value for each metric."""
        async with self.pool.acquire() as conn:
            query = f"""
                SELECT DISTINCT ON (metric_name, node_id)
                    *
                FROM {self.schema}.system_metrics
                WHERE 1=1
            """
            params = []
            
            if metric_names:
                query += f" AND metric_name = ANY(${len(params) + 1})"
                params.append(metric_names)
            
            query += " ORDER BY metric_name, node_id, recorded_at DESC"
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]
    
    async def get_metric_stats(
        self,
        metric_name: str,
        hours: int = 24,
    ) -> Dict[str, Any]:
        """Get metric statistics."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT 
                    AVG(metric_value) as avg_value,
                    MIN(metric_value) as min_value,
                    MAX(metric_value) as max_value,
                    PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY metric_value) as p95,
                    PERCENTILE_CONT(0.99) WITHIN GROUP (ORDER BY metric_value) as p99,
                    COUNT(*) as sample_count
                FROM {self.schema}.system_metrics
                WHERE metric_name = $1
                AND recorded_at >= NOW() - ($2 * INTERVAL '1 hour')
                """,
                metric_name, hours,
            )
            return dict(row) if row else {}
    
    async def cleanup_old_metrics(self, retention_days: int = 30) -> int:
        """Clean up old metric data."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                DELETE FROM {self.schema}.system_metrics
                WHERE recorded_at < NOW() - ($1 * INTERVAL '1 day')
                """,
                retention_days,
            )
            try:
                return int(result.split()[1])
            except (IndexError, ValueError):
                return 0


class PostgresqlBusinessMetricRepository:
    """Repository for observability.business_metrics - Business KPIs."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "observability"
    
    async def record_metric(
        self,
        metric_name: str,
        metric_value: Decimal,
        metric_type: str,  # count, amount, rate, percentage
        currency_code: Optional[str] = None,
        dimensions: Optional[Dict] = None,
        period_start: Optional[datetime] = None,
        period_end: Optional[datetime] = None,
    ) -> UUID:
        """Record business metric."""
        metric_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.business_metrics (
                    metric_id, metric_name, metric_value, metric_type,
                    currency_code, dimensions, period_start, period_end, recorded_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())
                """,
                metric_id, metric_name, metric_value, metric_type,
                currency_code,
                json.dumps(dimensions) if dimensions else None,
                period_start, period_end,
            )
        
        return metric_id
    
    async def get_metric_summary(
        self,
        metric_name: str,
        start_date: datetime,
        end_date: datetime,
        aggregation: str = "sum",  # sum, avg, min, max, count
    ) -> Decimal:
        """Get aggregated metric value."""
        async with self.pool.acquire() as conn:
            query = f"""
                SELECT {aggregation}(metric_value)
                FROM {self.schema}.business_metrics
                WHERE metric_name = $1
                AND period_start >= $2
                AND period_end <= $3
            """
            
            result = await conn.fetchval(
                query, metric_name, start_date, end_date
            )
            return result or Decimal("0")
    
    async def get_kpi_dashboard(
        self,
        kpis: List[str],
        period: str = "daily",  # hourly, daily, weekly, monthly
    ) -> Dict[str, Any]:
        """Get KPI dashboard data."""
        results = {}
        
        # Calculate period boundaries
        now = datetime.now(timezone.utc)
        if period == "hourly":
            start = now.replace(minute=0, second=0, microsecond=0) - __import__('datetime').timedelta(hours=23)
        elif period == "daily":
            start = now.replace(hour=0, minute=0, second=0, microsecond=0) - __import__('datetime').timedelta(days=30)
        elif period == "weekly":
            start = now - __import__('datetime').timedelta(weeks=12)
        else:  # monthly
            start = now.replace(day=1) - __import__('datetime').timedelta(days=365)
        
        async with self.pool.acquire() as conn:
            for kpi in kpis:
                rows = await conn.fetch(
                    f"""
                    SELECT 
                        DATE_TRUNC($4, period_start) as period,
                        SUM(metric_value) as value
                    FROM {self.schema}.business_metrics
                    WHERE metric_name = $1
                    AND period_start >= $2
                    GROUP BY DATE_TRUNC($4, period_start)
                    ORDER BY period
                    """,
                    kpi, start, now, period,
                )
                results[kpi] = [dict(row) for row in rows]
        
        return results


class PostgresqlTraceRepository:
    """Repository for observability.traces - Distributed tracing."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "observability"
    
    async def start_trace(
        self,
        trace_id: str,
        service_name: str,
        operation_name: str,
        parent_trace_id: Optional[str] = None,
        tags: Optional[Dict] = None,
    ) -> UUID:
        """Start distributed trace."""
        span_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.traces (
                    span_id, trace_id, service_name, operation_name,
                    parent_trace_id, tags, status, started_at
                ) VALUES ($1, $2, $3, $4, $5, $6, 'running', NOW())
                """,
                span_id, trace_id, service_name, operation_name,
                parent_trace_id, json.dumps(tags) if tags else None,
            )
        
        return span_id
    
    async def end_trace(
        self,
        span_id: UUID,
        status: str = "success",  # success, error
        error_message: Optional[str] = None,
    ) -> bool:
        """End trace span."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.traces
                SET status = $2, error_message = $3, ended_at = NOW()
                WHERE span_id = $1
                """,
                span_id, status, error_message,
            )
            return "UPDATE 1" in result
    
    async def get_trace(self, trace_id: str) -> List[Dict[str, Any]]:
        """Get full trace by ID."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.traces
                WHERE trace_id = $1
                ORDER BY started_at ASC
                """,
                trace_id,
            )
            return [dict(row) for row in rows]
    
    async def get_slow_traces(
        self,
        threshold_ms: int = 1000,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        """Get slow traces."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT *, 
                       EXTRACT(EPOCH FROM (ended_at - started_at)) * 1000 as duration_ms
                FROM {self.schema}.traces
                WHERE ended_at IS NOT NULL
                AND EXTRACT(EPOCH FROM (ended_at - started_at)) * 1000 > $1
                ORDER BY duration_ms DESC
                LIMIT $2
                """,
                threshold_ms, limit,
            )
            return [dict(row) for row in rows]


class PostgresqlDashboardRepository:
    """Repository for observability.dashboards - Dashboard configurations."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "observability"
    
    async def create_dashboard(
        self,
        dashboard_name: str,
        dashboard_config: Dict,
        created_by: UUID,
        is_public: bool = False,
    ) -> UUID:
        """Create dashboard."""
        dashboard_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.dashboards (
                    dashboard_id, dashboard_name, dashboard_config,
                    created_by, is_public, is_active, created_at
                ) VALUES ($1, $2, $3, $4, $5, true, NOW())
                """,
                dashboard_id, dashboard_name, json.dumps(dashboard_config),
                created_by, is_public,
            )
        
        return dashboard_id
    
    async def get_dashboard(self, dashboard_id: UUID) -> Optional[Dict[str, Any]]:
        """Get dashboard."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT d.*, u.username as creator_name
                FROM {self.schema}.dashboards d
                JOIN {self.schema}.users u ON d.created_by = u.user_id
                WHERE d.dashboard_id = $1
                AND d.is_active = true
                """,
                dashboard_id,
            )
            return dict(row) if row else None
    
    async def list_dashboards(
        self,
        created_by: Optional[UUID] = None,
        include_public: bool = True,
    ) -> List[Dict[str, Any]]:
        """List dashboards."""
        async with self.pool.acquire() as conn:
            query = f"""
                SELECT d.*, u.username as creator_name
                FROM {self.schema}.dashboards d
                JOIN {self.schema}.users u ON d.created_by = u.user_id
                WHERE d.is_active = true
                AND (
                    d.is_public = true
                    OR d.created_by = $1
                )
            """
            params = [created_by]
            
            query += " ORDER BY d.created_at DESC"
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]
    
    async def update_dashboard(
        self,
        dashboard_id: UUID,
        dashboard_config: Dict,
        updated_by: UUID,
    ) -> bool:
        """Update dashboard."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.dashboards
                SET dashboard_config = $2, updated_by = $3, updated_at = NOW()
                WHERE dashboard_id = $1
                AND (created_by = $3 OR is_public = true)
                """,
                dashboard_id, json.dumps(dashboard_config), updated_by,
            )
            return "UPDATE 1" in result
    
    async def delete_dashboard(self, dashboard_id: UUID) -> bool:
        """Soft delete dashboard."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.dashboards
                SET is_active = false, updated_at = NOW()
                WHERE dashboard_id = $1
                """,
                dashboard_id,
            )
            return "UPDATE 1" in result


__all__ = [
    "PostgresqlAlertRuleRepository",
    "PostgresqlAlertRepository",
    "PostgresqlSystemMetricRepository",
    "PostgresqlBusinessMetricRepository",
    "PostgresqlTraceRepository",
    "PostgresqlDashboardRepository",
]
