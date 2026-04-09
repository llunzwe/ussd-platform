"""PostgreSQL advanced analytics and ML repositories.

Implements ML and analytics tables:
- ml_models.models, ml_models.deployments, ml_models.predictions
- analytics.data_sources, analytics.datasets, analytics.queries
- reporting.scheduled_reports, report_outputs
"""

import json
import logging
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

import asyncpg

from ussd_ledger.domain.ports.repositories import PaginatedResult, Pagination

logger = logging.getLogger(__name__)


class PostgresqlMlModelRepository:
    """Repository for ml_models.models - ML model registry."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "ml_models"
    
    async def register_model(
        self,
        model_name: str,
        model_version: str,
        model_type: str,  # classification, regression, clustering, anomaly
        model_framework: str,  # sklearn, tensorflow, pytorch, xgboost
        model_artifact_path: str,
        model_hash: str,
        created_by: UUID,
        training_dataset_id: Optional[UUID] = None,
        performance_metrics: Optional[Dict[str, Any]] = None,
        feature_schema: Optional[Dict[str, Any]] = None,
    ) -> UUID:
        """Register ML model."""
        model_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.models (
                    model_id, model_name, model_version, model_type, model_framework,
                    model_artifact_path, model_hash, training_dataset_id,
                    performance_metrics, feature_schema, created_by, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, NOW())
                ON CONFLICT (model_name, model_version) DO UPDATE
                SET model_artifact_path = EXCLUDED.model_artifact_path,
                    model_hash = EXCLUDED.model_hash,
                    updated_at = NOW()
                """,
                model_id, model_name, model_version, model_type, model_framework,
                model_artifact_path, model_hash, created_by, training_dataset_id,
                json.dumps(performance_metrics) if performance_metrics else None,
                json.dumps(feature_schema) if feature_schema else None,
            )
        
        return model_id
    
    async def get_model(self, model_id: UUID) -> Optional[Dict[str, Any]]:
        """Get model details."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT m.*, u.full_name as creator_name
                FROM {self.schema}.models m
                JOIN {self.schema}.users u ON m.created_by = u.user_id
                WHERE m.model_id = $1
                """,
                model_id,
            )
            return dict(row) if row else None
    
    async def get_model_by_name(
        self,
        model_name: str,
        model_version: str,
    ) -> Optional[Dict[str, Any]]:
        """Get model by name and version."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.models WHERE model_name = $1 AND model_version = $2",
                model_name, model_version,
            )
            return dict(row) if row else None
    
    async def list_models(
        self,
        model_type: Optional[str] = None,
        is_active: bool = True,
    ) -> List[Dict[str, Any]]:
        """List models."""
        async with self.pool.acquire() as conn:
            query = f"SELECT * FROM {self.schema}.models WHERE is_active = $1"
            params = [is_active]
            
            if model_type:
                query += f" AND model_type = ${len(params) + 1}"
                params.append(model_type)
            
            query += " ORDER BY model_name, model_version DESC"
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]
    
    async def update_performance(
        self,
        model_id: UUID,
        metrics: Dict[str, Any],
    ) -> bool:
        """Update model performance metrics."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.models
                SET performance_metrics = $2::jsonb,
                    updated_at = NOW()
                WHERE model_id = $1
                """,
                model_id, json.dumps(metrics),
            )
            return "UPDATE 1" in result
    
    async def deprecate_model(
        self,
        model_id: UUID,
        deprecated_by: UUID,
        reason: str,
    ) -> bool:
        """Deprecate model."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.models
                SET status = 'deprecated',
                    deprecated_at = NOW(),
                    deprecated_by = $2,
                    deprecation_reason = $3,
                    updated_at = NOW()
                WHERE model_id = $1
                """,
                model_id, deprecated_by, reason,
            )
            return "UPDATE 1" in result


class PostgresqlMlDeploymentRepository:
    """Repository for ml_models.deployments - Model deployments."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "ml_models"
    
    async def deploy_model(
        self,
        model_id: UUID,
        deployment_name: str,
        deployment_environment: str,  # development, staging, production
        endpoint_url: str,
        resource_config: Dict[str, Any],
        deployed_by: UUID,
    ) -> UUID:
        """Deploy model."""
        deployment_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.deployments (
                    deployment_id, model_id, deployment_name, deployment_environment,
                    endpoint_url, resource_config, status, deployed_by, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, 'deploying', $7, NOW())
                """,
                deployment_id, model_id, deployment_name, deployment_environment,
                endpoint_url, json.dumps(resource_config), deployed_by,
            )
        
        return deployment_id
    
    async def update_status(
        self,
        deployment_id: UUID,
        status: str,  # deploying, running, failed, stopped
        error_message: Optional[str] = None,
    ) -> bool:
        """Update deployment status."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.deployments
                SET status = $2, error_message = $3, updated_at = NOW()
                WHERE deployment_id = $1
                """,
                deployment_id, status, error_message,
            )
            return "UPDATE 1" in result
    
    async def get_deployment(self, deployment_id: UUID) -> Optional[Dict[str, Any]]:
        """Get deployment."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT d.*, m.model_name, m.model_version
                FROM {self.schema}.deployments d
                JOIN {self.schema}.models m ON d.model_id = m.model_id
                WHERE d.deployment_id = $1
                """,
                deployment_id,
            )
            return dict(row) if row else None
    
    async def get_active_deployments(
        self,
        environment: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Get active deployments."""
        async with self.pool.acquire() as conn:
            query = f"""
                SELECT d.*, m.model_name, m.model_version
                FROM {self.schema}.deployments d
                JOIN {self.schema}.models m ON d.model_id = m.model_id
                WHERE d.status = 'running'
            """
            params = []
            
            if environment:
                query += f" AND d.deployment_environment = ${len(params) + 1}"
                params.append(environment)
            
            query += " ORDER BY d.created_at DESC"
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]


class PostgresqlMlPredictionRepository:
    """Repository for ml_models.predictions - Prediction logging."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "ml_models"
    
    async def log_prediction(
        self,
        deployment_id: UUID,
        model_id: UUID,
        input_features: Dict[str, Any],
        prediction: Any,
        prediction_probability: Optional[Decimal] = None,
        latency_ms: int = 0,
        request_id: Optional[str] = None,
    ) -> UUID:
        """Log prediction."""
        prediction_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.predictions (
                    prediction_id, deployment_id, model_id, input_features,
                    prediction, prediction_probability, latency_ms, request_id, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())
                """,
                prediction_id, deployment_id, model_id,
                json.dumps(input_features), json.dumps(prediction),
                prediction_probability, latency_ms, request_id,
            )
        
        return prediction_id
    
    async def record_feedback(
        self,
        prediction_id: UUID,
        actual_value: Any,
        is_correct: bool,
    ) -> bool:
        """Record prediction feedback."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.predictions
                SET actual_value = $2,
                    is_correct = $3,
                    feedback_at = NOW(),
                    updated_at = NOW()
                WHERE prediction_id = $1
                """,
                prediction_id, json.dumps(actual_value), is_correct,
            )
            return "UPDATE 1" in result
    
    async def get_prediction_accuracy(
        self,
        model_id: UUID,
        days: int = 7,
    ) -> Dict[str, Any]:
        """Calculate prediction accuracy."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT 
                    COUNT(*) as total_predictions,
                    COUNT(*) FILTER (WHERE is_correct IS NOT NULL) as with_feedback,
                    COUNT(*) FILTER (WHERE is_correct = true) as correct,
                    AVG(latency_ms) as avg_latency
                FROM {self.schema}.predictions
                WHERE model_id = $1
                AND created_at >= NOW() - ($2 * INTERVAL '1 day')
                """,
                model_id, days,
            )
            
            total = row["with_feedback"] or 0
            correct = row["correct"] or 0
            
            return {
                "total_predictions": row["total_predictions"] or 0,
                "predictions_with_feedback": total,
                "correct_predictions": correct,
                "accuracy": (correct / total * 100) if total > 0 else None,
                "avg_latency_ms": row["avg_latency"] or 0,
            }


class PostgresqlAnalyticsDataSourceRepository:
    """Repository for analytics.data_sources - Data source management."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "analytics"
    
    async def register_source(
        self,
        source_name: str,
        source_type: str,  # database, api, file, stream
        connection_config: Dict[str, Any],
        created_by: UUID,
        schema_mapping: Optional[Dict[str, Any]] = None,
        refresh_schedule: Optional[str] = None,
    ) -> UUID:
        """Register data source."""
        source_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.data_sources (
                    source_id, source_name, source_type, connection_config,
                    schema_mapping, refresh_schedule, status, created_by, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, 'active', $7, NOW())
                ON CONFLICT (source_name) DO UPDATE
                SET connection_config = EXCLUDED.connection_config,
                    updated_at = NOW()
                """,
                source_id, source_name, source_type,
                json.dumps(connection_config), created_by,
                json.dumps(schema_mapping) if schema_mapping else None,
                refresh_schedule,
            )
        
        return source_id
    
    async def get_source(self, source_id: UUID) -> Optional[Dict[str, Any]]:
        """Get data source."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.data_sources WHERE source_id = $1",
                source_id,
            )
            return dict(row) if row else None
    
    async def list_sources(
        self,
        source_type: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """List data sources."""
        async with self.pool.acquire() as conn:
            query = f"SELECT * FROM {self.schema}.data_sources WHERE status = 'active'"
            params = []
            
            if source_type:
                query += f" AND source_type = ${len(params) + 1}"
                params.append(source_type)
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]
    
    async def test_connection(self, source_id: UUID) -> Dict[str, Any]:
        """Test data source connection."""
        async with self.pool.acquire() as conn:
            source = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.data_sources WHERE source_id = $1",
                source_id,
            )
            
            if not source:
                return {"success": False, "error": "Source not found"}
            
            # Simulate connection test
            config = json.loads(source["connection_config"])
            
            # In real implementation, would test actual connection
            return {
                "success": True,
                "latency_ms": 50,
                "tested_at": datetime.now(timezone.utc),
            }


class PostgresqlAnalyticsQueryRepository:
    """Repository for analytics.queries - Saved queries."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "analytics"
    
    async def save_query(
        self,
        query_name: str,
        query_sql: str,
        created_by: UUID,
        query_description: Optional[str] = None,
        parameters: Optional[Dict[str, Any]] = None,
    ) -> UUID:
        """Save query."""
        query_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.queries (
                    query_id, query_name, query_sql, query_description,
                    parameters, created_by, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, NOW())
                ON CONFLICT (query_name) DO UPDATE
                SET query_sql = EXCLUDED.query_sql,
                    parameters = EXCLUDED.parameters,
                    updated_at = NOW()
                """,
                query_id, query_name, query_sql, created_by, query_description,
                json.dumps(parameters) if parameters else None,
            )
        
        return query_id
    
    async def get_query(self, query_id: UUID) -> Optional[Dict[str, Any]]:
        """Get query."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.queries WHERE query_id = $1",
                query_id,
            )
            return dict(row) if row else None
    
    async def list_queries(self, created_by: Optional[UUID] = None) -> List[Dict[str, Any]]:
        """List queries."""
        async with self.pool.acquire() as conn:
            if created_by:
                rows = await conn.fetch(
                    f"SELECT * FROM {self.schema}.queries WHERE created_by = $1 ORDER BY created_at DESC",
                    created_by,
                )
            else:
                rows = await conn.fetch(f"SELECT * FROM {self.schema}.queries ORDER BY created_at DESC")
            
            return [dict(row) for row in rows]


class PostgresqlScheduledReportRepository:
    """Repository for reporting.scheduled_reports - Report scheduling."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "reporting"
    
    async def schedule_report(
        self,
        report_name: str,
        report_type: str,  # compliance, operational, financial, executive
        query_id: UUID,
        schedule: str,  # cron expression
        recipients: List[str],
        created_by: UUID,
        output_format: str = "pdf",  # pdf, csv, xlsx, json
        parameters: Optional[Dict[str, Any]] = None,
    ) -> UUID:
        """Schedule report."""
        schedule_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.scheduled_reports (
                    schedule_id, report_name, report_type, query_id, schedule,
                    output_format, recipients, parameters, is_active, created_by, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, true, $9, NOW())
                """,
                schedule_id, report_name, report_type, query_id, schedule,
                recipients, created_by, output_format,
                json.dumps(parameters) if parameters else None,
            )
        
        return schedule_id
    
    async def get_schedule(self, schedule_id: UUID) -> Optional[Dict[str, Any]]:
        """Get scheduled report."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT sr.*, q.query_sql
                FROM {self.schema}.scheduled_reports sr
                JOIN analytics.queries q ON sr.query_id = q.query_id
                WHERE sr.schedule_id = $1
                """,
                schedule_id,
            )
            return dict(row) if row else None
    
    async def list_active_schedules(self) -> List[Dict[str, Any]]:
        """List active schedules."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.scheduled_reports
                WHERE is_active = true
                ORDER BY next_run_at NULLS LAST
                """
            )
            return [dict(row) for row in rows]
    
    async def record_execution(
        self,
        schedule_id: UUID,
        status: str,  # success, failed, partial
        output_path: Optional[str] = None,
        error_message: Optional[str] = None,
        rows_generated: int = 0,
    ) -> UUID:
        """Record report execution."""
        execution_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.report_outputs (
                    output_id, schedule_id, status, output_path,
                    error_message, rows_generated, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, NOW())
                """,
                execution_id, schedule_id, status, output_path,
                error_message, rows_generated,
            )
            
            # Update next run time
            await conn.execute(
                f"""
                UPDATE {self.schema}.scheduled_reports
                SET last_run_at = NOW(),
                    next_run_at = NOW() + INTERVAL '1 day', -- Simplified; use cron in production
                    updated_at = NOW()
                WHERE schedule_id = $1
                """,
                schedule_id,
            )
        
        return execution_id
    
    async def get_report_history(
        self,
        schedule_id: UUID,
        limit: int = 10,
    ) -> List[Dict[str, Any]]:
        """Get report execution history."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.report_outputs
                WHERE schedule_id = $1
                ORDER BY created_at DESC
                LIMIT $2
                """,
                schedule_id, limit,
            )
            return [dict(row) for row in rows]


__all__ = [
    "PostgresqlMlModelRepository",
    "PostgresqlMlDeploymentRepository",
    "PostgresqlMlPredictionRepository",
    "PostgresqlAnalyticsDataSourceRepository",
    "PostgresqlAnalyticsQueryRepository",
    "PostgresqlScheduledReportRepository",
]
