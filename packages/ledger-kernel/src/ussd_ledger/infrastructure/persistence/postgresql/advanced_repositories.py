"""PostgreSQL advanced repositories - Analytics, ML & AI Features.

Implements repositories for:
- analytics.* (events, aggregations, dashboards)
- ml.* (models, predictions, features)
- ai_assistance.* (conversations, prompts)
- recommendation.* (recommendations, feedback)
- fraud_detection.* (scores, rules, cases)
- customer_insights.* (segments, profiles)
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


# =============================================================================
# Analytics Repositories
# =============================================================================

class PostgresqlAnalyticsEventRepository:
    """Repository for analytics.events - Event tracking."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "analytics"
    
    async def track_event(
        self,
        event_name: str,
        user_id: Optional[UUID] = None,
        session_id: Optional[str] = None,
        event_properties: Optional[Dict] = None,
        user_properties: Optional[Dict] = None,
        device_properties: Optional[Dict] = None,
        timestamp: Optional[datetime] = None,
    ) -> UUID:
        """Track analytics event."""
        event_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.events (
                    event_id, event_name, user_id, session_id,
                    event_properties, user_properties, device_properties,
                    timestamp, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())
                """,
                event_id, event_name, user_id, session_id,
                json.dumps(event_properties) if event_properties else None,
                json.dumps(user_properties) if user_properties else None,
                json.dumps(device_properties) if device_properties else None,
                timestamp or datetime.now(timezone.utc),
            )
        
        return event_id
    
    async def get_event(self, event_id: UUID) -> Optional[Dict[str, Any]]:
        """Get event by ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.events WHERE event_id = $1",
                event_id,
            )
            return dict(row) if row else None
    
    async def get_events_by_user(
        self,
        user_id: UUID,
        event_name: Optional[str] = None,
        start_date: Optional[datetime] = None,
        end_date: Optional[datetime] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """Get events by user."""
        async with self.pool.acquire() as conn:
            query = f"SELECT * FROM {self.schema}.events WHERE user_id = $1"
            params = [user_id]
            
            if event_name:
                query += f" AND event_name = ${len(params) + 1}"
                params.append(event_name)
            
            if start_date:
                query += f" AND timestamp >= ${len(params) + 1}"
                params.append(start_date)
            
            if end_date:
                query += f" AND timestamp <= ${len(params) + 1}"
                params.append(end_date)
            
            query += f" ORDER BY timestamp DESC LIMIT ${len(params) + 1}"
            params.append(limit)
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]
    
    async def get_event_counts(
        self,
        event_name: str,
        start_date: datetime,
        end_date: datetime,
        group_by: str = "day",  # hour, day, week, month
    ) -> List[Dict[str, Any]]:
        """Get event counts over time."""
        time_trunc = {
            "hour": "hour",
            "day": "day",
            "week": "week",
            "month": "month",
        }.get(group_by, "day")
        
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT 
                    DATE_TRUNC('{time_trunc}', timestamp) as period,
                    COUNT(*) as count
                FROM {self.schema}.events
                WHERE event_name = $1
                AND timestamp >= $2
                AND timestamp <= $3
                GROUP BY DATE_TRUNC('{time_trunc}', timestamp)
                ORDER BY period
                """,
                event_name, start_date, end_date,
            )
            return [dict(row) for row in rows]


class PostgresqlAnalyticsAggregationRepository:
    """Repository for analytics.aggregations - Pre-computed metrics."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "analytics"
    
    async def store_aggregation(
        self,
        metric_name: str,
        metric_value: Decimal,
        aggregation_type: str,  # sum, avg, count, min, max
        period_type: str,  # hourly, daily, weekly, monthly
        period_start: datetime,
        period_end: datetime,
        dimensions: Optional[Dict] = None,
    ) -> UUID:
        """Store pre-computed aggregation."""
        aggregation_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.aggregations (
                    aggregation_id, metric_name, metric_value, aggregation_type,
                    period_type, period_start, period_end, dimensions, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())
                ON CONFLICT (metric_name, period_type, period_start, dimensions)
                DO UPDATE SET
                    metric_value = EXCLUDED.metric_value,
                    updated_at = NOW()
                """,
                aggregation_id, metric_name, metric_value, aggregation_type,
                period_type, period_start, period_end,
                json.dumps(dimensions) if dimensions else None,
            )
        
        return aggregation_id
    
    async def get_aggregation(
        self,
        metric_name: str,
        period_type: str,
        period_start: datetime,
        dimensions: Optional[Dict] = None,
    ) -> Optional[Dict[str, Any]]:
        """Get aggregation."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.aggregations
                WHERE metric_name = $1
                AND period_type = $2
                AND period_start = $3
                AND dimensions = $4
                """,
                metric_name, period_type, period_start,
                json.dumps(dimensions) if dimensions else None,
            )
            return dict(row) if row else None
    
    async def get_metric_series(
        self,
        metric_name: str,
        period_type: str,
        start_date: datetime,
        end_date: datetime,
    ) -> List[Dict[str, Any]]:
        """Get metric time series."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.aggregations
                WHERE metric_name = $1
                AND period_type = $2
                AND period_start >= $3
                AND period_start <= $4
                ORDER BY period_start
                """,
                metric_name, period_type, start_date, end_date,
            )
            return [dict(row) for row in rows]


# =============================================================================
# ML Model Repositories
# =============================================================================

class PostgresqlMlModelRepository:
    """Repository for ml.models - Machine learning models."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "ml"
    
    async def register_model(
        self,
        model_name: str,
        model_version: str,
        model_type: str,  # classification, regression, clustering
        algorithm: str,
        feature_set: List[str],
        hyperparameters: Dict[str, Any],
        model_path: str,
        metrics: Optional[Dict] = None,
        is_active: bool = True,
    ) -> UUID:
        """Register ML model."""
        model_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.models (
                    model_id, model_name, model_version, model_type,
                    algorithm, feature_set, hyperparameters, model_path,
                    metrics, is_active, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NOW())
                """,
                model_id, model_name, model_version, model_type,
                algorithm, feature_set, json.dumps(hyperparameters),
                model_path, json.dumps(metrics) if metrics else None, is_active,
            )
        
        logger.info(f"Registered ML model: {model_name} v{model_version}")
        return model_id
    
    async def get_model(self, model_id: UUID) -> Optional[Dict[str, Any]]:
        """Get model by ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.models WHERE model_id = $1",
                model_id,
            )
            return dict(row) if row else None
    
    async def get_active_model(
        self,
        model_name: str,
    ) -> Optional[Dict[str, Any]]:
        """Get active model by name."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.models
                WHERE model_name = $1 AND is_active = true
                ORDER BY created_at DESC
                LIMIT 1
                """,
                model_name,
            )
            return dict(row) if row else None
    
    async def deactivate_model(self, model_id: UUID) -> bool:
        """Deactivate model."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.models
                SET is_active = false, updated_at = NOW()
                WHERE model_id = $1
                """,
                model_id,
            )
            return "UPDATE 1" in result


class PostgresqlMlPredictionRepository:
    """Repository for ml.predictions - Model predictions."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "ml"
    
    async def record_prediction(
        self,
        model_id: UUID,
        entity_type: str,
        entity_id: str,
        prediction_value: Any,
        prediction_probability: Optional[Decimal] = None,
        feature_values: Optional[Dict] = None,
        metadata: Optional[Dict] = None,
    ) -> UUID:
        """Record model prediction."""
        prediction_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.predictions (
                    prediction_id, model_id, entity_type, entity_id,
                    prediction_value, prediction_probability, feature_values,
                    metadata, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())
                """,
                prediction_id, model_id, entity_type, entity_id,
                json.dumps(prediction_value) if isinstance(prediction_value, (dict, list)) else prediction_value,
                prediction_probability,
                json.dumps(feature_values) if feature_values else None,
                json.dumps(metadata) if metadata else None,
            )
        
        return prediction_id
    
    async def get_prediction(self, prediction_id: UUID) -> Optional[Dict[str, Any]]:
        """Get prediction by ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.predictions WHERE prediction_id = $1",
                prediction_id,
            )
            return dict(row) if row else None
    
    async def get_predictions_for_entity(
        self,
        entity_type: str,
        entity_id: str,
        model_id: Optional[UUID] = None,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        """Get predictions for entity."""
        async with self.pool.acquire() as conn:
            query = f"""
                SELECT p.*, m.model_name, m.model_version
                FROM {self.schema}.predictions p
                JOIN {self.schema}.models m ON p.model_id = m.model_id
                WHERE p.entity_type = $1 AND p.entity_id = $2
            """
            params = [entity_type, entity_id]
            
            if model_id:
                query += f" AND p.model_id = ${len(params) + 1}"
                params.append(model_id)
            
            query += f" ORDER BY p.created_at DESC LIMIT ${len(params) + 1}"
            params.append(limit)
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]
    
    async def update_actual_outcome(
        self,
        prediction_id: UUID,
        actual_outcome: Any,
        was_correct: bool,
    ) -> bool:
        """Update prediction with actual outcome for model evaluation."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.predictions
                SET actual_outcome = $2, was_correct = $3, updated_at = NOW()
                WHERE prediction_id = $1
                """,
                prediction_id,
                json.dumps(actual_outcome) if isinstance(actual_outcome, (dict, list)) else actual_outcome,
                was_correct,
            )
            return "UPDATE 1" in result


# =============================================================================
# AI Assistance Repositories
# =============================================================================

class PostgresqlAiConversationRepository:
    """Repository for ai_assistance.conversations - AI chat history."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "ai_assistance"
    
    async def create_conversation(
        self,
        user_id: UUID,
        session_id: Optional[str] = None,
        context: Optional[Dict] = None,
    ) -> UUID:
        """Create AI conversation."""
        conversation_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.conversations (
                    conversation_id, user_id, session_id, context, created_at
                ) VALUES ($1, $2, $3, $4, NOW())
                """,
                conversation_id, user_id, session_id,
                json.dumps(context) if context else None,
            )
        
        return conversation_id
    
    async def get_conversation(self, conversation_id: UUID) -> Optional[Dict[str, Any]]:
        """Get conversation by ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.conversations WHERE conversation_id = $1",
                conversation_id,
            )
            return dict(row) if row else None
    
    async def list_user_conversations(
        self,
        user_id: UUID,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        """List user conversations."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.conversations
                WHERE user_id = $1
                ORDER BY updated_at DESC
                LIMIT $2
                """,
                user_id, limit,
            )
            return [dict(row) for row in rows]
    
    async def update_context(
        self,
        conversation_id: UUID,
        context: Dict,
    ) -> bool:
        """Update conversation context."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.conversations
                SET context = $2, updated_at = NOW()
                WHERE conversation_id = $1
                """,
                conversation_id, json.dumps(context),
            )
            return "UPDATE 1" in result
    
    async def add_message(
        self,
        conversation_id: UUID,
        role: str,  # user, assistant, system
        content: str,
        metadata: Optional[Dict] = None,
    ) -> UUID:
        """Add message to conversation."""
        message_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.messages (
                    message_id, conversation_id, role, content, metadata, created_at
                ) VALUES ($1, $2, $3, $4, $5, NOW())
                """,
                message_id, conversation_id, role, content,
                json.dumps(metadata) if metadata else None,
            )
            
            # Update conversation timestamp
            await conn.execute(
                f"""
                UPDATE {self.schema}.conversations
                SET updated_at = NOW()
                WHERE conversation_id = $1
                """,
                conversation_id,
            )
        
        return message_id
    
    async def get_messages(
        self,
        conversation_id: UUID,
    ) -> List[Dict[str, Any]]:
        """Get conversation messages."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.messages
                WHERE conversation_id = $1
                ORDER BY created_at ASC
                """,
                conversation_id,
            )
            return [dict(row) for row in rows]


# =============================================================================
# Recommendation Repositories
# =============================================================================

class PostgresqlRecommendationRepository:
    """Repository for recommendation.recommendations - Personalized recommendations."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "recommendation"
    
    async def create_recommendation(
        self,
        user_id: UUID,
        recommendation_type: str,  # product, service, content
        item_id: str,
        item_type: str,
        score: Decimal,
        ranking: int,
        algorithm: str,
        reason: Optional[str] = None,
        context: Optional[Dict] = None,
        expires_at: Optional[datetime] = None,
    ) -> UUID:
        """Create recommendation."""
        recommendation_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.recommendations (
                    recommendation_id, user_id, recommendation_type,
                    item_id, item_type, score, ranking, algorithm,
                    reason, context, expires_at, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, NOW())
                """,
                recommendation_id, user_id, recommendation_type,
                item_id, item_type, score, ranking, algorithm,
                reason, json.dumps(context) if context else None, expires_at,
            )
        
        return recommendation_id
    
    async def get_recommendation(self, recommendation_id: UUID) -> Optional[Dict[str, Any]]:
        """Get recommendation by ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.recommendations WHERE recommendation_id = $1",
                recommendation_id,
            )
            return dict(row) if row else None
    
    async def get_user_recommendations(
        self,
        user_id: UUID,
        recommendation_type: Optional[str] = None,
        limit: int = 10,
    ) -> List[Dict[str, Any]]:
        """Get recommendations for user."""
        async with self.pool.acquire() as conn:
            query = f"""
                SELECT * FROM {self.schema}.recommendations
                WHERE user_id = $1
                AND (expires_at IS NULL OR expires_at > NOW())
                AND (clicked_at IS NULL)
            """
            params = [user_id]
            
            if recommendation_type:
                query += f" AND recommendation_type = ${len(params) + 1}"
                params.append(recommendation_type)
            
            query += f" ORDER BY score DESC, ranking ASC LIMIT ${len(params) + 1}"
            params.append(limit)
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]
    
    async def record_click(self, recommendation_id: UUID) -> bool:
        """Record recommendation click."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.recommendations
                SET clicked_at = NOW()
                WHERE recommendation_id = $1
                """,
                recommendation_id,
            )
            return "UPDATE 1" in result
    
    async def record_feedback(
        self,
        user_id: UUID,
        item_id: str,
        item_type: str,
        feedback_type: str,  # explicit, implicit
        rating: Optional[int] = None,
        interaction_type: Optional[str] = None,  # view, click, purchase, dismiss
        metadata: Optional[Dict] = None,
    ) -> UUID:
        """Record recommendation feedback."""
        feedback_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.feedback (
                    feedback_id, user_id, item_id, item_type, feedback_type,
                    rating, interaction_type, metadata, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())
                """,
                feedback_id, user_id, item_id, item_type, feedback_type,
                rating, interaction_type,
                json.dumps(metadata) if metadata else None,
            )
        
        return feedback_id


# =============================================================================
# Fraud Detection Repositories
# =============================================================================

class PostgresqlFraudScoreRepository:
    """Repository for fraud_detection.risk_scores - Transaction risk scoring."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "fraud_detection"
    
    async def record_score(
        self,
        transaction_id: UUID,
        entity_type: str,  # transaction, session, account
        entity_id: str,
        overall_score: Decimal,  # 0-100
        risk_level: str,  # low, medium, high, critical
        model_version: str,
        contributing_factors: Dict[str, Decimal],
        recommendation: str,  # allow, review, block
        metadata: Optional[Dict] = None,
    ) -> UUID:
        """Record fraud risk score."""
        score_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.risk_scores (
                    score_id, transaction_id, entity_type, entity_id,
                    overall_score, risk_level, model_version, contributing_factors,
                    recommendation, metadata, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NOW())
                """,
                score_id, transaction_id, entity_type, entity_id,
                overall_score, risk_level, model_version,
                json.dumps(contributing_factors),
                recommendation, json.dumps(metadata) if metadata else None,
            )
        
        if risk_level in ("high", "critical"):
            logger.warning(
                f"High risk transaction detected: {transaction_id} "
                f"(score: {overall_score})"
            )
        
        return score_id
    
    async def get_score(self, score_id: UUID) -> Optional[Dict[str, Any]]:
        """Get risk score by ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.risk_scores WHERE score_id = $1",
                score_id,
            )
            return dict(row) if row else None
    
    async def get_transaction_score(
        self,
        transaction_id: UUID,
    ) -> Optional[Dict[str, Any]]:
        """Get risk score for transaction."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.risk_scores
                WHERE transaction_id = $1
                ORDER BY created_at DESC
                LIMIT 1
                """,
                transaction_id,
            )
            return dict(row) if row else None


class PostgresqlFraudCaseRepository:
    """Repository for fraud_detection.cases - Fraud investigation cases."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "fraud_detection"
    
    async def create_case(
        self,
        entity_type: str,  # transaction, account, user
        entity_id: str,
        case_type: str,  # suspicious_activity, chargeback, identity_theft
        priority: str,  # low, medium, high, critical
        description: str,
        related_score_id: Optional[UUID] = None,
        assigned_to: Optional[UUID] = None,
    ) -> UUID:
        """Create fraud investigation case."""
        case_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.cases (
                    case_id, entity_type, entity_id, case_type, priority,
                    description, status, related_score_id, assigned_to, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, 'open', $7, $8, NOW())
                """,
                case_id, entity_type, entity_id, case_type, priority,
                description, related_score_id, assigned_to,
            )
        
        logger.warning(f"Created fraud case: {case_id} ({priority} priority)")
        return case_id
    
    async def get_case(self, case_id: UUID) -> Optional[Dict[str, Any]]:
        """Get case by ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.cases WHERE case_id = $1",
                case_id,
            )
            return dict(row) if row else None
    
    async def update_status(
        self,
        case_id: UUID,
        status: str,  # open, investigating, resolved, closed
        resolution: Optional[str] = None,
        resolution_notes: Optional[str] = None,
    ) -> bool:
        """Update case status."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.cases
                SET status = $2, resolution = $3, resolution_notes = $4,
                    resolved_at = CASE WHEN $2 IN ('resolved', 'closed') THEN NOW() ELSE resolved_at END,
                    updated_at = NOW()
                WHERE case_id = $1
                """,
                case_id, status, resolution, resolution_notes,
            )
            return "UPDATE 1" in result
    
    async def assign_case(
        self,
        case_id: UUID,
        assigned_to: UUID,
    ) -> bool:
        """Assign case to investigator."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.cases
                SET assigned_to = $2, updated_at = NOW()
                WHERE case_id = $1
                """,
                case_id, assigned_to,
            )
            return "UPDATE 1" in result
    
    async def list_cases(
        self,
        status: Optional[str] = None,
        priority: Optional[str] = None,
        assigned_to: Optional[UUID] = None,
        pagination: Optional[Pagination] = None,
    ) -> PaginatedResult:
        """List fraud cases."""
        async with self.pool.acquire() as conn:
            where_clause = "WHERE 1=1"
            params = []
            
            if status:
                where_clause += f" AND status = ${len(params) + 1}"
                params.append(status)
            
            if priority:
                where_clause += f" AND priority = ${len(params) + 1}"
                params.append(priority)
            
            if assigned_to:
                where_clause += f" AND assigned_to = ${len(params) + 1}"
                params.append(assigned_to)
            
            count = await conn.fetchval(
                f"SELECT COUNT(*) FROM {self.schema}.cases {where_clause}",
                *params,
            )
            
            limit = pagination.limit if pagination else 50
            offset = pagination.offset if pagination else 0
            
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.cases
                {where_clause}
                ORDER BY 
                    CASE priority 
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
    
    async def get_case_stats(self) -> Dict[str, Any]:
        """Get case statistics."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT 
                    COUNT(*) as total,
                    COUNT(*) FILTER (WHERE status = 'open') as open_count,
                    COUNT(*) FILTER (WHERE status = 'investigating') as investigating,
                    COUNT(*) FILTER (WHERE status = 'resolved') as resolved,
                    COUNT(*) FILTER (WHERE priority = 'critical') as critical_count
                FROM {self.schema}.cases
                """
            )
            return dict(row) if row else {}


# =============================================================================
# Customer Insights Repositories
# =============================================================================

class PostgresqlCustomerSegmentRepository:
    """Repository for customer_insights.segments - Customer segmentation."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "customer_insights"
    
    async def create_segment(
        self,
        segment_name: str,
        segment_type: str,  # demographic, behavioral, value_based
        criteria: Dict[str, Any],
        description: Optional[str] = None,
    ) -> UUID:
        """Create customer segment."""
        segment_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.segments (
                    segment_id, segment_name, segment_type, criteria,
                    description, created_at
                ) VALUES ($1, $2, $3, $4, $5, NOW())
                """,
                segment_id, segment_name, segment_type,
                json.dumps(criteria), description,
            )
        
        return segment_id
    
    async def get_segment(self, segment_id: UUID) -> Optional[Dict[str, Any]]:
        """Get segment by ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.segments WHERE segment_id = $1",
                segment_id,
            )
            return dict(row) if row else None
    
    async def list_segments(self, segment_type: Optional[str] = None) -> List[Dict[str, Any]]:
        """List segments."""
        async with self.pool.acquire() as conn:
            query = f"SELECT * FROM {self.schema}.segments WHERE 1=1"
            params = []
            
            if segment_type:
                query += f" AND segment_type = ${len(params) + 1}"
                params.append(segment_type)
            
            query += " ORDER BY created_at DESC"
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]
    
    async def assign_customer_to_segment(
        self,
        customer_id: UUID,
        segment_id: UUID,
        score: Optional[Decimal] = None,
    ) -> UUID:
        """Assign customer to segment."""
        assignment_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.customer_segments (
                    assignment_id, customer_id, segment_id, score, assigned_at
                ) VALUES ($1, $2, $3, $4, NOW())
                ON CONFLICT (customer_id, segment_id) DO UPDATE
                SET score = EXCLUDED.score, assigned_at = NOW()
                """,
                assignment_id, customer_id, segment_id, score,
            )
        
        return assignment_id
    
    async def get_customer_segments(self, customer_id: UUID) -> List[Dict[str, Any]]:
        """Get segments for customer."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT s.*, cs.score, cs.assigned_at
                FROM {self.schema}.segments s
                JOIN {self.schema}.customer_segments cs ON s.segment_id = cs.segment_id
                WHERE cs.customer_id = $1
                ORDER BY cs.score DESC
                """,
                customer_id,
            )
            return [dict(row) for row in rows]


class PostgresqlCustomerProfileRepository:
    """Repository for customer_insights.profiles - Enriched customer profiles."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "customer_insights"
    
    async def create_or_update_profile(
        self,
        customer_id: UUID,
        lifetime_value: Optional[Decimal] = None,
        churn_risk: Optional[Decimal] = None,
        engagement_score: Optional[Decimal] = None,
        preferred_channels: Optional[List[str]] = None,
        behavioral_traits: Optional[Dict] = None,
        computed_at: Optional[datetime] = None,
    ) -> UUID:
        """Create or update customer profile."""
        profile_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.profiles (
                    profile_id, customer_id, lifetime_value, churn_risk,
                    engagement_score, preferred_channels, behavioral_traits,
                    computed_at, updated_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())
                ON CONFLICT (customer_id) DO UPDATE
                SET lifetime_value = EXCLUDED.lifetime_value,
                    churn_risk = EXCLUDED.churn_risk,
                    engagement_score = EXCLUDED.engagement_score,
                    preferred_channels = EXCLUDED.preferred_channels,
                    behavioral_traits = EXCLUDED.behavioral_traits,
                    computed_at = EXCLUDED.computed_at,
                    updated_at = NOW()
                """,
                profile_id, customer_id, lifetime_value, churn_risk,
                engagement_score, preferred_channels,
                json.dumps(behavioral_traits) if behavioral_traits else None,
                computed_at or datetime.now(timezone.utc),
            )
        
        return profile_id
    
    async def get_profile(self, customer_id: UUID) -> Optional[Dict[str, Any]]:
        """Get customer profile."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.profiles WHERE customer_id = $1",
                customer_id,
            )
            return dict(row) if row else None
    
    async def get_high_value_customers(
        self,
        min_ltv: Decimal,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """Get high value customers."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.profiles
                WHERE lifetime_value >= $1
                ORDER BY lifetime_value DESC
                LIMIT $2
                """,
                min_ltv, limit,
            )
            return [dict(row) for row in rows]
    
    async def get_at_risk_customers(
        self,
        churn_threshold: Decimal = Decimal("0.7"),
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """Get customers at risk of churning."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.profiles
                WHERE churn_risk >= $1
                ORDER BY churn_risk DESC
                LIMIT $2
                """,
                churn_threshold, limit,
            )
            return [dict(row) for row in rows]


__all__ = [
    # Analytics
    "PostgresqlAnalyticsEventRepository",
    "PostgresqlAnalyticsAggregationRepository",
    # ML
    "PostgresqlMlModelRepository",
    "PostgresqlMlPredictionRepository",
    # AI Assistance
    "PostgresqlAiConversationRepository",
    # Recommendations
    "PostgresqlRecommendationRepository",
    # Fraud Detection
    "PostgresqlFraudScoreRepository",
    "PostgresqlFraudCaseRepository",
    # Customer Insights
    "PostgresqlCustomerSegmentRepository",
    "PostgresqlCustomerProfileRepository",
]
