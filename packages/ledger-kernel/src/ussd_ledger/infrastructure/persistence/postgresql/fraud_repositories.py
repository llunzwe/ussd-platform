"""Fraud detection and prevention repositories.

Implements comprehensive fraud detection:
- Real-time rule evaluation
- Risk scoring
- Velocity checks
- Device fingerprinting
- Case management
"""

import json
import logging
from datetime import datetime, timezone
from decimal import Decimal
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

import asyncpg

from ussd_ledger.config import get_settings
from ussd_ledger.domain.ports.repositories import PaginatedResult, Pagination

logger = logging.getLogger(__name__)


class FraudScore:
    """Fraud score result."""
    
    def __init__(
        self,
        score: int,
        risk_level: str,
        rules_triggered: List[str],
        recommendation: str,
        factors: Optional[Dict[str, Any]] = None,
    ):
        self.score = score
        self.risk_level = risk_level
        self.rules_triggered = rules_triggered
        self.recommendation = recommendation
        self.factors = factors or {}


class FraudRule:
    """Fraud detection rule."""
    
    def __init__(
        self,
        rule_id: UUID,
        rule_name: str,
        rule_type: str,
        description: str,
        condition: Dict[str, Any],
        action: str,
        score_impact: int,
        is_active: bool = True,
        priority: int = 100,
        created_at: Optional[datetime] = None,
    ):
        self.rule_id = rule_id
        self.rule_name = rule_name
        self.rule_type = rule_type
        self.description = description
        self.condition = condition
        self.action = action
        self.score_impact = score_impact
        self.is_active = is_active
        self.priority = priority
        self.created_at = created_at or datetime.now(timezone.utc)


class FraudCase:
    """Fraud investigation case."""
    
    def __init__(
        self,
        case_id: UUID,
        account_id: UUID,
        status: str,
        triggered_by: str,
        fraud_score: int,
        related_transactions: List[UUID],
        created_at: datetime,
        assigned_to: Optional[str] = None,
        resolved_at: Optional[datetime] = None,
        resolution_notes: Optional[str] = None,
    ):
        self.case_id = case_id
        self.account_id = account_id
        self.status = status
        self.triggered_by = triggered_by
        self.fraud_score = fraud_score
        self.related_transactions = related_transactions
        self.created_at = created_at
        self.assigned_to = assigned_to
        self.resolved_at = resolved_at
        self.resolution_notes = resolution_notes


class PostgresqlFraudRuleRepository:
    """Fraud rule repository for real-time detection.
    
    Manages fraud detection rules:
    - Rule CRUD operations
    - Real-time evaluation
    - Score calculation
    - Action recommendations
    """
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = get_settings().database.fraud_schema or "fraud"
    
    async def create_rule(
        self,
        rule_name: str,
        rule_type: str,
        description: str,
        condition: Dict[str, Any],
        action: str,
        score_impact: int,
        priority: int = 100,
    ) -> UUID:
        """Create fraud detection rule.
        
        Args:
            rule_name: Human-readable rule name
            rule_type: Type (velocity, amount, device, pattern)
            description: Rule description
            condition: JSON condition definition
            action: Action to take (block, review, notify)
            score_impact: Score points if triggered
            priority: Evaluation priority (lower = first)
            
        Returns:
            Rule ID
        """
        rule_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.fraud_rules (
                    rule_id, rule_name, rule_type, description,
                    condition, action, score_impact, priority,
                    is_active, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, true, NOW())
                """,
                rule_id,
                rule_name,
                rule_type,
                description,
                json.dumps(condition),
                action,
                score_impact,
                priority,
            )
        
        logger.info(f"Created fraud rule: {rule_name} ({rule_type})")
        return rule_id
    
    async def get_active_rules(self) -> List[FraudRule]:
        """Get all active fraud rules ordered by priority."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.fraud_rules
                WHERE is_active = true
                ORDER BY priority ASC, created_at DESC
                """
            )
            
            return [self._row_to_rule(row) for row in rows]
    
    async def evaluate_transaction(
        self,
        account_id: UUID,
        amount: Decimal,
        transaction_type: str,
        device_fingerprint: Optional[str] = None,
        session_id: Optional[UUID] = None,
    ) -> FraudScore:
        """Evaluate transaction against fraud rules.
        
        This performs real-time fraud scoring using database functions.
        """
        async with self.pool.acquire() as conn:
            # Call database fraud evaluation function
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.evaluate_transaction_risk(
                    p_account_id := $1,
                    p_amount := $2,
                    p_transaction_type := $3,
                    p_device_fingerprint := $4
                )
                """,
                account_id,
                str(amount),
                transaction_type,
                device_fingerprint,
            )
            
            if row:
                return FraudScore(
                    score=row["fraud_score"],
                    risk_level=row["risk_level"],
                    rules_triggered=row["rules_triggered"] or [],
                    recommendation=row["recommendation"],
                    factors=json.loads(row["risk_factors"]) if row.get("risk_factors") else {},
                )
            
            # Default score if function not available
            return FraudScore(
                score=0,
                risk_level="low",
                rules_triggered=[],
                recommendation="allow",
            )
    
    async def check_velocity_limits(
        self,
        account_id: UUID,
        window_minutes: int = 60,
    ) -> Dict[str, Any]:
        """Check velocity limits for account."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT 
                    COUNT(*) as transaction_count,
                    COALESCE(SUM(amount), 0) as total_amount,
                    COUNT(DISTINCT beneficiary_account_id) as unique_destinations
                FROM {get_settings().database.core_schema}.transaction_log
                WHERE initiator_account_id = $1
                AND created_at >= NOW() - ($2 * INTERVAL '1 minute')
                AND status = 'confirmed'
                """,
                account_id,
                window_minutes,
            )
            
            return {
                "transaction_count": row["transaction_count"] if row else 0,
                "total_amount": row["total_amount"] if row else Decimal("0"),
                "unique_destinations": row["unique_destinations"] if row else 0,
                "window_minutes": window_minutes,
            }
    
    async def check_device_trust(
        self,
        account_id: UUID,
        device_fingerprint: str,
    ) -> Dict[str, Any]:
        """Check device trust score for account."""
        async with self.pool.acquire() as conn:
            # Check if device is known for this account
            row = await conn.fetchrow(
                f"""
                SELECT 
                    d.trust_score,
                    d.is_blacklisted,
                    d.first_seen_at,
                    COUNT(s.session_id) as session_count
                FROM {get_settings().database.ussd_schema}.device_fingerprints d
                LEFT JOIN {get_settings().database.ussd_schema}.ussd_sessions s
                    ON d.fingerprint_id = s.device_fingerprint_id
                WHERE d.device_hash = $1
                AND (s.account_id = $2 OR s.account_id IS NULL)
                GROUP BY d.fingerprint_id, d.trust_score, d.is_blacklisted, d.first_seen_at
                """,
                device_fingerprint,
                account_id,
            )
            
            if row:
                return {
                    "is_known": True,
                    "trust_score": row["trust_score"],
                    "is_blacklisted": row["is_blacklisted"],
                    "first_seen_at": row["first_seen_at"],
                    "session_count": row["session_count"],
                }
            
            return {
                "is_known": False,
                "trust_score": 0,
                "is_blacklisted": False,
                "first_seen_at": None,
                "session_count": 0,
            }
    
    def _row_to_rule(self, row: asyncpg.Record) -> FraudRule:
        """Convert database row to FraudRule."""
        return FraudRule(
            rule_id=row["rule_id"],
            rule_name=row["rule_name"],
            rule_type=row["rule_type"],
            description=row["description"],
            condition=json.loads(row["condition"]),
            action=row["action"],
            score_impact=row["score_impact"],
            is_active=row["is_active"],
            priority=row["priority"],
            created_at=row["created_at"],
        )


class PostgresqlFraudCaseRepository:
    """Fraud case management repository."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = get_settings().database.fraud_schema or "fraud"
    
    async def create_case(
        self,
        account_id: UUID,
        triggered_by: str,
        fraud_score: int,
        related_transactions: List[UUID],
        initial_notes: Optional[str] = None,
    ) -> UUID:
        """Create fraud investigation case."""
        case_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.fraud_cases (
                    case_id, account_id, status,
                    triggered_by, fraud_score,
                    related_transactions, initial_notes, created_at
                ) VALUES ($1, $2, 'open', $3, $4, $5, $6, NOW())
                """,
                case_id,
                account_id,
                triggered_by,
                fraud_score,
                [str(t) for t in related_transactions],
                initial_notes,
            )
        
        logger.warning(
            f"Created fraud case {case_id} for account {account_id} "
            f"(score: {fraud_score}, triggered by: {triggered_by})"
        )
        return case_id
    
    async def assign_case(
        self,
        case_id: UUID,
        assigned_to: str,
    ) -> None:
        """Assign case to investigator."""
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                UPDATE {self.schema}.fraud_cases
                SET assigned_to = $2, status = 'investigating'
                WHERE case_id = $1
                """,
                case_id,
                assigned_to,
            )
        
        logger.info(f"Assigned fraud case {case_id} to {assigned_to}")
    
    async def resolve_case(
        self,
        case_id: UUID,
        resolution: str,
        notes: str,
    ) -> None:
        """Resolve fraud case.
        
        Args:
            case_id: Case to resolve
            resolution: Resolution type (confirmed_fraud, false_positive, unsubstantiated)
            notes: Resolution notes
        """
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                UPDATE {self.schema}.fraud_cases
                SET status = 'resolved',
                    resolution = $2,
                    resolution_notes = $3,
                    resolved_at = NOW()
                WHERE case_id = $1
                """,
                case_id,
                resolution,
                notes,
            )
        
        logger.info(f"Resolved fraud case {case_id}: {resolution}")
    
    async def list_open_cases(
        self,
        assigned_to: Optional[str] = None,
        pagination: Optional[Pagination] = None,
    ) -> PaginatedResult:
        """List open fraud cases."""
        async with self.pool.acquire() as conn:
            where_clause = "WHERE status IN ('open', 'investigating')"
            params = []
            
            if assigned_to:
                where_clause += f" AND assigned_to = ${len(params) + 1}"
                params.append(assigned_to)
            
            count = await conn.fetchval(
                f"SELECT COUNT(*) FROM {self.schema}.fraud_cases {where_clause}",
                *params,
            )
            
            limit = pagination.limit if pagination else 50
            offset = pagination.offset if pagination else 0
            
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.fraud_cases
                {where_clause}
                ORDER BY fraud_score DESC, created_at DESC
                LIMIT ${len(params) + 1} OFFSET ${len(params) + 2}
                """,
                *params,
                limit,
                offset,
            )
            
            items = [self._row_to_case(row) for row in rows]
            
            return PaginatedResult(
                items=items,
                total_count=count,
                next_cursor=None,
                previous_cursor=None,
            )
    
    def _row_to_case(self, row: asyncpg.Record) -> FraudCase:
        """Convert database row to FraudCase."""
        return FraudCase(
            case_id=row["case_id"],
            account_id=row["account_id"],
            status=row["status"],
            triggered_by=row["triggered_by"],
            fraud_score=row["fraud_score"],
            related_transactions=[
                UUID(t) for t in (row["related_transactions"] or [])
            ],
            created_at=row["created_at"],
            assigned_to=row.get("assigned_to"),
            resolved_at=row.get("resolved_at"),
            resolution_notes=row.get("resolution_notes"),
        )


class PostgresqlFraudScoreRepository:
    """Fraud score history repository."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = get_settings().database.fraud_schema or "fraud"
    
    async def record_score(
        self,
        account_id: UUID,
        transaction_id: Optional[UUID],
        fraud_score: int,
        risk_level: str,
        rules_triggered: List[str],
        factors: Dict[str, Any],
    ) -> UUID:
        """Record fraud score for audit trail."""
        score_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.fraud_scores (
                    score_id, account_id, transaction_id,
                    fraud_score, risk_level, rules_triggered,
                    risk_factors, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
                """,
                score_id,
                account_id,
                transaction_id,
                fraud_score,
                risk_level,
                rules_triggered,
                json.dumps(factors),
            )
        
        return score_id
    
    async def get_score_history(
        self,
        account_id: UUID,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """Get fraud score history for account."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT 
                    fraud_score,
                    risk_level,
                    rules_triggered,
                    risk_factors,
                    created_at
                FROM {self.schema}.fraud_scores
                WHERE account_id = $1
                ORDER BY created_at DESC
                LIMIT $2
                """,
                account_id,
                limit,
            )
            
            return [
                {
                    "fraud_score": row["fraud_score"],
                    "risk_level": row["risk_level"],
                    "rules_triggered": row["rules_triggered"],
                    "risk_factors": json.loads(row["risk_factors"]) if row["risk_factors"] else {},
                    "created_at": row["created_at"],
                }
                for row in rows
            ]
