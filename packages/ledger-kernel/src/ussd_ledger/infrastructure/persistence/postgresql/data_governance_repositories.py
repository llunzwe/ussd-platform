"""PostgreSQL data governance repositories.

Implements data governance tables:
- data_lineage, data_quality_rules, quality_check_results
- retention_policies, legal_holds, legal_hold_records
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


class PostgresqlDataLineageRepository:
    """Repository for governance.data_lineage - Data lineage tracking."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "governance"
    
    async def record_lineage(
        self,
        source_system: str,
        source_table: str,
        source_column: Optional[str],
        target_system: str,
        target_table: str,
        target_column: Optional[str],
        transformation_logic: Optional[str] = None,
        transformation_type: str = "direct",  # direct, aggregated, derived, filtered
        job_id: Optional[UUID] = None,
    ) -> UUID:
        """Record data lineage relationship."""
        lineage_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.data_lineage (
                    lineage_id, source_system, source_table, source_column,
                    target_system, target_table, target_column,
                    transformation_logic, transformation_type, job_id, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NOW())
                ON CONFLICT (source_system, source_table, source_column,
                            target_system, target_table, target_column)
                DO UPDATE
                SET transformation_logic = EXCLUDED.transformation_logic,
                    transformation_type = EXCLUDED.transformation_type,
                    updated_at = NOW()
                """,
                lineage_id, source_system, source_table, source_column,
                target_system, target_table, target_column,
                transformation_logic, transformation_type, job_id,
            )
        
        return lineage_id
    
    async def get_upstream_dependencies(
        self,
        target_system: str,
        target_table: str,
        target_column: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Get upstream data sources."""
        async with self.pool.acquire() as conn:
            query = f"""
                WITH RECURSIVE lineage_tree AS (
                    SELECT * FROM {self.schema}.data_lineage
                    WHERE target_system = $1
                    AND target_table = $2
                    AND ($3::text IS NULL OR target_column = $3)
                    UNION ALL
                    SELECT dl.* FROM {self.schema}.data_lineage dl
                    JOIN lineage_tree lt ON dl.target_system = lt.source_system
                    AND dl.target_table = lt.source_table
                )
                SELECT DISTINCT * FROM lineage_tree
                ORDER BY source_system, source_table
            """
            rows = await conn.fetch(query, target_system, target_table, target_column)
            return [dict(row) for row in rows]
    
    async def get_downstream_impact(
        self,
        source_system: str,
        source_table: str,
        source_column: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Get downstream impact."""
        async with self.pool.acquire() as conn:
            query = f"""
                WITH RECURSIVE impact_tree AS (
                    SELECT * FROM {self.schema}.data_lineage
                    WHERE source_system = $1
                    AND source_table = $2
                    AND ($3::text IS NULL OR source_column = $3)
                    UNION ALL
                    SELECT dl.* FROM {self.schema}.data_lineage dl
                    JOIN impact_tree it ON dl.source_system = it.target_system
                    AND dl.source_table = it.target_table
                )
                SELECT DISTINCT * FROM impact_tree
                ORDER BY target_system, target_table
            """
            rows = await conn.fetch(query, source_system, source_table, source_column)
            return [dict(row) for row in rows]
    
    async def get_lineage_graph(
        self,
        table_name: str,
        system: str = "core",
    ) -> Dict[str, Any]:
        """Get complete lineage graph for table."""
        async with self.pool.acquire() as conn:
            # Get all related lineage
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.data_lineage
                WHERE (source_table = $1 AND source_system = $2)
                OR (target_table = $1 AND target_system = $2)
                ORDER BY created_at
                """,
                table_name, system,
            )
            
            nodes = set()
            edges = []
            
            for row in rows:
                source = f"{row['source_system']}.{row['source_table']}"
                target = f"{row['target_system']}.{row['target_table']}"
                nodes.add(source)
                nodes.add(target)
                edges.append({
                    "from": source,
                    "to": target,
                    "type": row["transformation_type"],
                })
            
            return {
                "table": f"{system}.{table_name}",
                "nodes": list(nodes),
                "edges": edges,
            }


class PostgresqlDataQualityRuleRepository:
    """Repository for governance.data_quality_rules - Quality rule definitions."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "governance"
    
    async def create_rule(
        self,
        rule_name: str,
        rule_type: str,  # completeness, uniqueness, validity, consistency, timeliness
        target_table: str,
        rule_condition: str,  # SQL condition or validation logic
        target_column: Optional[str] = None,
        threshold_percent: Decimal = Decimal("95.00"),
        severity: str = "warning",  # info, warning, error
        description: Optional[str] = None,
        is_active: bool = True,
    ) -> UUID:
        """Create data quality rule."""
        rule_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.data_quality_rules (
                    rule_id, rule_name, rule_type, target_table, target_column,
                    rule_condition, threshold_percent, severity, description,
                    is_active, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NOW())
                ON CONFLICT (rule_name) DO UPDATE
                SET rule_type = EXCLUDED.rule_type,
                    rule_condition = EXCLUDED.rule_condition,
                    threshold_percent = EXCLUDED.threshold_percent,
                    updated_at = NOW()
                """,
                rule_id, rule_name, rule_type, target_table, rule_condition,
                target_column, threshold_percent, severity, description, is_active,
            )
        
        return rule_id
    
    async def get_rule(self, rule_id: UUID) -> Optional[Dict[str, Any]]:
        """Get quality rule."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.data_quality_rules WHERE rule_id = $1",
                rule_id,
            )
            return dict(row) if row else None
    
    async def list_rules(
        self,
        target_table: Optional[str] = None,
        rule_type: Optional[str] = None,
        is_active: bool = True,
    ) -> List[Dict[str, Any]]:
        """List quality rules."""
        async with self.pool.acquire() as conn:
            query = f"SELECT * FROM {self.schema}.data_quality_rules WHERE is_active = $1"
            params = [is_active]
            
            if target_table:
                query += f" AND target_table = ${len(params) + 1}"
                params.append(target_table)
            
            if rule_type:
                query += f" AND rule_type = ${len(params) + 1}"
                params.append(rule_type)
            
            query += " ORDER BY severity DESC, rule_name"
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]
    
    async def record_check_result(
        self,
        rule_id: UUID,
        total_records: int,
        passed_records: int,
        failed_records: int,
        check_date: Optional[datetime] = None,
        sample_failures: Optional[List[Dict]] = None,
    ) -> UUID:
        """Record quality check result."""
        result_id = uuid4()
        check_date = check_date or datetime.now(timezone.utc)
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.quality_check_results (
                    result_id, rule_id, total_records, passed_records, failed_records,
                    pass_percent, check_date, sample_failures, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())
                """,
                result_id, rule_id, total_records, passed_records, failed_records,
                (passed_records / total_records * 100) if total_records > 0 else 0,
                check_date, json.dumps(sample_failures) if sample_failures else None,
            )
        
        return result_id
    
    async def get_quality_score(
        self,
        target_table: Optional[str] = None,
        days: int = 7,
    ) -> Dict[str, Any]:
        """Get data quality score."""
        async with self.pool.acquire() as conn:
            query = f"""
                SELECT 
                    COUNT(DISTINCT r.rule_id) as total_rules,
                    COUNT(DISTINCT r.rule_id) FILTER (WHERE qr.pass_percent >= r.threshold_percent) as passing_rules,
                    AVG(qr.pass_percent) as avg_pass_percent,
                    COUNT(DISTINCT qr.check_date::date) as check_days
                FROM {self.schema}.data_quality_rules r
                LEFT JOIN {self.schema}.quality_check_results qr ON r.rule_id = qr.rule_id
                WHERE r.is_active = true
                AND qr.check_date >= NOW() - ($2 * INTERVAL '1 day')
            """
            params = [days]
            
            if target_table:
                query += f" AND r.target_table = ${len(params) + 1}"
                params.append(target_table)
            
            row = await conn.fetchrow(query, *params)
            
            if row:
                total = row["total_rules"] or 0
                passing = row["passing_rules"] or 0
                return {
                    "total_rules": total,
                    "passing_rules": passing,
                    "failing_rules": total - passing,
                    "quality_score": (passing / total * 100) if total > 0 else 0,
                    "avg_pass_percent": row["avg_pass_percent"] or 0,
                }
            
            return {}


class PostgresqlRetentionPolicyRepository:
    """Repository for governance.retention_policies - Data retention."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "governance"
    
    async def create_policy(
        self,
        policy_name: str,
        target_table: str,
        retention_period_days: int,
        retention_type: str = "archive",  # archive, delete, anonymize
        legal_hold_exempt: bool = False,
        description: Optional[str] = None,
        schedule: str = "0 2 * * 0",  # Weekly on Sunday at 2 AM
        is_active: bool = True,
    ) -> UUID:
        """Create retention policy."""
        policy_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.retention_policies (
                    policy_id, policy_name, target_table, retention_period_days,
                    retention_type, legal_hold_exempt, description, schedule,
                    is_active, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NOW())
                ON CONFLICT (target_table) DO UPDATE
                SET retention_period_days = EXCLUDED.retention_period_days,
                    retention_type = EXCLUDED.retention_type,
                    updated_at = NOW()
                """,
                policy_id, policy_name, target_table, retention_period_days,
                retention_type, legal_hold_exempt, description, schedule, is_active,
            )
        
        return policy_id
    
    async def get_policy(self, policy_id: UUID) -> Optional[Dict[str, Any]]:
        """Get retention policy."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.retention_policies WHERE policy_id = $1",
                policy_id,
            )
            return dict(row) if row else None
    
    async def get_policy_for_table(self, table_name: str) -> Optional[Dict[str, Any]]:
        """Get retention policy for table."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.retention_policies
                WHERE target_table = $1
                AND is_active = true
                LIMIT 1
                """,
                table_name,
            )
            return dict(row) if row else None
    
    async def list_policies(self, is_active: bool = True) -> List[Dict[str, Any]]:
        """List retention policies."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT rp.*, 
                       (SELECT COUNT(*) FROM {self.schema}.legal_hold_records 
                        WHERE table_name = rp.target_table AND status = 'active') as active_holds
                FROM {self.schema}.retention_policies rp
                WHERE rp.is_active = $1
                ORDER BY rp.target_table
                """,
                is_active,
            )
            return [dict(row) for row in rows]
    
    async def record_evaluation(
        self,
        policy_id: UUID,
        evaluation_date: datetime,
        records_evaluated: int,
        records_archived: int,
        records_deleted: int,
        records_retained: int,
    ) -> UUID:
        """Record retention policy evaluation."""
        evaluation_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.retention_evaluations (
                    evaluation_id, policy_id, evaluation_date, records_evaluated,
                    records_archived, records_deleted, records_retained, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
                """,
                evaluation_id, policy_id, evaluation_date, records_evaluated,
                records_archived, records_deleted, records_retained,
            )
        
        return evaluation_id
    
    async def get_tables_due_for_retention(self) -> List[Dict[str, Any]]:
        """Get tables due for retention processing."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT rp.*, 
                       COALESCE(
                           (SELECT MAX(evaluation_date) FROM {self.schema}.retention_evaluations 
                            WHERE policy_id = rp.policy_id),
                           '1970-01-01'::timestamp
                       ) as last_evaluation
                FROM {self.schema}.retention_policies rp
                WHERE rp.is_active = true
                AND (
                    SELECT MAX(evaluation_date) FROM {self.schema}.retention_evaluations
                    WHERE policy_id = rp.policy_id
                ) < NOW() - INTERVAL '1 day'
                """
            )
            return [dict(row) for row in rows]


class PostgresqlLegalHoldRepository:
    """Repository for governance.legal_holds - Legal hold management."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "governance"
    
    async def create_hold(
        self,
        hold_name: str,
        hold_reason: str,
        legal_case_number: str,
        requested_by: UUID,
        custodian_names: List[str],
        description: Optional[str] = None,
        hold_start_date: Optional[datetime] = None,
        hold_end_date: Optional[datetime] = None,
    ) -> UUID:
        """Create legal hold."""
        hold_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.legal_holds (
                    hold_id, hold_name, hold_reason, legal_case_number,
                    requested_by, custodian_names, description,
                    hold_start_date, hold_end_date, status, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'active', NOW())
                """,
                hold_id, hold_name, hold_reason, legal_case_number,
                requested_by, custodian_names, description,
                hold_start_date or datetime.now(timezone.utc), hold_end_date,
            )
        
        logger.warning(f"Legal hold created: {hold_name} - Case {legal_case_number}")
        return hold_id
    
    async def get_hold(self, hold_id: UUID) -> Optional[Dict[str, Any]]:
        """Get legal hold."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT lh.*, u.full_name as requester_name
                FROM {self.schema}.legal_holds lh
                JOIN {self.schema}.users u ON lh.requested_by = u.user_id
                WHERE lh.hold_id = $1
                """,
                hold_id,
            )
            return dict(row) if row else None
    
    async def release_hold(
        self,
        hold_id: UUID,
        released_by: UUID,
        release_reason: str,
    ) -> bool:
        """Release legal hold."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.legal_holds
                SET status = 'released', released_by = $2,
                    release_reason = $3, hold_end_date = NOW(), updated_at = NOW()
                WHERE hold_id = $1
                """,
                hold_id, released_by, release_reason,
            )
            return "UPDATE 1" in result
    
    async def add_hold_record(
        self,
        hold_id: UUID,
        table_name: str,
        record_id: str,
        record_data: Optional[Dict] = None,
    ) -> UUID:
        """Add record to legal hold."""
        hold_record_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.legal_hold_records (
                    hold_record_id, hold_id, table_name, record_id,
                    record_data, status, created_at
                ) VALUES ($1, $2, $3, $4, $5, 'active', NOW())
                ON CONFLICT (hold_id, table_name, record_id) DO NOTHING
                """,
                hold_record_id, hold_id, table_name, record_id,
                json.dumps(record_data) if record_data else None,
            )
        
        return hold_record_id
    
    async def check_hold_exists(
        self,
        table_name: str,
        record_id: str,
    ) -> bool:
        """Check if record is under legal hold."""
        async with self.pool.acquire() as conn:
            return await conn.fetchval(
                f"""
                SELECT EXISTS (
                    SELECT 1 FROM {self.schema}.legal_hold_records lhr
                    JOIN {self.schema}.legal_holds lh ON lhr.hold_id = lh.hold_id
                    WHERE lhr.table_name = $1
                    AND lhr.record_id = $2
                    AND lhr.status = 'active'
                    AND lh.status = 'active'
                    AND (lh.hold_end_date IS NULL OR lh.hold_end_date > NOW())
                )
                """,
                table_name, record_id,
            )
    
    async def get_active_holds(self) -> List[Dict[str, Any]]:
        """Get active legal holds."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT lh.*, u.full_name as requester_name,
                       (SELECT COUNT(*) FROM {self.schema}.legal_hold_records 
                        WHERE hold_id = lh.hold_id AND status = 'active') as record_count
                FROM {self.schema}.legal_holds lh
                JOIN {self.schema}.users u ON lh.requested_by = u.user_id
                WHERE lh.status = 'active'
                AND (lh.hold_end_date IS NULL OR lh.hold_end_date > NOW())
                ORDER BY lh.created_at DESC
                """
            )
            return [dict(row) for row in rows]


class PostgresqlDataQualityScorecardRepository:
    """Repository for governance.data_quality_scorecard - Quality dashboards."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "governance"
    
    async def generate_scorecard(
        self,
        table_name: Optional[str] = None,
        as_of_date: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """Generate quality scorecard."""
        as_of_date = as_of_date or datetime.now(timezone.utc)
        
        async with self.pool.acquire() as conn:
            # Get overall metrics
            overall = await conn.fetchrow(
                f"""
                SELECT 
                    COUNT(DISTINCT r.rule_id) as total_rules,
                    COUNT(DISTINCT r.rule_id) FILTER (WHERE qr.pass_percent >= r.threshold_percent) as passing,
                    AVG(qr.pass_percent) as avg_quality
                FROM {self.schema}.data_quality_rules r
                LEFT JOIN {self.schema}.quality_check_results qr ON r.rule_id = qr.rule_id
                WHERE r.is_active = true
                AND ($1::text IS NULL OR r.target_table = $1)
                AND qr.check_date = (
                    SELECT MAX(check_date) FROM {self.schema}.quality_check_results
                    WHERE rule_id = r.rule_id AND check_date <= $2
                )
                """,
                table_name, as_of_date,
            )
            
            # Get dimension scores
            dimensions = await conn.fetch(
                f"""
                SELECT 
                    r.rule_type,
                    COUNT(*) as rule_count,
                    AVG(qr.pass_percent) as avg_score
                FROM {self.schema}.data_quality_rules r
                LEFT JOIN {self.schema}.quality_check_results qr ON r.rule_id = qr.rule_id
                WHERE r.is_active = true
                AND ($1::text IS NULL OR r.target_table = $1)
                AND qr.check_date = (
                    SELECT MAX(check_date) FROM {self.schema}.quality_check_results
                    WHERE rule_id = r.rule_id AND check_date <= $2
                )
                GROUP BY r.rule_type
                """,
                table_name, as_of_date,
            )
            
            return {
                "as_of_date": as_of_date,
                "table": table_name or "all",
                "overall_score": overall["avg_quality"] or 0,
                "total_rules": overall["total_rules"] or 0,
                "passing_rules": overall["passing"] or 0,
                "dimension_scores": [dict(d) for d in dimensions],
            }


__all__ = [
    "PostgresqlDataLineageRepository",
    "PostgresqlDataQualityRuleRepository",
    "PostgresqlRetentionPolicyRepository",
    "PostgresqlLegalHoldRepository",
    "PostgresqlDataQualityScorecardRepository",
]
