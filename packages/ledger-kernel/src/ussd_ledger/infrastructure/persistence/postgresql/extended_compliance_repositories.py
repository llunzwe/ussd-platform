"""PostgreSQL extended compliance repositories.

Implements extended compliance and audit tables:
- audit.detailed_trail, audit.access_reviews
- compliance.control_tests, compliance.control_evidence
- compliance.exceptions, compliance.remediation_tracking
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


class PostgresqlDetailedAuditTrailRepository:
    """Repository for audit.detailed_trail - Comprehensive audit logging."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "audit"
    
    async def log_event(
        self,
        event_type: str,  # data_access, configuration_change, security_event
        action: str,
        resource_type: str,
        actor_id: Optional[UUID] = None,
        actor_type: str = "user",  # user, system, service
        resource_id: Optional[str] = None,
        resource_name: Optional[str] = None,
        before_state: Optional[Dict[str, Any]] = None,
        after_state: Optional[Dict[str, Any]] = None,
        changes: Optional[List[Dict[str, Any]]] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
        session_id: Optional[str] = None,
        correlation_id: Optional[str] = None,
        result: str = "success",  # success, failure, partial
        error_code: Optional[str] = None,
        error_message: Optional[str] = None,
        risk_score: int = 0,
    ) -> UUID:
        """Log detailed audit event."""
        event_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.detailed_trail (
                    event_id, event_type, action, actor_id, actor_type,
                    resource_type, resource_id, resource_name,
                    before_state, after_state, changes,
                    ip_address, user_agent, session_id, correlation_id,
                    result, error_code, error_message, risk_score, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, NOW())
                """,
                event_id, event_type, action, actor_id, actor_type,
                resource_type, resource_id, resource_name,
                json.dumps(before_state) if before_state else None,
                json.dumps(after_state) if after_state else None,
                json.dumps(changes) if changes else None,
                ip_address, user_agent, session_id, correlation_id,
                result, error_code, error_message, risk_score,
            )
        
        return event_id
    
    async def get_event(self, event_id: UUID) -> Optional[Dict[str, Any]]:
        """Get audit event."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.detailed_trail WHERE event_id = $1",
                event_id,
            )
            return dict(row) if row else None
    
    async def get_events_for_resource(
        self,
        resource_type: str,
        resource_id: str,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """Get events for resource."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.detailed_trail
                WHERE resource_type = $1
                AND resource_id = $2
                ORDER BY created_at DESC
                LIMIT $3
                """,
                resource_type, resource_id, limit,
            )
            return [dict(row) for row in rows]
    
    async def get_events_for_actor(
        self,
        actor_id: UUID,
        event_type: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """Get events for actor."""
        async with self.pool.acquire() as conn:
            query = f"SELECT * FROM {self.schema}.detailed_trail WHERE actor_id = $1"
            params = [actor_id]
            
            if event_type:
                query += f" AND event_type = ${len(params) + 1}"
                params.append(event_type)
            
            query += f" ORDER BY created_at DESC LIMIT ${len(params) + 1}"
            params.append(limit)
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]
    
    async def get_high_risk_events(
        self,
        min_score: int = 70,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """Get high risk events."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.detailed_trail
                WHERE risk_score >= $1
                ORDER BY created_at DESC
                LIMIT $2
                """,
                min_score, limit,
            )
            return [dict(row) for row in rows]
    
    async def search_events(
        self,
        query_params: Dict[str, Any],
        start_date: Optional[datetime] = None,
        end_date: Optional[datetime] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """Search audit events."""
        conditions = []
        params = []
        
        if "event_type" in query_params:
            conditions.append(f"event_type = ${len(params) + 1}")
            params.append(query_params["event_type"])
        
        if "action" in query_params:
            conditions.append(f"action = ${len(params) + 1}")
            params.append(query_params["action"])
        
        if "actor_id" in query_params:
            conditions.append(f"actor_id = ${len(params) + 1}")
            params.append(query_params["actor_id"])
        
        if "resource_type" in query_params:
            conditions.append(f"resource_type = ${len(params) + 1}")
            params.append(query_params["resource_type"])
        
        if "result" in query_params:
            conditions.append(f"result = ${len(params) + 1}")
            params.append(query_params["result"])
        
        if start_date:
            conditions.append(f"created_at >= ${len(params) + 1}")
            params.append(start_date)
        
        if end_date:
            conditions.append(f"created_at <= ${len(params) + 1}")
            params.append(end_date)
        
        where_clause = " AND ".join(conditions) if conditions else "TRUE"
        
        async with self.pool.acquire() as conn:
            query = f"""
                SELECT * FROM {self.schema}.detailed_trail
                WHERE {where_clause}
                ORDER BY created_at DESC
                LIMIT ${len(params) + 1}
            """
            params.append(limit)
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]
    
    async def archive_old_events(self, retention_days: int = 365) -> int:
        """Archive old audit events."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                DELETE FROM {self.schema}.detailed_trail
                WHERE created_at < NOW() - ($1 * INTERVAL '1 day')
                AND archived = true
                """,
                retention_days,
            )
            parts = result.split()
            return int(parts[1]) if len(parts) > 1 else 0


class PostgresqlAccessReviewRepository:
    """Repository for audit.access_reviews - Access certification."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "audit"
    
    async def create_review(
        self,
        review_name: str,
        review_type: str,  # user_access, role_assignment, privilege
        reviewer_id: UUID,
        subject_id: UUID,
        subject_type: str,  # user, role, group
        review_period_start: datetime,
        review_period_end: datetime,
        due_date: datetime,
    ) -> UUID:
        """Create access review."""
        review_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.access_reviews (
                    review_id, review_name, review_type, reviewer_id,
                    subject_id, subject_type, review_period_start, review_period_end,
                    due_date, status, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'pending', NOW())
                """,
                review_id, review_name, review_type, reviewer_id,
                subject_id, subject_type, review_period_start, review_period_end, due_date,
            )
        
        return review_id
    
    async def submit_review(
        self,
        review_id: UUID,
        decision: str,  # approved, revoked, modified
        comments: Optional[str] = None,
        reviewed_items: Optional[List[Dict[str, Any]]] = None,
    ) -> bool:
        """Submit review decision."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.access_reviews
                SET decision = $2,
                    comments = $3,
                    reviewed_items = $4,
                    status = 'completed',
                    completed_at = NOW(),
                    updated_at = NOW()
                WHERE review_id = $1
                """,
                review_id, decision, comments,
                json.dumps(reviewed_items) if reviewed_items else None,
            )
            return "UPDATE 1" in result
    
    async def get_pending_reviews(self, reviewer_id: UUID) -> List[Dict[str, Any]]:
        """Get pending reviews for reviewer."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT ar.*, u.full_name as subject_name
                FROM {self.schema}.access_reviews ar
                JOIN {self.schema}.users u ON ar.subject_id = u.user_id
                WHERE ar.reviewer_id = $1
                AND ar.status = 'pending'
                AND ar.due_date > NOW()
                ORDER BY ar.due_date ASC
                """,
                reviewer_id,
            )
            return [dict(row) for row in rows]
    
    async def get_overdue_reviews(self) -> List[Dict[str, Any]]:
        """Get overdue reviews."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT ar.*, r.full_name as reviewer_name, u.full_name as subject_name
                FROM {self.schema}.access_reviews ar
                JOIN {self.schema}.users r ON ar.reviewer_id = r.user_id
                JOIN {self.schema}.users u ON ar.subject_id = u.user_id
                WHERE ar.status = 'pending'
                AND ar.due_date < NOW()
                ORDER BY ar.due_date ASC
                """
            )
            return [dict(row) for row in rows]


class PostgresqlControlTestRepository:
    """Repository for compliance.control_tests - Control testing."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "compliance"
    
    async def create_test(
        self,
        control_id: UUID,
        test_name: str,
        test_type: str,  # automated, manual, semi_automated
        test_frequency: str,  # continuous, daily, weekly, monthly, quarterly
        test_procedure: str,
        expected_result: str,
        created_by: UUID,
        automated_script: Optional[str] = None,
    ) -> UUID:
        """Create control test."""
        test_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.control_tests (
                    test_id, control_id, test_name, test_type, test_frequency,
                    test_procedure, expected_result, automated_script,
                    is_active, created_by, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, true, $9, NOW())
                """,
                test_id, control_id, test_name, test_type, test_frequency,
                test_procedure, expected_result, created_by, automated_script,
            )
        
        return test_id
    
    async def record_execution(
        self,
        test_id: UUID,
        executed_by: UUID,
        result: str,  # pass, fail, partial, error
        actual_result: str,
        findings: Optional[List[Dict[str, Any]]] = None,
        evidence_refs: Optional[List[str]] = None,
    ) -> UUID:
        """Record test execution."""
        execution_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.control_test_executions (
                    execution_id, test_id, executed_by, result, actual_result,
                    findings, evidence_refs, executed_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
                """,
                execution_id, test_id, executed_by, result, actual_result,
                json.dumps(findings) if findings else None,
                evidence_refs,
            )
            
            # Update control status
            await conn.execute(
                f"""
                UPDATE {self.schema}.controls
                SET last_tested_at = NOW(),
                    last_test_result = $2,
                    updated_at = NOW()
                WHERE control_id = (
                    SELECT control_id FROM {self.schema}.control_tests WHERE test_id = $1
                )
                """,
                test_id, result,
            )
        
        return execution_id
    
    async def get_tests_due(self) -> List[Dict[str, Any]]:
        """Get tests that are due."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT ct.*, c.control_name,
                       COALESCE(
                           (SELECT MAX(executed_at) FROM {self.schema}.control_test_executions
                            WHERE test_id = ct.test_id),
                           '1970-01-01'::timestamp
                       ) as last_executed
                FROM {self.schema}.control_tests ct
                JOIN {self.schema}.controls c ON ct.control_id = c.control_id
                WHERE ct.is_active = true
                AND (
                    CASE ct.test_frequency
                        WHEN 'continuous' THEN 
                            COALESCE((SELECT MAX(executed_at) FROM {self.schema}.control_test_executions
                                     WHERE test_id = ct.test_id), '1970-01-01'::timestamp) < NOW() - INTERVAL '1 hour'
                        WHEN 'daily' THEN 
                            COALESCE((SELECT MAX(executed_at) FROM {self.schema}.control_test_executions
                                     WHERE test_id = ct.test_id), '1970-01-01'::timestamp) < NOW() - INTERVAL '1 day'
                        WHEN 'weekly' THEN 
                            COALESCE((SELECT MAX(executed_at) FROM {self.schema}.control_test_executions
                                     WHERE test_id = ct.test_id), '1970-01-01'::timestamp) < NOW() - INTERVAL '7 days'
                        WHEN 'monthly' THEN 
                            COALESCE((SELECT MAX(executed_at) FROM {self.schema}.control_test_executions
                                     WHERE test_id = ct.test_id), '1970-01-01'::timestamp) < NOW() - INTERVAL '1 month'
                        WHEN 'quarterly' THEN 
                            COALESCE((SELECT MAX(executed_at) FROM {self.schema}.control_test_executions
                                     WHERE test_id = ct.test_id), '1970-01-01'::timestamp) < NOW() - INTERVAL '3 months'
                        ELSE false
                    END
                )
                ORDER BY c.criticality DESC, ct.test_frequency
                """
            )
            return [dict(row) for row in rows]


class PostgresqlComplianceExceptionRepository:
    """Repository for compliance.exceptions - Compliance exceptions."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "compliance"
    
    async def request_exception(
        self,
        control_id: UUID,
        exception_type: str,  # temporary, permanent
        reason: str,
        risk_assessment: str,
        mitigation_plan: str,
        requested_by: UUID,
        valid_from: datetime,
        valid_until: Optional[datetime] = None,
    ) -> UUID:
        """Request compliance exception."""
        exception_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.exceptions (
                    exception_id, control_id, exception_type, reason,
                    risk_assessment, mitigation_plan, requested_by,
                    valid_from, valid_until, status, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'pending', NOW())
                """,
                exception_id, control_id, exception_type, reason,
                risk_assessment, mitigation_plan, requested_by,
                valid_from, valid_until,
            )
        
        return exception_id
    
    async def approve_exception(
        self,
        exception_id: UUID,
        approved_by: UUID,
        approval_conditions: Optional[str] = None,
    ) -> bool:
        """Approve exception request."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.exceptions
                SET status = 'approved',
                    approved_by = $2,
                    approved_at = NOW(),
                    approval_conditions = $3,
                    updated_at = NOW()
                WHERE exception_id = $1
                """,
                exception_id, approved_by, approval_conditions,
            )
            return "UPDATE 1" in result
    
    async def reject_exception(
        self,
        exception_id: UUID,
        rejected_by: UUID,
        rejection_reason: str,
    ) -> bool:
        """Reject exception request."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.exceptions
                SET status = 'rejected',
                    rejected_by = $2,
                    rejected_at = NOW(),
                    rejection_reason = $3,
                    updated_at = NOW()
                WHERE exception_id = $1
                """,
                exception_id, rejected_by, rejection_reason,
            )
            return "UPDATE 1" in result
    
    async def revoke_exception(
        self,
        exception_id: UUID,
        revoked_by: UUID,
        revocation_reason: str,
    ) -> bool:
        """Revoke approved exception."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.exceptions
                SET status = 'revoked',
                    revoked_by = $2,
                    revoked_at = NOW(),
                    revocation_reason = $3,
                    updated_at = NOW()
                WHERE exception_id = $1
                """,
                exception_id, revoked_by, revocation_reason,
            )
            return "UPDATE 1" in result
    
    async def get_active_exceptions(self) -> List[Dict[str, Any]]:
        """Get active exceptions."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT e.*, c.control_name, c.control_reference,
                       rb.full_name as requested_by_name
                FROM {self.schema}.exceptions e
                JOIN {self.schema}.controls c ON e.control_id = c.control_id
                JOIN {self.schema}.users rb ON e.requested_by = rb.user_id
                WHERE e.status = 'approved'
                AND (e.valid_until IS NULL OR e.valid_until > NOW())
                ORDER BY e.valid_from
                """
            )
            return [dict(row) for row in rows]
    
    async def get_expiring_exceptions(
        self,
        days: int = 30,
    ) -> List[Dict[str, Any]]:
        """Get exceptions expiring soon."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT e.*, c.control_name
                FROM {self.schema}.exceptions e
                JOIN {self.schema}.controls c ON e.control_id = c.control_id
                WHERE e.status = 'approved'
                AND e.valid_until IS NOT NULL
                AND e.valid_until <= NOW() + ($1 * INTERVAL '1 day')
                AND e.valid_until > NOW()
                ORDER BY e.valid_until ASC
                """,
                days,
            )
            return [dict(row) for row in rows]


class PostgresqlRemediationTrackingRepository:
    """Repository for compliance.remediation_tracking - Issue remediation."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "compliance"
    
    async def create_remediation(
        self,
        issue_id: UUID,
        issue_type: str,  # finding, violation, gap
        issue_description: str,
        severity: str,  # critical, high, medium, low
        remediation_plan: str,
        assigned_to: UUID,
        due_date: datetime,
        created_by: UUID,
    ) -> UUID:
        """Create remediation tracking."""
        remediation_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.remediation_tracking (
                    remediation_id, issue_id, issue_type, issue_description,
                    severity, remediation_plan, assigned_to, due_date,
                    status, created_by, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'open', $9, NOW())
                """,
                remediation_id, issue_id, issue_type, issue_description,
                severity, remediation_plan, assigned_to, due_date, created_by,
            )
        
        return remediation_id
    
    async def update_progress(
        self,
        remediation_id: UUID,
        progress_percent: int,
        status_notes: Optional[str] = None,
    ) -> bool:
        """Update remediation progress."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.remediation_tracking
                SET progress_percent = $2,
                    status_notes = COALESCE($3, status_notes),
                    updated_at = NOW()
                WHERE remediation_id = $1
                """,
                remediation_id, progress_percent, status_notes,
            )
            return "UPDATE 1" in result
    
    async def complete_remediation(
        self,
        remediation_id: UUID,
        completed_by: UUID,
        completion_notes: str,
        evidence_refs: Optional[List[str]] = None,
    ) -> bool:
        """Mark remediation as complete."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.remediation_tracking
                SET status = 'completed',
                    completed_by = $2,
                    completed_at = NOW(),
                    completion_notes = $3,
                    evidence_refs = $4,
                    progress_percent = 100,
                    updated_at = NOW()
                WHERE remediation_id = $1
                """,
                remediation_id, completed_by, completion_notes, evidence_refs,
            )
            return "UPDATE 1" in result
    
    async def get_overdue_remediations(self) -> List[Dict[str, Any]]:
        """Get overdue remediations."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT rt.*, a.full_name as assigned_to_name
                FROM {self.schema}.remediation_tracking rt
                JOIN {self.schema}.users a ON rt.assigned_to = a.user_id
                WHERE rt.status IN ('open', 'in_progress')
                AND rt.due_date < NOW()
                ORDER BY rt.severity, rt.due_date ASC
                """
            )
            return [dict(row) for row in rows]
    
    async def get_remediation_summary(self) -> Dict[str, Any]:
        """Get remediation summary."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT 
                    COUNT(*) as total,
                    COUNT(*) FILTER (WHERE status = 'open') as open_count,
                    COUNT(*) FILTER (WHERE status = 'in_progress') as in_progress,
                    COUNT(*) FILTER (WHERE status = 'completed') as completed,
                    COUNT(*) FILTER (WHERE status IN ('open', 'in_progress') AND due_date < NOW()) as overdue,
                    COUNT(*) FILTER (WHERE severity = 'critical' AND status IN ('open', 'in_progress')) as critical_open
                FROM {self.schema}.remediation_tracking
                """
            )
            
            return {
                "total": row["total"] or 0,
                "open": row["open_count"] or 0,
                "in_progress": row["in_progress"] or 0,
                "completed": row["completed"] or 0,
                "overdue": row["overdue"] or 0,
                "critical_open": row["critical_open"] or 0,
            }


__all__ = [
    "PostgresqlDetailedAuditTrailRepository",
    "PostgresqlAccessReviewRepository",
    "PostgresqlControlTestRepository",
    "PostgresqlComplianceExceptionRepository",
    "PostgresqlRemediationTrackingRepository",
]
