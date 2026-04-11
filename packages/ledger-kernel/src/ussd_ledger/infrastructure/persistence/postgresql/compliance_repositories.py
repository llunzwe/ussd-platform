"""PostgreSQL compliance repositories - Regulatory & Audit Management.

Implements repositories for:
- gdpr.* (consent, data_requests, processing_activities)
- sox.* (controls, tests, evidence, exceptions)
- audit.* (logs, findings, remediation)
- pci.* (controls, scans, compliance)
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
# GDPR Repositories
# =============================================================================

class PostgresqlGdprConsentRepository:
    """Repository for gdpr.consent_records - User consent management."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "gdpr"
    
    async def record_consent(
        self,
        user_id: UUID,
        consent_type: str,  # marketing, analytics, third_party_sharing
        consent_granted: bool,
        consent_version: str,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
        metadata: Optional[Dict] = None,
    ) -> UUID:
        """Record user consent."""
        consent_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.consent_records (
                    consent_id, user_id, consent_type, consent_granted,
                    consent_version, ip_address, user_agent, metadata, recorded_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())
                """,
                consent_id, user_id, consent_type, consent_granted,
                consent_version, ip_address, user_agent,
                json.dumps(metadata) if metadata else None,
            )
        
        return consent_id
    
    async def get_user_consent(
        self,
        user_id: UUID,
        consent_type: str,
    ) -> Optional[Dict[str, Any]]:
        """Get latest consent record for user."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.consent_records
                WHERE user_id = $1 AND consent_type = $2
                ORDER BY recorded_at DESC
                LIMIT 1
                """,
                user_id, consent_type,
            )
            return dict(row) if row else None
    
    async def has_consent(self, user_id: UUID, consent_type: str) -> bool:
        """Check if user has granted consent."""
        record = await self.get_user_consent(user_id, consent_type)
        return record.get("consent_granted", False) if record else False
    
    async def withdraw_consent(
        self,
        user_id: UUID,
        consent_type: str,
        reason: Optional[str] = None,
    ) -> bool:
        """Withdraw user consent."""
        await self.record_consent(
            user_id=user_id,
            consent_type=consent_type,
            consent_granted=False,
            consent_version="withdrawal",
            metadata={"withdrawal_reason": reason},
        )
        return True
    
    async def get_consent_history(
        self,
        user_id: UUID,
        consent_type: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Get consent history for user."""
        async with self.pool.acquire() as conn:
            query = f"""
                SELECT * FROM {self.schema}.consent_records
                WHERE user_id = $1
            """
            params = [user_id]
            
            if consent_type:
                query += f" AND consent_type = ${len(params) + 1}"
                params.append(consent_type)
            
            query += " ORDER BY recorded_at DESC"
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]


class PostgresqlGdprDataRequestRepository:
    """Repository for gdpr.data_requests - GDPR data subject requests."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "gdpr"
    
    async def create_request(
        self,
        user_id: UUID,
        request_type: str,  # access, deletion, portability, rectification
        description: Optional[str] = None,
        verification_method: Optional[str] = None,
    ) -> UUID:
        """Create GDPR data subject request."""
        request_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.data_requests (
                    request_id, user_id, request_type, description,
                    status, verification_method, created_at
                ) VALUES ($1, $2, $3, $4, 'pending', $5, NOW())
                """,
                request_id, user_id, request_type, description, verification_method,
            )
        
        logger.info(f"Created GDPR {request_type} request: {request_id}")
        return request_id
    
    async def get_request(self, request_id: UUID) -> Optional[Dict[str, Any]]:
        """Get data request by ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.data_requests WHERE request_id = $1",
                request_id,
            )
            return dict(row) if row else None
    
    async def update_status(
        self,
        request_id: UUID,
        status: str,  # pending, in_progress, completed, rejected
        processed_by: Optional[UUID] = None,
        notes: Optional[str] = None,
    ) -> bool:
        """Update request status."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.data_requests
                SET status = $2, processed_by = $3, processing_notes = $4,
                    processed_at = CASE WHEN $2 IN ('completed', 'rejected') THEN NOW() ELSE processed_at END,
                    updated_at = NOW()
                WHERE request_id = $1
                """,
                request_id, status, processed_by, notes,
            )
            return "UPDATE 1" in result
    
    async def list_requests(
        self,
        user_id: Optional[UUID] = None,
        status: Optional[str] = None,
        request_type: Optional[str] = None,
        pagination: Optional[Pagination] = None,
    ) -> PaginatedResult:
        """List data requests."""
        async with self.pool.acquire() as conn:
            where_clause = "WHERE 1=1"
            params = []
            
            if user_id:
                where_clause += f" AND user_id = ${len(params) + 1}"
                params.append(user_id)
            
            if status:
                where_clause += f" AND status = ${len(params) + 1}"
                params.append(status)
            
            if request_type:
                where_clause += f" AND request_type = ${len(params) + 1}"
                params.append(request_type)
            
            count = await conn.fetchval(
                f"SELECT COUNT(*) FROM {self.schema}.data_requests {where_clause}",
                *params,
            )
            
            limit = pagination.limit if pagination else 50
            offset = pagination.offset if pagination else 0
            
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.data_requests
                {where_clause}
                ORDER BY created_at DESC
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
    
    async def get_pending_count(self) -> int:
        """Get count of pending requests."""
        async with self.pool.acquire() as conn:
            return await conn.fetchval(
                f"""
                SELECT COUNT(*) FROM {self.schema}.data_requests
                WHERE status IN ('pending', 'in_progress')
                """
            ) or 0
    
    async def get_overdue_requests(self, days: int = 30) -> List[Dict[str, Any]]:
        """Get requests exceeding GDPR deadline (30 days)."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.data_requests
                WHERE status NOT IN ('completed', 'rejected')
                AND created_at < NOW() - ($1 * INTERVAL '1 day')
                ORDER BY created_at ASC
                """,
                days,
            )
            return [dict(row) for row in rows]


class PostgresqlGdprProcessingActivityRepository:
    """Repository for gdpr.processing_activities - Data processing records."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "gdpr"
    
    async def register_activity(
        self,
        activity_name: str,
        purpose: str,
        legal_basis: str,  # consent, contract, legal_obligation, vital_interests, public_task, legitimate_interests
        data_categories: List[str],
        data_subjects: List[str],
        retention_period: str,
        security_measures: Optional[List[str]] = None,
        dpo_contact: Optional[str] = None,
    ) -> UUID:
        """Register data processing activity (Article 30)."""
        activity_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.processing_activities (
                    activity_id, activity_name, purpose, legal_basis,
                    data_categories, data_subjects, retention_period,
                    security_measures, dpo_contact, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NOW())
                """,
                activity_id, activity_name, purpose, legal_basis,
                data_categories, data_subjects, retention_period,
                security_measures, dpo_contact,
            )
        
        return activity_id
    
    async def get_activity(self, activity_id: UUID) -> Optional[Dict[str, Any]]:
        """Get processing activity by ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.processing_activities WHERE activity_id = $1",
                activity_id,
            )
            return dict(row) if row else None
    
    async def list_activities(
        self,
        legal_basis: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """List processing activities."""
        async with self.pool.acquire() as conn:
            query = f"SELECT * FROM {self.schema}.processing_activities WHERE is_active = true"
            params = []
            
            if legal_basis:
                query += f" AND legal_basis = ${len(params) + 1}"
                params.append(legal_basis)
            
            query += " ORDER BY created_at DESC"
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]
    
    async def update_activity(
        self,
        activity_id: UUID,
        **kwargs,
    ) -> bool:
        """Update processing activity."""
        allowed_fields = [
            "activity_name", "purpose", "legal_basis", "data_categories",
            "data_subjects", "retention_period", "security_measures",
            "dpo_contact", "is_active"
        ]
        
        updates = []
        params = [activity_id]
        
        for key, value in kwargs.items():
            if key in allowed_fields and value is not None:
                updates.append(f"{key} = ${len(params) + 1}")
                params.append(value)
        
        if not updates:
            return False
        
        updates.append("updated_at = NOW()")
        
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.processing_activities
                SET {', '.join(updates)}
                WHERE activity_id = $1
                """,
                *params,
            )
            return "UPDATE 1" in result


# =============================================================================
# SOX Compliance Repositories
# =============================================================================

class PostgresqlSoxControlRepository:
    """Repository for sox.controls - SOX internal controls."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "sox"
    
    async def create_control(
        self,
        control_id: str,
        control_name: str,
        control_description: str,
        control_type: str,  # preventive, detective, corrective
        risk_category: str,
        process_owner: UUID,
        frequency: str,  # daily, weekly, monthly, quarterly, annual
        automation_status: str = "manual",  # manual, semi_automated, automated
    ) -> UUID:
        """Create SOX control."""
        internal_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.controls (
                    internal_id, control_id, control_name, control_description,
                    control_type, risk_category, process_owner, frequency,
                    automation_status, is_active, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, true, NOW())
                """,
                internal_id, control_id, control_name, control_description,
                control_type, risk_category, process_owner, frequency,
                automation_status,
            )
        
        return internal_id
    
    async def get_control(self, internal_id: UUID) -> Optional[Dict[str, Any]]:
        """Get control by internal ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.controls WHERE internal_id = $1",
                internal_id,
            )
            return dict(row) if row else None
    
    async def get_control_by_external_id(self, control_id: str) -> Optional[Dict[str, Any]]:
        """Get control by external control ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.controls WHERE control_id = $1 AND is_active = true",
                control_id,
            )
            return dict(row) if row else None
    
    async def list_controls(
        self,
        risk_category: Optional[str] = None,
        control_type: Optional[str] = None,
        is_active: bool = True,
    ) -> List[Dict[str, Any]]:
        """List SOX controls."""
        async with self.pool.acquire() as conn:
            query = f"SELECT * FROM {self.schema}.controls WHERE is_active = $1"
            params = [is_active]
            
            if risk_category:
                query += f" AND risk_category = ${len(params) + 1}"
                params.append(risk_category)
            
            if control_type:
                query += f" AND control_type = ${len(params) + 1}"
                params.append(control_type)
            
            query += " ORDER BY control_id"
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]
    
    async def update_control(
        self,
        internal_id: UUID,
        **kwargs,
    ) -> bool:
        """Update SOX control."""
        allowed_fields = [
            "control_name", "control_description", "control_type",
            "risk_category", "process_owner", "frequency",
            "automation_status", "is_active"
        ]
        
        updates = []
        params = [internal_id]
        
        for key, value in kwargs.items():
            if key in allowed_fields and value is not None:
                updates.append(f"{key} = ${len(params) + 1}")
                params.append(value)
        
        if not updates:
            return False
        
        updates.append("updated_at = NOW()")
        
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.controls
                SET {', '.join(updates)}
                WHERE internal_id = $1
                """,
                *params,
            )
            return "UPDATE 1" in result


class PostgresqlSoxTestRepository:
    """Repository for sox.control_tests - SOX control testing."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "sox"
    
    async def create_test(
        self,
        control_id: UUID,
        test_period: str,  # YYYY-Q1, YYYY-Q2, etc.
        test_description: str,
        tester: UUID,
        sample_size: int,
    ) -> UUID:
        """Create control test."""
        test_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.control_tests (
                    test_id, control_id, test_period, test_description,
                    tester, sample_size, status, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, 'planned', NOW())
                """,
                test_id, control_id, test_period, test_description,
                tester, sample_size,
            )
        
        return test_id
    
    async def record_result(
        self,
        test_id: UUID,
        result: str,  # passed, failed, exception
        deficiencies_found: Optional[str] = None,
        remediation_plan: Optional[str] = None,
    ) -> bool:
        """Record test result."""
        async with self.pool.acquire() as conn:
            result_db = await conn.execute(
                f"""
                UPDATE {self.schema}.control_tests
                SET result = $2, deficiencies_found = $3, remediation_plan = $4,
                    tested_at = NOW(), status = 'completed'
                WHERE test_id = $1
                """,
                test_id, result, deficiencies_found, remediation_plan,
            )
            return "UPDATE 1" in result_db
    
    async def get_test(self, test_id: UUID) -> Optional[Dict[str, Any]]:
        """Get test by ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.control_tests WHERE test_id = $1",
                test_id,
            )
            return dict(row) if row else None
    
    async def list_tests(
        self,
        control_id: Optional[UUID] = None,
        test_period: Optional[str] = None,
        status: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """List control tests."""
        async with self.pool.acquire() as conn:
            query = f"SELECT * FROM {self.schema}.control_tests WHERE 1=1"
            params = []
            
            if control_id:
                query += f" AND control_id = ${len(params) + 1}"
                params.append(control_id)
            
            if test_period:
                query += f" AND test_period = ${len(params) + 1}"
                params.append(test_period)
            
            if status:
                query += f" AND status = ${len(params) + 1}"
                params.append(status)
            
            query += " ORDER BY created_at DESC"
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]
    
    async def get_test_summary(self, test_period: str) -> Dict[str, Any]:
        """Get testing summary for period."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT 
                    COUNT(*) as total_tests,
                    COUNT(*) FILTER (WHERE result = 'passed') as passed,
                    COUNT(*) FILTER (WHERE result = 'failed') as failed,
                    COUNT(*) FILTER (WHERE result = 'exception') as exceptions,
                    COUNT(*) FILTER (WHERE status = 'planned') as pending
                FROM {self.schema}.control_tests
                WHERE test_period = $1
                """,
                test_period,
            )
            return dict(row) if row else {}


class PostgresqlSoxEvidenceRepository:
    """Repository for sox.evidence - SOX audit evidence."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "sox"
    
    async def store_evidence(
        self,
        test_id: UUID,
        evidence_type: str,
        evidence_description: str,
        file_path: Optional[str] = None,
        file_hash: Optional[str] = None,
        metadata: Optional[Dict] = None,
    ) -> UUID:
        """Store SOX evidence."""
        evidence_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.evidence (
                    evidence_id, test_id, evidence_type, evidence_description,
                    file_path, file_hash, metadata, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
                """,
                evidence_id, test_id, evidence_type, evidence_description,
                file_path, file_hash, json.dumps(metadata) if metadata else None,
            )
        
        return evidence_id
    
    async def get_evidence(self, evidence_id: UUID) -> Optional[Dict[str, Any]]:
        """Get evidence by ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.evidence WHERE evidence_id = $1",
                evidence_id,
            )
            return dict(row) if row else None
    
    async def list_evidence_by_test(self, test_id: UUID) -> List[Dict[str, Any]]:
        """List evidence for test."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.evidence
                WHERE test_id = $1
                ORDER BY created_at DESC
                """,
                test_id,
            )
            return [dict(row) for row in rows]
    
    async def verify_integrity(self, evidence_id: UUID, computed_hash: str) -> bool:
        """Verify evidence file integrity."""
        evidence = await self.get_evidence(evidence_id)
        if not evidence or not evidence.get("file_hash"):
            return False
        return evidence["file_hash"] == computed_hash


# =============================================================================
# Audit Repositories
# =============================================================================

class PostgresqlAuditLogRepository:
    """Repository for audit.audit_log - General audit trail."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "audit"
    
    async def log_event(
        self,
        entity_type: str,
        entity_id: str,
        action: str,  # CREATE, UPDATE, DELETE, VIEW, etc.
        old_values: Optional[Dict] = None,
        new_values: Optional[Dict] = None,
        changed_by: Optional[UUID] = None,
        changed_by_type: Optional[str] = None,  # user, system, api
        session_id: Optional[str] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
        reason: Optional[str] = None,
    ) -> UUID:
        """Log audit event."""
        log_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.audit_log (
                    log_id, entity_type, entity_id, action,
                    old_values, new_values, changed_by, changed_by_type,
                    session_id, ip_address, user_agent, reason, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, NOW())
                """,
                log_id, entity_type, entity_id, action,
                json.dumps(old_values) if old_values else None,
                json.dumps(new_values) if new_values else None,
                changed_by, changed_by_type, session_id,
                ip_address, user_agent, reason,
            )
        
        return log_id
    
    async def get_audit_trail(
        self,
        entity_type: str,
        entity_id: str,
    ) -> List[Dict[str, Any]]:
        """Get complete audit trail for entity."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.audit_log
                WHERE entity_type = $1 AND entity_id = $2
                ORDER BY created_at ASC
                """,
                entity_type, entity_id,
            )
            return [dict(row) for row in rows]
    
    async def search_audit_log(
        self,
        entity_type: Optional[str] = None,
        action: Optional[str] = None,
        changed_by: Optional[UUID] = None,
        start_date: Optional[datetime] = None,
        end_date: Optional[datetime] = None,
        pagination: Optional[Pagination] = None,
    ) -> PaginatedResult:
        """Search audit log."""
        async with self.pool.acquire() as conn:
            where_clause = "WHERE 1=1"
            params = []
            
            if entity_type:
                where_clause += f" AND entity_type = ${len(params) + 1}"
                params.append(entity_type)
            
            if action:
                where_clause += f" AND action = ${len(params) + 1}"
                params.append(action)
            
            if changed_by:
                where_clause += f" AND changed_by = ${len(params) + 1}"
                params.append(changed_by)
            
            if start_date:
                where_clause += f" AND created_at >= ${len(params) + 1}"
                params.append(start_date)
            
            if end_date:
                where_clause += f" AND created_at <= ${len(params) + 1}"
                params.append(end_date)
            
            count = await conn.fetchval(
                f"SELECT COUNT(*) FROM {self.schema}.audit_log {where_clause}",
                *params,
            )
            
            limit = pagination.limit if pagination else 50
            offset = pagination.offset if pagination else 0
            
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.audit_log
                {where_clause}
                ORDER BY created_at DESC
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
    
    async def get_user_activity(
        self,
        user_id: UUID,
        start_date: Optional[datetime] = None,
        end_date: Optional[datetime] = None,
    ) -> List[Dict[str, Any]]:
        """Get activity summary for user."""
        async with self.pool.acquire() as conn:
            query = f"""
                SELECT * FROM {self.schema}.audit_log
                WHERE changed_by = $1
            """
            params = [user_id]
            
            if start_date:
                query += f" AND created_at >= ${len(params) + 1}"
                params.append(start_date)
            
            if end_date:
                query += f" AND created_at <= ${len(params) + 1}"
                params.append(end_date)
            
            query += " ORDER BY created_at DESC LIMIT 1000"
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]


class PostgresqlAuditFindingRepository:
    """Repository for audit.findings - Audit findings and remediation."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "audit"
    
    async def create_finding(
        self,
        audit_id: UUID,
        finding_type: str,  # control_deficiency, significant_deficiency, material_weakness
        severity: str,  # low, medium, high, critical
        title: str,
        description: str,
        reported_by: UUID,
        recommendation: Optional[str] = None,
    ) -> UUID:
        """Create audit finding."""
        finding_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.findings (
                    finding_id, audit_id, finding_type, severity,
                    title, description, recommendation, status,
                    reported_by, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, 'open', $8, NOW())
                """,
                finding_id, audit_id, finding_type, severity,
                title, description, recommendation, reported_by,
            )
        
        logger.warning(f"Created audit finding: {finding_id} - {severity}")
        return finding_id
    
    async def get_finding(self, finding_id: UUID) -> Optional[Dict[str, Any]]:
        """Get finding by ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.findings WHERE finding_id = $1",
                finding_id,
            )
            return dict(row) if row else None
    
    async def update_status(
        self,
        finding_id: UUID,
        status: str,  # open, in_progress, remediated, accepted, closed
        remediation_plan: Optional[str] = None,
        assigned_to: Optional[UUID] = None,
        target_date: Optional[datetime] = None,
    ) -> bool:
        """Update finding status."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.findings
                SET status = $2, remediation_plan = $3, assigned_to = $4,
                    target_date = $5, updated_at = NOW()
                WHERE finding_id = $1
                """,
                finding_id, status, remediation_plan, assigned_to, target_date,
            )
            return "UPDATE 1" in result
    
    async def close_finding(
        self,
        finding_id: UUID,
        resolution_notes: str,
        closed_by: UUID,
    ) -> bool:
        """Close finding."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.findings
                SET status = 'closed', resolution_notes = $2,
                    closed_by = $3, closed_at = NOW(), updated_at = NOW()
                WHERE finding_id = $1
                """,
                finding_id, resolution_notes, closed_by,
            )
            return "UPDATE 1" in result
    
    async def list_findings(
        self,
        audit_id: Optional[UUID] = None,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        assigned_to: Optional[UUID] = None,
    ) -> List[Dict[str, Any]]:
        """List audit findings."""
        async with self.pool.acquire() as conn:
            query = f"SELECT * FROM {self.schema}.findings WHERE 1=1"
            params = []
            
            if audit_id:
                query += f" AND audit_id = ${len(params) + 1}"
                params.append(audit_id)
            
            if status:
                query += f" AND status = ${len(params) + 1}"
                params.append(status)
            
            if severity:
                query += f" AND severity = ${len(params) + 1}"
                params.append(severity)
            
            if assigned_to:
                query += f" AND assigned_to = ${len(params) + 1}"
                params.append(assigned_to)
            
            query += " ORDER BY created_at DESC"
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]
    
    async def get_overdue_findings(self) -> List[Dict[str, Any]]:
        """Get findings past target date."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.findings
                WHERE status NOT IN ('closed', 'accepted')
                AND target_date < NOW()
                ORDER BY target_date ASC
                """
            )
            return [dict(row) for row in rows]
    
    async def get_finding_stats(self) -> Dict[str, Any]:
        """Get finding statistics."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT 
                    COUNT(*) as total,
                    COUNT(*) FILTER (WHERE status = 'open') as open_count,
                    COUNT(*) FILTER (WHERE status = 'closed') as closed_count,
                    COUNT(*) FILTER (WHERE severity = 'critical') as critical_count,
                    COUNT(*) FILTER (WHERE severity = 'high') as high_count
                FROM {self.schema}.findings
                """
            )
            return dict(row) if row else {}


# =============================================================================
# PCI DSS Repositories
# =============================================================================

class PostgresqlPciControlRepository:
    """Repository for pci.controls - PCI DSS controls."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "pci"
    
    async def create_control(
        self,
        requirement_id: str,  # 1.1, 2.1, etc.
        control_name: str,
        control_description: str,
        control_objective: str,
        implementation_guide: Optional[str] = None,
        testing_procedure: Optional[str] = None,
    ) -> UUID:
        """Create PCI control."""
        control_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.controls (
                    control_id, requirement_id, control_name, control_description,
                    control_objective, implementation_guide, testing_procedure,
                    is_active, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, true, NOW())
                """,
                control_id, requirement_id, control_name, control_description,
                control_objective, implementation_guide, testing_procedure,
            )
        
        return control_id
    
    async def get_control(self, control_id: UUID) -> Optional[Dict[str, Any]]:
        """Get control by ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.controls WHERE control_id = $1",
                control_id,
            )
            return dict(row) if row else None
    
    async def list_controls(
        self,
        requirement_id: Optional[str] = None,
        is_active: bool = True,
    ) -> List[Dict[str, Any]]:
        """List PCI controls."""
        async with self.pool.acquire() as conn:
            query = f"SELECT * FROM {self.schema}.controls WHERE is_active = $1"
            params = [is_active]
            
            if requirement_id:
                query += f" AND requirement_id = ${len(params) + 1}"
                params.append(requirement_id)
            
            query += " ORDER BY requirement_id"
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]


class PostgresqlPciScanRepository:
    """Repository for pci.vulnerability_scans - PCI ASV scans."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "pci"
    
    async def record_scan(
        self,
        scan_type: str,  # internal, external, asv
        target_scope: str,
        scan_date: datetime,
        scan_tool: str,
        findings_count: int,
        critical_count: int,
        high_count: int,
        medium_count: int,
        low_count: int,
        report_path: Optional[str] = None,
        scanned_by: Optional[UUID] = None,
    ) -> UUID:
        """Record vulnerability scan."""
        scan_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.vulnerability_scans (
                    scan_id, scan_type, target_scope, scan_date, scan_tool,
                    findings_count, critical_count, high_count, medium_count, low_count,
                    report_path, scanned_by, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, NOW())
                """,
                scan_id, scan_type, target_scope, scan_date, scan_tool,
                findings_count, critical_count, high_count, medium_count, low_count,
                report_path, scanned_by,
            )
        
        return scan_id
    
    async def get_scan(self, scan_id: UUID) -> Optional[Dict[str, Any]]:
        """Get scan by ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.vulnerability_scans WHERE scan_id = $1",
                scan_id,
            )
            return dict(row) if row else None
    
    async def list_scans(
        self,
        scan_type: Optional[str] = None,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        """List vulnerability scans."""
        async with self.pool.acquire() as conn:
            query = f"SELECT * FROM {self.schema}.vulnerability_scans WHERE 1=1"
            params = []
            
            if scan_type:
                query += f" AND scan_type = ${len(params) + 1}"
                params.append(scan_type)
            
            query += " ORDER BY scan_date DESC LIMIT $" + str(len(params) + 1)
            params.append(limit)
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]
    
    async def get_compliance_status(self) -> Dict[str, Any]:
        """Get PCI compliance status summary."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT 
                    COUNT(*) as total_scans_90d,
                    SUM(critical_count) as total_critical,
                    SUM(high_count) as total_high
                FROM {self.schema}.vulnerability_scans
                WHERE scan_date >= NOW() - INTERVAL '90 days'
                """
            )
            
            if not row:
                return {}
            
            return {
                "total_scans_90d": row["total_scans_90d"] or 0,
                "total_critical": row["total_critical"] or 0,
                "total_high": row["total_high"] or 0,
                "compliant": (row["total_critical"] or 0) == 0 and (row["total_high"] or 0) == 0,
            }


__all__ = [
    # GDPR
    "PostgresqlGdprConsentRepository",
    "PostgresqlGdprDataRequestRepository",
    "PostgresqlGdprProcessingActivityRepository",
    # SOX
    "PostgresqlSoxControlRepository",
    "PostgresqlSoxTestRepository",
    "PostgresqlSoxEvidenceRepository",
    # Audit
    "PostgresqlAuditLogRepository",
    "PostgresqlAuditFindingRepository",
    # PCI
    "PostgresqlPciControlRepository",
    "PostgresqlPciScanRepository",
]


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
