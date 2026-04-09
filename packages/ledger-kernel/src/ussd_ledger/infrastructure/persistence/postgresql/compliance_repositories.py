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
