"""PostgreSQL infrastructure repositories.

Implements infrastructure and operational tables:
- consistency_checks, integrity_violations
- digital_signatures, document_registry, document_versions
- archive_manifest, rejection_log, rls_violation_log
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


class PostgresqlConsistencyCheckRepository:
    """Repository for consistency_checks - Data integrity checks."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def create_check(
        self,
        check_name: str,
        check_type: str,  # balance, referential, temporal
        target_table: str,
        check_query: str,
        schedule: str,  # cron expression
    ) -> UUID:
        """Create consistency check definition."""
        check_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.consistency_checks (
                    check_id, check_name, check_type, target_table,
                    check_query, schedule, is_active, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, true, NOW())
                """,
                check_id, check_name, check_type, target_table,
                check_query, schedule,
            )
        
        return check_id
    
    async def record_execution(
        self,
        check_id: UUID,
        started_at: datetime,
        completed_at: datetime,
        records_checked: int,
        violations_found: int,
        status: str,  # passed, failed, error
        details: Optional[Dict] = None,
    ) -> UUID:
        """Record check execution."""
        execution_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.consistency_check_executions (
                    execution_id, check_id, started_at, completed_at,
                    records_checked, violations_found, status, details
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                """,
                execution_id, check_id, started_at, completed_at,
                records_checked, violations_found, status,
                json.dumps(details) if details else None,
            )
        
        return execution_id
    
    async def get_active_checks(self) -> List[Dict[str, Any]]:
        """Get active consistency checks."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.consistency_checks
                WHERE is_active = true
                ORDER BY check_name
                """
            )
            return [dict(row) for row in rows]
    
    async def get_check_history(
        self,
        check_id: UUID,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        """Get check execution history."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.consistency_check_executions
                WHERE check_id = $1
                ORDER BY started_at DESC
                LIMIT $2
                """,
                check_id, limit,
            )
            return [dict(row) for row in rows]


class PostgresqlIntegrityViolationRepository:
    """Repository for integrity_violations - Data integrity issues."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def record_violation(
        self,
        violation_type: str,  # balance_mismatch, orphaned_record, constraint_violation
        table_name: str,
        record_id: str,
        expected_value: Optional[str] = None,
        actual_value: Optional[str] = None,
        severity: str = "medium",  # low, medium, high, critical
        details: Optional[Dict] = None,
    ) -> UUID:
        """Record integrity violation."""
        violation_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.integrity_violations (
                    violation_id, violation_type, table_name, record_id,
                    expected_value, actual_value, severity, details,
                    status, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'open', NOW())
                """,
                violation_id, violation_type, table_name, record_id,
                expected_value, actual_value, severity,
                json.dumps(details) if details else None,
            )
        
        if severity in ("high", "critical"):
            logger.error(
                f"Integrity violation: {violation_type} in {table_name} "
                f"(severity: {severity})"
            )
        
        return violation_id
    
    async def get_violation(self, violation_id: UUID) -> Optional[Dict[str, Any]]:
        """Get violation by ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.integrity_violations WHERE violation_id = $1",
                violation_id,
            )
            return dict(row) if row else None
    
    async def resolve_violation(
        self,
        violation_id: UUID,
        resolution: str,
        resolved_by: UUID,
        correction_action: Optional[str] = None,
    ) -> bool:
        """Mark violation as resolved."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.integrity_violations
                SET status = 'resolved', resolution = $2, resolved_by = $3,
                    correction_action = $4, resolved_at = NOW(), updated_at = NOW()
                WHERE violation_id = $1
                """,
                violation_id, resolution, resolved_by, correction_action,
            )
            return "UPDATE 1" in result
    
    async def get_open_violations(
        self,
        severity: Optional[str] = None,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        """Get open violations."""
        async with self.pool.acquire() as conn:
            query = f"SELECT * FROM {self.schema}.integrity_violations WHERE status = 'open'"
            params = []
            
            if severity:
                query += f" AND severity = ${len(params) + 1}"
                params.append(severity)
            
            query += " ORDER BY created_at DESC LIMIT $" + str(len(params) + 1)
            params.append(limit)
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]
    
    async def get_violation_summary(self) -> Dict[str, Any]:
        """Get violation summary."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT 
                    COUNT(*) as total,
                    COUNT(*) FILTER (WHERE status = 'open') as open_count,
                    COUNT(*) FILTER (WHERE severity = 'critical') as critical_count,
                    COUNT(*) FILTER (WHERE severity = 'high') as high_count,
                    COUNT(*) FILTER (WHERE created_at >= NOW() - INTERVAL '24 hours') as last_24h
                FROM {self.schema}.integrity_violations
                """
            )
            return dict(row) if row else {}


class PostgresqlDigitalSignatureRepository:
    """Repository for digital_signatures - Document signing."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def create_signature(
        self,
        document_id: UUID,
        signer_id: UUID,
        signature_type: str,  # approval, authorization, witness
        signature_data: str,
        certificate_id: Optional[str] = None,
        ip_address: Optional[str] = None,
    ) -> UUID:
        """Create digital signature record."""
        signature_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.digital_signatures (
                    signature_id, document_id, signer_id, signature_type,
                    signature_data, certificate_id, ip_address, signed_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
                """,
                signature_id, document_id, signer_id, signature_type,
                signature_data, certificate_id, ip_address,
            )
        
        return signature_id
    
    async def verify_signature(self, signature_id: UUID) -> Optional[Dict[str, Any]]:
        """Get signature for verification."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT ds.*, d.document_hash, d.document_type
                FROM {self.schema}.digital_signatures ds
                JOIN {self.schema}.document_registry d ON ds.document_id = d.document_id
                WHERE ds.signature_id = $1
                """,
                signature_id,
            )
            return dict(row) if row else None
    
    async def get_document_signatures(self, document_id: UUID) -> List[Dict[str, Any]]:
        """Get all signatures for document."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT ds.*, u.full_name as signer_name
                FROM {self.schema}.digital_signatures ds
                JOIN {self.schema}.users u ON ds.signer_id = u.user_id
                WHERE ds.document_id = $1
                ORDER BY ds.signed_at
                """,
                document_id,
            )
            return [dict(row) for row in rows]


class PostgresqlDocumentRegistryRepository:
    """Repository for document_registry - Document management."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def register_document(
        self,
        document_type: str,  # contract, statement, report, kyc
        document_name: str,
        document_hash: str,
        storage_path: str,
        entity_type: Optional[str] = None,
        entity_id: Optional[UUID] = None,
        mime_type: Optional[str] = None,
        file_size: Optional[int] = None,
        uploaded_by: Optional[UUID] = None,
    ) -> UUID:
        """Register document."""
        document_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.document_registry (
                    document_id, document_type, document_name, document_hash,
                    storage_path, entity_type, entity_id, mime_type,
                    file_size, uploaded_by, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NOW())
                """,
                document_id, document_type, document_name, document_hash,
                storage_path, entity_type, entity_id, mime_type,
                file_size, uploaded_by,
            )
        
        return document_id
    
    async def get_document(self, document_id: UUID) -> Optional[Dict[str, Any]]:
        """Get document by ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.document_registry WHERE document_id = $1",
                document_id,
            )
            return dict(row) if row else None
    
    async def list_entity_documents(
        self,
        entity_type: str,
        entity_id: UUID,
        document_type: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """List documents for entity."""
        async with self.pool.acquire() as conn:
            query = f"""
                SELECT * FROM {self.schema}.document_registry
                WHERE entity_type = $1 AND entity_id = $2
            """
            params = [entity_type, entity_id]
            
            if document_type:
                query += f" AND document_type = ${len(params) + 1}"
                params.append(document_type)
            
            query += " ORDER BY created_at DESC"
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]
    
    async def create_version(
        self,
        document_id: UUID,
        version_number: int,
        document_hash: str,
        storage_path: str,
        change_notes: Optional[str] = None,
        created_by: Optional[UUID] = None,
    ) -> UUID:
        """Create document version."""
        version_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.document_versions (
                    version_id, document_id, version_number, document_hash,
                    storage_path, change_notes, created_by, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
                """,
                version_id, document_id, version_number, document_hash,
                storage_path, change_notes, created_by,
            )
            
            # Update current version in registry
            await conn.execute(
                f"""
                UPDATE {self.schema}.document_registry
                SET current_version = $2, updated_at = NOW()
                WHERE document_id = $1
                """,
                document_id, version_number,
            )
        
        return version_id
    
    async def get_document_versions(self, document_id: UUID) -> List[Dict[str, Any]]:
        """Get version history."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.document_versions
                WHERE document_id = $1
                ORDER BY version_number DESC
                """,
                document_id,
            )
            return [dict(row) for row in rows]


class PostgresqlArchiveManifestRepository:
    """Repository for archive_manifest - Data archival tracking."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def create_manifest(
        self,
        archive_batch_id: UUID,
        table_name: str,
        record_count: int,
        date_range_start: datetime,
        date_range_end: datetime,
        storage_location: str,
        checksum: str,
    ) -> UUID:
        """Create archive manifest entry."""
        manifest_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.archive_manifest (
                    manifest_id, archive_batch_id, table_name, record_count,
                    date_range_start, date_range_end, storage_location,
                    checksum, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())
                """,
                manifest_id, archive_batch_id, table_name, record_count,
                date_range_start, date_range_end, storage_location, checksum,
            )
        
        return manifest_id
    
    async def get_manifest(self, manifest_id: UUID) -> Optional[Dict[str, Any]]:
        """Get manifest by ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.archive_manifest WHERE manifest_id = $1",
                manifest_id,
            )
            return dict(row) if row else None
    
    async def verify_manifest(self, manifest_id: UUID, verified_checksum: str) -> bool:
        """Verify manifest integrity."""
        async with self.pool.acquire() as conn:
            manifest = await self.get_manifest(manifest_id)
            if not manifest:
                return False
            
            is_valid = manifest["checksum"] == verified_checksum
            
            await conn.execute(
                f"""
                UPDATE {self.schema}.archive_manifest
                SET verified_at = NOW(),
                    verification_status = $2,
                    updated_at = NOW()
                WHERE manifest_id = $1
                """,
                manifest_id, "valid" if is_valid else "invalid",
            )
            
            return is_valid


class PostgresqlRejectionLogRepository:
    """Repository for rejection_log - Transaction rejections."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def log_rejection(
        self,
        transaction_id: Optional[UUID],
        rejection_reason: str,
        rejection_code: str,
        rejected_by: Optional[UUID] = None,
        rejection_stage: str = "validation",  # validation, processing, compliance
        details: Optional[Dict] = None,
    ) -> UUID:
        """Log transaction rejection."""
        rejection_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.rejection_log (
                    rejection_id, transaction_id, rejection_reason,
                    rejection_code, rejected_by, rejection_stage,
                    details, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
                """,
                rejection_id, transaction_id, rejection_reason,
                rejection_code, rejected_by, rejection_stage,
                json.dumps(details) if details else None,
            )
        
        logger.warning(f"Transaction rejected: {rejection_code} - {rejection_reason}")
        return rejection_id
    
    async def get_rejection_stats(
        self,
        start_date: datetime,
        end_date: datetime,
    ) -> Dict[str, Any]:
        """Get rejection statistics."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT 
                    COUNT(*) as total_rejections,
                    COUNT(*) FILTER (WHERE rejection_stage = 'validation') as validation_rejections,
                    COUNT(*) FILTER (WHERE rejection_stage = 'processing') as processing_rejections,
                    COUNT(*) FILTER (WHERE rejection_stage = 'compliance') as compliance_rejections,
                    rejection_code,
                    COUNT(*) as code_count
                FROM {self.schema}.rejection_log
                WHERE created_at >= $1 AND created_at <= $2
                GROUP BY rejection_code
                ORDER BY code_count DESC
                LIMIT 1
                """,
                start_date, end_date,
            )
            return dict(row) if row else {}


class PostgresqlRlsViolationLogRepository:
    """Repository for rls_violation_log - Row Level Security violations."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def log_violation(
        self,
        table_name: str,
        operation: str,  # SELECT, INSERT, UPDATE, DELETE
        attempted_by: UUID,
        application_id: Optional[UUID],
        row_id: Optional[str] = None,
        query: Optional[str] = None,
        ip_address: Optional[str] = None,
    ) -> UUID:
        """Log RLS violation attempt."""
        violation_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.rls_violation_log (
                    violation_id, table_name, operation, attempted_by,
                    application_id, row_id, query, ip_address, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())
                """,
                violation_id, table_name, operation, attempted_by,
                application_id, row_id, query, ip_address,
            )
        
        logger.critical(
            f"RLS violation: {operation} on {table_name} by {attempted_by}"
        )
        return violation_id
    
    async def get_recent_violations(
        self,
        hours: int = 24,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """Get recent RLS violations."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.rls_violation_log
                WHERE created_at >= NOW() - ($1 * INTERVAL '1 hour')
                ORDER BY created_at DESC
                LIMIT $2
                """,
                hours, limit,
            )
            return [dict(row) for row in rows]
    
    async def get_violation_summary(self, hours: int = 24) -> Dict[str, Any]:
        """Get violation summary."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT 
                    COUNT(*) as total_violations,
                    COUNT(DISTINCT attempted_by) as unique_users,
                    COUNT(DISTINCT table_name) as tables_affected,
                    COUNT(*) FILTER (WHERE operation = 'SELECT') as select_violations,
                    COUNT(*) FILTER (WHERE operation = 'INSERT') as insert_violations,
                    COUNT(*) FILTER (WHERE operation = 'UPDATE') as update_violations,
                    COUNT(*) FILTER (WHERE operation = 'DELETE') as delete_violations
                FROM {self.schema}.rls_violation_log
                WHERE created_at >= NOW() - ($1 * INTERVAL '1 hour')
                """,
                hours,
            )
            return dict(row) if row else {}


__all__ = [
    "PostgresqlConsistencyCheckRepository",
    "PostgresqlIntegrityViolationRepository",
    "PostgresqlDigitalSignatureRepository",
    "PostgresqlDocumentRegistryRepository",
    "PostgresqlArchiveManifestRepository",
    "PostgresqlRejectionLogRepository",
    "PostgresqlRlsViolationLogRepository",
]
