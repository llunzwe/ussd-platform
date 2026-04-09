"""PostgreSQL PCI DSS and security repositories.

Implements PCI compliance and security tables:
- pci_dss_compliance, pci_user_roles, pci_user_sessions
- hash_chain_verification
- digital_certificates, certificate_management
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


class PostgresqlPciDssComplianceRepository:
    """Repository for pci_dss_compliance - PCI compliance tracking."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def create_assessment(
        self,
        merchant_id: str,
        assessment_type: str,  # SAQ_A, SAQ_A_EP, SAQ_D, ROC
        pci_version: str,  # 3.2.1, 4.0
        assessed_by: UUID,
        assessment_date: datetime,
        compliance_status: str,  # compliant, non_compliant, partially_compliant
        findings: Optional[List[Dict]] = None,
        remediation_plan: Optional[str] = None,
        valid_until: Optional[datetime] = None,
    ) -> UUID:
        """Create PCI compliance assessment."""
        assessment_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.pci_dss_compliance (
                    assessment_id, merchant_id, assessment_type, pci_version,
                    assessed_by, assessment_date, compliance_status, findings,
                    remediation_plan, valid_until, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NOW())
                """,
                assessment_id, merchant_id, assessment_type, pci_version,
                assessed_by, assessment_date, compliance_status,
                json.dumps(findings) if findings else None,
                remediation_plan, valid_until,
            )
        
        if compliance_status != "compliant":
            logger.warning(f"PCI non-compliance: {merchant_id} - {compliance_status}")
        
        return assessment_id
    
    async def get_current_compliance(
        self,
        merchant_id: str,
    ) -> Optional[Dict[str, Any]]:
        """Get current compliance status."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.pci_dss_compliance
                WHERE merchant_id = $1
                AND valid_until > NOW()
                ORDER BY assessment_date DESC
                LIMIT 1
                """,
                merchant_id,
            )
            return dict(row) if row else None
    
    async def update_remediation(
        self,
        assessment_id: UUID,
        remediation_status: str,
        remediation_evidence: Optional[str] = None,
    ) -> bool:
        """Update remediation status."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.pci_dss_compliance
                SET remediation_status = $2,
                    remediation_evidence = $3,
                    updated_at = NOW()
                WHERE assessment_id = $1
                """,
                assessment_id, remediation_status, remediation_evidence,
            )
            return "UPDATE 1" in result
    
    async def get_expiring_compliance(
        self,
        days: int = 30,
    ) -> List[Dict[str, Any]]:
        """Get compliance assessments expiring soon."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT DISTINCT ON (merchant_id)
                    *
                FROM {self.schema}.pci_dss_compliance
                WHERE valid_until <= NOW() + ($1 * INTERVAL '1 day')
                AND valid_until > NOW()
                ORDER BY merchant_id, assessment_date DESC
                """,
                days,
            )
            return [dict(row) for row in rows]
    
    async def get_compliance_summary(self) -> Dict[str, Any]:
        """Get overall compliance summary."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT 
                    COUNT(DISTINCT merchant_id) as total_merchants,
                    COUNT(DISTINCT merchant_id) FILTER (
                        WHERE compliance_status = 'compliant' AND valid_until > NOW()
                    ) as compliant_merchants,
                    COUNT(DISTINCT merchant_id) FILTER (
                        WHERE compliance_status = 'non_compliant' OR valid_until <= NOW()
                    ) as non_compliant_merchants
                FROM {self.schema}.pci_dss_compliance
                WHERE assessment_date = (
                    SELECT MAX(assessment_date) 
                    FROM {self.schema}.pci_dss_compliance AS sub 
                    WHERE sub.merchant_id = {self.schema}.pci_dss_compliance.merchant_id
                )
                """
            )
            return dict(row) if row else {}


class PostgresqlPciUserRoleRepository:
    """Repository for pci_user_roles - PCI-specific user roles."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def create_role(
        self,
        role_name: str,
        role_description: str,
        cde_access: bool = False,  # Cardholder Data Environment access
        permissions: List[str] = None,
        requires_mfa: bool = True,
        session_timeout_minutes: int = 15,
    ) -> UUID:
        """Create PCI user role."""
        role_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.pci_user_roles (
                    role_id, role_name, role_description, cde_access,
                    permissions, requires_mfa, session_timeout_minutes,
                    is_active, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, true, NOW())
                ON CONFLICT (role_name) DO UPDATE
                SET role_description = EXCLUDED.role_description,
                    cde_access = EXCLUDED.cde_access,
                    permissions = EXCLUDED.permissions,
                    updated_at = NOW()
                """,
                role_id, role_name, role_description, cde_access,
                permissions or [], requires_mfa, session_timeout_minutes,
            )
        
        return role_id
    
    async def get_role(self, role_id: UUID) -> Optional[Dict[str, Any]]:
        """Get PCI role."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.pci_user_roles
                WHERE role_id = $1 AND is_active = true
                """,
                role_id,
            )
            return dict(row) if row else None
    
    async def assign_role(
        self,
        user_id: UUID,
        role_id: UUID,
        assigned_by: UUID,
        valid_from: Optional[datetime] = None,
        valid_until: Optional[datetime] = None,
    ) -> UUID:
        """Assign PCI role to user."""
        assignment_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.pci_user_role_assignments (
                    assignment_id, user_id, role_id, assigned_by,
                    valid_from, valid_until, is_active, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, true, NOW())
                ON CONFLICT (user_id, role_id) DO UPDATE
                SET valid_from = EXCLUDED.valid_from,
                    valid_until = EXCLUDED.valid_until,
                    is_active = true,
                    updated_at = NOW()
                """,
                assignment_id, user_id, role_id, assigned_by,
                valid_from or datetime.now(timezone.utc), valid_until,
            )
        
        return assignment_id
    
    async def revoke_role(
        self,
        assignment_id: UUID,
        revoked_by: UUID,
        reason: str,
    ) -> bool:
        """Revoke PCI role."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.pci_user_role_assignments
                SET is_active = false, revoked_by = $2, revocation_reason = $3,
                    revoked_at = NOW(), updated_at = NOW()
                WHERE assignment_id = $1
                """,
                assignment_id, revoked_by, reason,
            )
            return "UPDATE 1" in result
    
    async def get_user_pci_roles(self, user_id: UUID) -> List[Dict[str, Any]]:
        """Get PCI roles for user."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT r.*, ra.valid_from, ra.valid_until
                FROM {self.schema}.pci_user_role_assignments ra
                JOIN {self.schema}.pci_user_roles r ON ra.role_id = r.role_id
                WHERE ra.user_id = $1
                AND ra.is_active = true
                AND (ra.valid_until IS NULL OR ra.valid_until > NOW())
                ORDER BY ra.created_at DESC
                """,
                user_id,
            )
            return [dict(row) for row in rows]
    
    async def check_cde_access(self, user_id: UUID) -> bool:
        """Check if user has CDE access."""
        async with self.pool.acquire() as conn:
            has_access = await conn.fetchval(
                f"""
                SELECT EXISTS (
                    SELECT 1 FROM {self.schema}.pci_user_role_assignments ra
                    JOIN {self.schema}.pci_user_roles r ON ra.role_id = r.role_id
                    WHERE ra.user_id = $1
                    AND ra.is_active = true
                    AND (ra.valid_until IS NULL OR ra.valid_until > NOW())
                    AND r.cde_access = true
                )
                """,
                user_id,
            )
            return has_access


class PostgresqlPciUserSessionRepository:
    """Repository for pci_user_sessions - PCI session tracking."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def create_session(
        self,
        user_id: UUID,
        role_id: UUID,
        ip_address: str,
        user_agent: str,
        mfa_verified: bool = False,
        session_timeout_minutes: int = 15,
    ) -> UUID:
        """Create PCI session."""
        session_id = uuid4()
        expires_at = datetime.now(timezone.utc) + __import__('datetime').timedelta(
            minutes=session_timeout_minutes
        )
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.pci_user_sessions (
                    session_id, user_id, role_id, ip_address, user_agent,
                    mfa_verified, expires_at, is_active, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, true, NOW())
                """,
                session_id, user_id, role_id, ip_address, user_agent,
                mfa_verified, expires_at,
            )
        
        return session_id
    
    async def get_session(self, session_id: UUID) -> Optional[Dict[str, Any]]:
        """Get session by ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.pci_user_sessions
                WHERE session_id = $1
                AND is_active = true
                AND expires_at > NOW()
                """,
                session_id,
            )
            return dict(row) if row else None
    
    async def terminate_session(
        self,
        session_id: UUID,
        terminated_by: Optional[UUID] = None,
        reason: Optional[str] = None,
    ) -> bool:
        """Terminate session."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.pci_user_sessions
                SET is_active = false, terminated_by = $2,
                    termination_reason = $3, terminated_at = NOW()
                WHERE session_id = $1
                """,
                session_id, terminated_by, reason,
            )
            return "UPDATE 1" in result
    
    async def terminate_all_user_sessions(
        self,
        user_id: UUID,
        except_session_id: Optional[UUID] = None,
    ) -> int:
        """Terminate all sessions for user."""
        async with self.pool.acquire() as conn:
            query = f"""
                UPDATE {self.schema}.pci_user_sessions
                SET is_active = false, terminated_at = NOW()
                WHERE user_id = $1
                AND is_active = true
            """
            params = [user_id]
            
            if except_session_id:
                query += f" AND session_id != ${len(params) + 1}"
                params.append(except_session_id)
            
            result = await conn.execute(query, *params)
            try:
                return int(result.split()[1])
            except (IndexError, ValueError):
                return 0
    
    async def get_active_sessions(
        self,
        user_id: Optional[UUID] = None,
    ) -> List[Dict[str, Any]]:
        """Get active sessions."""
        async with self.pool.acquire() as conn:
            query = f"""
                SELECT s.*, u.username, r.role_name
                FROM {self.schema}.pci_user_sessions s
                JOIN {self.schema}.users u ON s.user_id = u.user_id
                JOIN {self.schema}.pci_user_roles r ON s.role_id = r.role_id
                WHERE s.is_active = true
                AND s.expires_at > NOW()
            """
            params = []
            
            if user_id:
                query += f" AND s.user_id = ${len(params) + 1}"
                params.append(user_id)
            
            query += " ORDER BY s.created_at DESC"
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]
    
    async def extend_session(
        self,
        session_id: UUID,
        extension_minutes: int = 15,
    ) -> bool:
        """Extend session expiration."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.pci_user_sessions
                SET expires_at = expires_at + ($2 * INTERVAL '1 minute'),
                    updated_at = NOW()
                WHERE session_id = $1
                AND is_active = true
                """,
                session_id, extension_minutes,
            )
            return "UPDATE 1" in result
    
    async def cleanup_expired_sessions(self) -> int:
        """Mark expired sessions as inactive."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.pci_user_sessions
                SET is_active = false
                WHERE is_active = true
                AND expires_at <= NOW()
                """
            )
            try:
                count = int(result.split()[1])
                if count > 0:
                    logger.info(f"Cleaned up {count} expired PCI sessions")
                return count
            except (IndexError, ValueError):
                return 0


class PostgresqlHashChainVerificationRepository:
    """Repository for hash_chain_verification - Immutable ledger verification."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "core"
    
    async def record_hash(
        self,
        entity_type: str,  # transaction, movement, account
        entity_id: UUID,
        block_hash: str,
        previous_hash: Optional[str] = None,
        block_data: Optional[Dict] = None,
        merkle_root: Optional[str] = None,
    ) -> UUID:
        """Record hash chain entry."""
        hash_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.hash_chain_verification (
                    hash_id, entity_type, entity_id, block_hash,
                    previous_hash, block_data, merkle_root, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
                """,
                hash_id, entity_type, entity_id, block_hash,
                previous_hash, json.dumps(block_data) if block_data else None,
                merkle_root,
            )
        
        return hash_id
    
    async def verify_chain(
        self,
        entity_type: str,
        entity_id: UUID,
    ) -> Dict[str, Any]:
        """Verify hash chain integrity."""
        async with self.pool.acquire() as conn:
            hashes = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.hash_chain_verification
                WHERE entity_type = $1
                AND entity_id = $2
                ORDER BY created_at ASC
                """,
                entity_type, entity_id,
            )
            
            if not hashes:
                return {"valid": False, "reason": "No hash entries found"}
            
            # Verify chain
            previous_hash = None
            for i, entry in enumerate(hashes):
                if i > 0:
                    if entry["previous_hash"] != previous_hash:
                        return {
                            "valid": False,
                            "reason": f"Hash mismatch at entry {i}",
                            "expected": previous_hash,
                            "actual": entry["previous_hash"],
                        }
                previous_hash = entry["block_hash"]
            
            return {
                "valid": True,
                "entries": len(hashes),
                "first_entry": hashes[0]["created_at"],
                "last_entry": hashes[-1]["created_at"],
            }
    
    async def get_latest_hash(
        self,
        entity_type: str,
        entity_id: UUID,
    ) -> Optional[Dict[str, Any]]:
        """Get latest hash entry."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.hash_chain_verification
                WHERE entity_type = $1
                AND entity_id = $2
                ORDER BY created_at DESC
                LIMIT 1
                """,
                entity_type, entity_id,
            )
            return dict(row) if row else None
    
    async def get_chain_length(
        self,
        entity_type: str,
        entity_id: UUID,
    ) -> int:
        """Get number of hash entries."""
        async with self.pool.acquire() as conn:
            return await conn.fetchval(
                f"""
                SELECT COUNT(*) FROM {self.schema}.hash_chain_verification
                WHERE entity_type = $1
                AND entity_id = $2
                """,
                entity_type, entity_id,
            ) or 0


__all__ = [
    "PostgresqlPciDssComplianceRepository",
    "PostgresqlPciUserRoleRepository",
    "PostgresqlPciUserSessionRepository",
    "PostgresqlHashChainVerificationRepository",
]
