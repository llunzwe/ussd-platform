"""PostgreSQL user management repositories.

Implements extended user management tables:
- iam.users_extended, iam.password_history
- iam.session_management, iam.device_management
- iam.role_assignments_history, iam.permission_grants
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


class PostgresqlUserExtendedRepository:
    """Repository for iam.users_extended - Extended user attributes."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "iam"
    
    async def create_extended_profile(
        self,
        user_id: UUID,
        department: Optional[str] = None,
        manager_id: Optional[UUID] = None,
        employee_id: Optional[str] = None,
        cost_center: Optional[str] = None,
        location: Optional[str] = None,
        timezone: str = "UTC",
        locale: str = "en_US",
        preferences: Optional[Dict[str, Any]] = None,
    ) -> UUID:
        """Create extended user profile."""
        profile_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.users_extended (
                    profile_id, user_id, department, manager_id, employee_id,
                    cost_center, location, timezone, locale, preferences,
                    created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NOW())
                ON CONFLICT (user_id) DO UPDATE
                SET department = EXCLUDED.department,
                    manager_id = EXCLUDED.manager_id,
                    preferences = EXCLUDED.preferences,
                    updated_at = NOW()
                """,
                profile_id, user_id, department, manager_id, employee_id,
                cost_center, location, timezone, locale,
                json.dumps(preferences) if preferences else None,
            )
        
        return profile_id
    
    async def get_profile(self, user_id: UUID) -> Optional[Dict[str, Any]]:
        """Get extended profile."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.users_extended WHERE user_id = $1",
                user_id,
            )
            return dict(row) if row else None
    
    async def update_preferences(
        self,
        user_id: UUID,
        preferences: Dict[str, Any],
    ) -> bool:
        """Update user preferences."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.users_extended
                SET preferences = preferences || $2::jsonb,
                    updated_at = NOW()
                WHERE user_id = $1
                """,
                user_id, json.dumps(preferences),
            )
            return "UPDATE 1" in result
    
    async def update_profile(
        self,
        user_id: UUID,
        updates: Dict[str, Any],
    ) -> bool:
        """Update profile fields."""
        allowed_fields = ["department", "manager_id", "employee_id", "cost_center", "location", "timezone", "locale"]
        
        # Filter to allowed fields
        filtered = {k: v for k, v in updates.items() if k in allowed_fields}
        
        if not filtered:
            return False
        
        set_clause = ", ".join([f"{k} = ${i+2}" for i, k in enumerate(filtered.keys())])
        
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.users_extended
                SET {set_clause}, updated_at = NOW()
                WHERE user_id = $1
                """,
                user_id, *filtered.values(),
            )
            return "UPDATE 1" in result


class PostgresqlPasswordHistoryRepository:
    """Repository for iam.password_history - Password history tracking."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "iam"
    
    async def record_password(
        self,
        user_id: UUID,
        password_hash: str,
        changed_by: UUID,
        change_reason: str = "user_initiated",
    ) -> UUID:
        """Record password change."""
        history_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.password_history (
                    history_id, user_id, password_hash, changed_by,
                    change_reason, created_at
                ) VALUES ($1, $2, $3, $4, $5, NOW())
                """,
                history_id, user_id, password_hash, changed_by, change_reason,
            )
        
        return history_id
    
    async def check_password_reuse(
        self,
        user_id: UUID,
        password_hash: str,
        lookback_count: int = 24,
    ) -> bool:
        """Check if password was used before."""
        async with self.pool.acquire() as conn:
            return await conn.fetchval(
                f"""
                SELECT EXISTS (
                    SELECT 1 FROM {self.schema}.password_history
                    WHERE user_id = $1
                    AND password_hash = $2
                    ORDER BY created_at DESC
                    LIMIT $3
                )
                """,
                user_id, password_hash, lookback_count,
            )
    
    async def get_password_history(
        self,
        user_id: UUID,
        limit: int = 10,
    ) -> List[Dict[str, Any]]:
        """Get password change history."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT ph.*, u.full_name as changed_by_name
                FROM {self.schema}.password_history ph
                JOIN {self.schema}.users u ON ph.changed_by = u.user_id
                WHERE ph.user_id = $1
                ORDER BY ph.created_at DESC
                LIMIT $2
                """,
                user_id, limit,
            )
            return [dict(row) for row in rows]
    
    async def cleanup_old_history(
        self,
        retention_days: int = 365,
    ) -> int:
        """Clean up old password history."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                DELETE FROM {self.schema}.password_history
                WHERE created_at < NOW() - ($1 * INTERVAL '1 day')
                """,
                retention_days,
            )
            # Parse "DELETE N" result
            parts = result.split()
            return int(parts[1]) if len(parts) > 1 else 0


class PostgresqlSessionManagementRepository:
    """Repository for iam.session_management - Session tracking."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "iam"
    
    async def create_session(
        self,
        user_id: UUID,
        session_token: str,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
        device_id: Optional[str] = None,
        expires_at: Optional[datetime] = None,
    ) -> UUID:
        """Create session."""
        session_id = uuid4()
        
        if not expires_at:
            expires_at = datetime.now(timezone.utc) + timedelta(hours=24)
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.session_management (
                    session_id, user_id, session_token, ip_address,
                    user_agent, device_id, expires_at, status, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, 'active', NOW())
                """,
                session_id, user_id, session_token, ip_address,
                user_agent, device_id, expires_at,
            )
        
        return session_id
    
    async def get_session(self, session_token: str) -> Optional[Dict[str, Any]]:
        """Get session by token."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT sm.*, u.full_name, u.email
                FROM {self.schema}.session_management sm
                JOIN {self.schema}.users u ON sm.user_id = u.user_id
                WHERE sm.session_token = $1
                AND sm.status = 'active'
                AND sm.expires_at > NOW()
                """,
                session_token,
            )
            return dict(row) if row else None
    
    async def refresh_session(
        self,
        session_token: str,
        new_expires_at: datetime,
    ) -> bool:
        """Refresh session."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.session_management
                SET expires_at = $2,
                    refreshed_at = NOW(),
                    updated_at = NOW()
                WHERE session_token = $1
                AND status = 'active'
                """,
                session_token, new_expires_at,
            )
            return "UPDATE 1" in result
    
    async def invalidate_session(self, session_token: str) -> bool:
        """Invalidate session."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.session_management
                SET status = 'invalidated',
                    invalidated_at = NOW(),
                    updated_at = NOW()
                WHERE session_token = $1
                """,
                session_token,
            )
            return "UPDATE 1" in result
    
    async def invalidate_all_user_sessions(
        self,
        user_id: UUID,
        except_token: Optional[str] = None,
    ) -> int:
        """Invalidate all user sessions."""
        async with self.pool.acquire() as conn:
            if except_token:
                result = await conn.execute(
                    f"""
                    UPDATE {self.schema}.session_management
                    SET status = 'invalidated', invalidated_at = NOW(), updated_at = NOW()
                    WHERE user_id = $1
                    AND status = 'active'
                    AND session_token != $2
                    """,
                    user_id, except_token,
                )
            else:
                result = await conn.execute(
                    f"""
                    UPDATE {self.schema}.session_management
                    SET status = 'invalidated', invalidated_at = NOW(), updated_at = NOW()
                    WHERE user_id = $1
                    AND status = 'active'
                    """,
                    user_id,
                )
            
            parts = result.split()
            return int(parts[1]) if len(parts) > 1 else 0
    
    async def get_active_sessions(self, user_id: UUID) -> List[Dict[str, Any]]:
        """Get active sessions for user."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.session_management
                WHERE user_id = $1
                AND status = 'active'
                AND expires_at > NOW()
                ORDER BY created_at DESC
                """,
                user_id,
            )
            return [dict(row) for row in rows]
    
    async def cleanup_expired_sessions(self) -> int:
        """Clean up expired sessions."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.session_management
                SET status = 'expired', updated_at = NOW()
                WHERE status = 'active'
                AND expires_at < NOW()
                """
            )
            parts = result.split()
            return int(parts[1]) if len(parts) > 1 else 0


class PostgresqlDeviceManagementRepository:
    """Repository for iam.device_management - Device tracking."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "iam"
    
    async def register_device(
        self,
        user_id: UUID,
        device_id: str,
        device_type: str,  # mobile, desktop, tablet
        device_name: Optional[str] = None,
        os_name: Optional[str] = None,
        os_version: Optional[str] = None,
        app_version: Optional[str] = None,
        push_token: Optional[str] = None,
    ) -> UUID:
        """Register device."""
        record_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.device_management (
                    record_id, user_id, device_id, device_type, device_name,
                    os_name, os_version, app_version, push_token,
                    status, first_seen_at, last_seen_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'active', NOW(), NOW())
                ON CONFLICT (user_id, device_id) DO UPDATE
                SET device_name = EXCLUDED.device_name,
                    os_version = EXCLUDED.os_version,
                    app_version = EXCLUDED.app_version,
                    push_token = EXCLUDED.push_token,
                    last_seen_at = NOW(),
                    updated_at = NOW()
                """,
                record_id, user_id, device_id, device_type, device_name,
                os_name, os_version, app_version, push_token,
            )
        
        return record_id
    
    async def update_last_seen(
        self,
        user_id: UUID,
        device_id: str,
    ) -> bool:
        """Update last seen timestamp."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.device_management
                SET last_seen_at = NOW(), updated_at = NOW()
                WHERE user_id = $1 AND device_id = $2
                """,
                user_id, device_id,
            )
            return "UPDATE 1" in result
    
    async def trust_device(
        self,
        user_id: UUID,
        device_id: str,
        trusted_until: Optional[datetime] = None,
    ) -> bool:
        """Mark device as trusted."""
        if not trusted_until:
            trusted_until = datetime.now(timezone.utc) + timedelta(days=30)
        
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.device_management
                SET is_trusted = true,
                    trusted_until = $3,
                    updated_at = NOW()
                WHERE user_id = $1 AND device_id = $2
                """,
                user_id, device_id, trusted_until,
            )
            return "UPDATE 1" in result
    
    async def revoke_device(
        self,
        user_id: UUID,
        device_id: str,
    ) -> bool:
        """Revoke device."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.device_management
                SET status = 'revoked',
                    is_trusted = false,
                    revoked_at = NOW(),
                    updated_at = NOW()
                WHERE user_id = $1 AND device_id = $2
                """,
                user_id, device_id,
            )
            return "UPDATE 1" in result
    
    async def get_user_devices(self, user_id: UUID) -> List[Dict[str, Any]]:
        """Get all devices for user."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.device_management
                WHERE user_id = $1
                AND status != 'revoked'
                ORDER BY last_seen_at DESC
                """,
                user_id,
            )
            return [dict(row) for row in rows]
    
    async def is_device_trusted(
        self,
        user_id: UUID,
        device_id: str,
    ) -> bool:
        """Check if device is trusted."""
        async with self.pool.acquire() as conn:
            return await conn.fetchval(
                f"""
                SELECT is_trusted FROM {self.schema}.device_management
                WHERE user_id = $1 AND device_id = $2
                AND status = 'active'
                AND (trusted_until IS NULL OR trusted_until > NOW())
                """,
                user_id, device_id,
            ) or False


class PostgresqlRoleAssignmentHistoryRepository:
    """Repository for iam.role_assignments_history - Role change tracking."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "iam"
    
    async def record_assignment(
        self,
        user_id: UUID,
        role_id: UUID,
        assigned_by: UUID,
        assignment_scope: str = "global",
        scope_id: Optional[UUID] = None,
        valid_from: Optional[datetime] = None,
        valid_until: Optional[datetime] = None,
    ) -> UUID:
        """Record role assignment."""
        assignment_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.role_assignments_history (
                    assignment_id, user_id, role_id, assigned_by,
                    assignment_scope, scope_id, valid_from, valid_until, assigned_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())
                """,
                assignment_id, user_id, role_id, assigned_by,
                assignment_scope, scope_id,
                valid_from or datetime.now(timezone.utc), valid_until,
            )
        
        return assignment_id
    
    async def revoke_assignment(
        self,
        assignment_id: UUID,
        revoked_by: UUID,
        reason: Optional[str] = None,
    ) -> bool:
        """Revoke role assignment."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.role_assignments_history
                SET is_active = false,
                    revoked_by = $2,
                    revoked_at = NOW(),
                    revocation_reason = $3,
                    valid_until = NOW(),
                    updated_at = NOW()
                WHERE assignment_id = $1
                """,
                assignment_id, revoked_by, reason,
            )
            return "UPDATE 1" in result
    
    async def get_user_role_history(
        self,
        user_id: UUID,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        """Get user's role assignment history."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT rah.*, r.role_name,
                       ab.full_name as assigned_by_name,
                       rb.full_name as revoked_by_name
                FROM {self.schema}.role_assignments_history rah
                JOIN {self.schema}.roles r ON rah.role_id = r.role_id
                LEFT JOIN {self.schema}.users ab ON rah.assigned_by = ab.user_id
                LEFT JOIN {self.schema}.users rb ON rah.revoked_by = rb.user_id
                WHERE rah.user_id = $1
                ORDER BY rah.assigned_at DESC
                LIMIT $2
                """,
                user_id, limit,
            )
            return [dict(row) for row in rows]
    
    async def get_active_assignments(self, user_id: UUID) -> List[Dict[str, Any]]:
        """Get active role assignments for user."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT rah.*, r.role_name, r.permissions
                FROM {self.schema}.role_assignments_history rah
                JOIN {self.schema}.roles r ON rah.role_id = r.role_id
                WHERE rah.user_id = $1
                AND rah.is_active = true
                AND (rah.valid_until IS NULL OR rah.valid_until > NOW())
                ORDER BY rah.assigned_at DESC
                """,
                user_id,
            )
            return [dict(row) for row in rows]


class PostgresqlPermissionGrantRepository:
    """Repository for iam.permission_grants - Direct permission grants."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "iam"
    
    async def grant_permission(
        self,
        user_id: UUID,
        permission: str,
        resource_type: str,
        granted_by: UUID,
        resource_id: Optional[UUID] = None,
        grant_scope: str = "global",
        conditions: Optional[Dict[str, Any]] = None,
    ) -> UUID:
        """Grant direct permission."""
        grant_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.permission_grants (
                    grant_id, user_id, permission, resource_type, resource_id,
                    granted_by, grant_scope, conditions, is_active, granted_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, true, NOW())
                ON CONFLICT (user_id, permission, resource_type, resource_id) DO UPDATE
                SET is_active = true,
                    granted_by = EXCLUDED.granted_by,
                    conditions = EXCLUDED.conditions,
                    updated_at = NOW()
                """,
                grant_id, user_id, permission, resource_type, granted_by, resource_id,
                grant_scope, json.dumps(conditions) if conditions else None,
            )
        
        return grant_id
    
    async def revoke_permission(
        self,
        grant_id: UUID,
        revoked_by: UUID,
    ) -> bool:
        """Revoke permission grant."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.permission_grants
                SET is_active = false,
                    revoked_by = $2,
                    revoked_at = NOW(),
                    updated_at = NOW()
                WHERE grant_id = $1
                """,
                grant_id, revoked_by,
            )
            return "UPDATE 1" in result
    
    async def check_permission(
        self,
        user_id: UUID,
        permission: str,
        resource_type: str,
        resource_id: Optional[UUID] = None,
    ) -> bool:
        """Check if user has permission."""
        async with self.pool.acquire() as conn:
            return await conn.fetchval(
                f"""
                SELECT EXISTS (
                    SELECT 1 FROM {self.schema}.permission_grants
                    WHERE user_id = $1
                    AND permission = $2
                    AND resource_type = $3
                    AND (resource_id = $4 OR resource_id IS NULL)
                    AND is_active = true
                )
                """,
                user_id, permission, resource_type, resource_id,
            )
    
    async def get_user_permissions(self, user_id: UUID) -> List[Dict[str, Any]]:
        """Get all direct permissions for user."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT pg.*, u.full_name as granted_by_name
                FROM {self.schema}.permission_grants pg
                JOIN {self.schema}.users u ON pg.granted_by = u.user_id
                WHERE pg.user_id = $1
                AND pg.is_active = true
                ORDER BY pg.resource_type, pg.permission
                """,
                user_id,
            )
            return [dict(row) for row in rows]


__all__ = [
    "PostgresqlUserExtendedRepository",
    "PostgresqlPasswordHistoryRepository",
    "PostgresqlSessionManagementRepository",
    "PostgresqlDeviceManagementRepository",
    "PostgresqlRoleAssignmentHistoryRepository",
    "PostgresqlPermissionGrantRepository",
]
