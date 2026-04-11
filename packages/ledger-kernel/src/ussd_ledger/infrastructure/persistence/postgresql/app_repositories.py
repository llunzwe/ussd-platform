"""PostgreSQL app layer repositories - Users, Roles, Configuration.

Implements repositories for:
- app.application_registry
- app.users
- app.roles_permissions
- app.configuration_store
- app.account_membership, app.api_quota_tracking
- app.entitlement_limits, app.rate_limit_policies
- app.user_role_assignments, app.business_calendar
- app.error_codes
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


class PostgresqlApplicationRegistryRepository:
    """PostgreSQL implementation for app.application_registry."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "app"
    
    async def get_by_id(self, application_id: UUID) -> Optional[Dict[str, Any]]:
        """Get application by ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.application_registry
                WHERE application_id = $1
                """,
                application_id,
            )
            return dict(row) if row else None
    
    async def get_by_api_key(self, api_key: str) -> Optional[Dict[str, Any]]:
        """Get application by API key using bcrypt verification.
        
        SECURITY NOTE: This queries all active applications and verifies
        bcrypt hashes in Python to prevent timing attacks.
        """
        import bcrypt
        
        async with self.pool.acquire() as conn:
            # Get all active applications (API keys should be verified with bcrypt)
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.application_registry
                WHERE status = 'active'
                AND api_key_hash LIKE '$2b$%'  -- Only bcrypt hashes
                """
            )
            
            # Verify each API key with constant-time comparison
            for row in rows:
                stored_hash = row["api_key_hash"]
                if bcrypt.checkpw(api_key.encode(), stored_hash.encode()):
                    return dict(row)
            
            return None
    
    async def create_application(
        self,
        name: str,
        description: Optional[str] = None,
    ) -> UUID:
        """Create new application with secure API key hashing.
        
        Uses bcrypt for API key hashing (same as password hashing).
        """
        import secrets
        import bcrypt
        
        application_id = uuid4()
        api_key = f"ussd_{secrets.token_urlsafe(32)}"
        
        # Hash API key with bcrypt (same as passwords)
        api_key_hash = bcrypt.hashpw(api_key.encode(), bcrypt.gensalt(rounds=12)).decode()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.application_registry (
                    application_id, name, description, api_key_hash, status, created_at
                ) VALUES ($1, $2, $3, $4, 'active', NOW())
                """,
                application_id,
                name,
                description,
                api_key_hash,
            )
        
        # Return API key (only shown once)
        return application_id, api_key
    
    async def update_status(
        self,
        application_id: UUID,
        status: str,
    ) -> None:
        """Update application status."""
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                UPDATE {self.schema}.application_registry
                SET status = $2, updated_at = NOW()
                WHERE application_id = $1
                """,
                application_id,
                status,
            )
    
    async def list_all(self, pagination: Any) -> Dict[str, Any]:
        """List all applications."""
        async with self.pool.acquire() as conn:
            count = await conn.fetchval(
                f"SELECT COUNT(*) FROM {self.schema}.application_registry"
            )
            
            rows = await conn.fetch(
                f"""
                SELECT application_id, name, description, status, created_at
                FROM {self.schema}.application_registry
                ORDER BY created_at DESC
                LIMIT $1 OFFSET $2
                """,
                pagination.limit,
                pagination.offset,
            )
            
            return {
                "items": [dict(row) for row in rows],
                "total_count": count,
                "limit": pagination.limit,
                "offset": pagination.offset,
            }


class PostgresqlUserRepository:
    """PostgreSQL implementation for app.users."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "app"
    
    async def get_by_id(self, user_id: UUID) -> Optional[Dict[str, Any]]:
        """Get user by ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT user_id, email, first_name, last_name, status, created_at
                FROM {self.schema}.users
                WHERE user_id = $1
                """,
                user_id,
            )
            return dict(row) if row else None
    
    async def get_by_email(self, email: str) -> Optional[Dict[str, Any]]:
        """Get user by email."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.users
                WHERE email = $1
                """,
                email,
            )
            return dict(row) if row else None
    
    async def create_user(
        self,
        email: str,
        password_hash: str,
        first_name: str,
        last_name: str,
    ) -> UUID:
        """Create new user."""
        user_id = uuid4()
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.users (
                    id, email, password_hash, first_name, last_name,
                    status, created_at
                ) VALUES ($1, $2, $3, $4, $5, 'active', NOW())
                """,
                user_id,
                email,
                password_hash,
                first_name,
                last_name,
            )
        return user_id
    
    async def update_password(
        self,
        user_id: UUID,
        password_hash: str,
    ) -> None:
        """Update user password."""
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                UPDATE {self.schema}.users
                SET password_hash = $2, updated_at = NOW()
                WHERE id = $1
                """,
                user_id,
                password_hash,
            )
    
    async def list_by_application(
        self,
        application_id: UUID,
        pagination: Any,
    ) -> Dict[str, Any]:
        """List users by application."""
        async with self.pool.acquire() as conn:
            count = await conn.fetchval(
                f"""
                SELECT COUNT(DISTINCT u.id) 
                FROM {self.schema}.users u
                JOIN {self.schema}.account_membership m ON u.id = m.user_id
                WHERE m.application_id = $1
                """,
                application_id,
            )
            
            rows = await conn.fetch(
                f"""
                SELECT DISTINCT u.id, u.email, u.first_name, u.last_name, u.status
                FROM {self.schema}.users u
                JOIN {self.schema}.account_membership m ON u.id = m.user_id
                WHERE m.application_id = $1
                ORDER BY u.created_at DESC
                LIMIT $2 OFFSET $3
                """,
                application_id,
                pagination.limit,
                pagination.offset,
            )
            
            return {
                "items": [dict(row) for row in rows],
                "total_count": count,
                "limit": pagination.limit,
                "offset": pagination.offset,
            }


class PostgresqlRolePermissionRepository:
    """PostgreSQL implementation for app.roles_permissions."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "app"
    
    async def get_role_by_id(self, role_id: UUID) -> Optional[Dict[str, Any]]:
        """Get role by ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.roles_permissions
                WHERE role_id = $1
                """,
                role_id,
            )
            return dict(row) if row else None
    
    async def create_role(
        self,
        name: str,
        permissions: List[str],
    ) -> UUID:
        """Create new role."""
        role_id = uuid4()
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.roles_permissions (
                    role_id, role_name, permissions, created_at
                ) VALUES ($1, $2, $3, NOW())
                """,
                role_id,
                name,
                permissions,
            )
        return role_id
    
    async def assign_role_to_user(
        self,
        user_id: UUID,
        role_id: UUID,
        application_id: UUID,
    ) -> None:
        """Assign role to user."""
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.user_role_assignments (
                    user_id, role_id, application_id, assigned_at
                ) VALUES ($1, $2, $3, NOW())
                ON CONFLICT (user_id, role_id, application_id) DO NOTHING
                """,
                user_id,
                role_id,
                application_id,
            )
    
    async def check_permission(
        self,
        user_id: UUID,
        permission: str,
        application_id: UUID,
    ) -> bool:
        """Check if user has permission."""
        async with self.pool.acquire() as conn:
            result = await conn.fetchval(
                f"""
                SELECT EXISTS (
                    SELECT 1 FROM {self.schema}.user_role_assignments ura
                    JOIN {self.schema}.roles_permissions rp ON ura.role_id = rp.role_id
                    WHERE ura.user_id = $1
                    AND ura.application_id = $2
                    AND $3 = ANY(rp.permissions)
                )
                """,
                user_id,
                application_id,
                permission,
            )
            return result or False
    
    async def list_user_permissions(
        self,
        user_id: UUID,
        application_id: UUID,
    ) -> List[str]:
        """List all permissions for user."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT DISTINCT unnest(rp.permissions) as permission
                FROM {self.schema}.user_role_assignments ura
                JOIN {self.schema}.roles_permissions rp ON ura.role_id = rp.role_id
                WHERE ura.user_id = $1
                AND ura.application_id = $2
                """,
                user_id,
                application_id,
            )
            return [row["permission"] for row in rows]


class PostgresqlConfigurationStoreRepository:
    """PostgreSQL implementation for app.configuration_store."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "app"
    
    async def get_value(
        self,
        key: str,
        namespace: str = "default",
        environment: str = "production",
    ) -> Optional[str]:
        """Get configuration value."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT config_value FROM {self.schema}.configuration_store
                WHERE config_key = $1
                AND config_namespace = $2
                AND environment = $3
                AND is_active = true
                ORDER BY updated_at DESC
                LIMIT 1
                """,
                key,
                namespace,
                environment,
            )
            return row["config_value"] if row else None
    
    async def set_value(
        self,
        key: str,
        value: str,
        namespace: str = "default",
        environment: str = "production",
        encrypted: bool = False,
    ) -> None:
        """Set configuration value."""
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.configuration_store (
                    config_key, config_value, config_namespace, environment,
                    is_encrypted, is_active, updated_at
                ) VALUES ($1, $2, $3, $4, $5, true, NOW())
                ON CONFLICT (config_key, config_namespace, environment) DO UPDATE
                SET config_value = EXCLUDED.config_value,
                    is_encrypted = EXCLUDED.is_encrypted,
                    updated_at = NOW()
                """,
                key,
                value,
                namespace,
                environment,
                encrypted,
            )
    
    async def list_by_namespace(
        self,
        namespace: str,
        environment: str = "production",
    ) -> Dict[str, str]:
        """List all configurations in namespace."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT config_key, config_value 
                FROM {self.schema}.configuration_store
                WHERE config_namespace = $1
                AND environment = $2
                AND is_active = true
                """,
                namespace,
                environment,
            )
            return {row["config_key"]: row["config_value"] for row in rows}


class PostgresqlAccountMembershipRepository:
    """Repository for account_membership - Multi-user account access."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "app"
    
    async def add_member(
        self,
        account_id: UUID,
        user_id: UUID,
        role: str,  # owner, admin, operator, viewer
        permissions: List[str],
        granted_by: Optional[UUID] = None,
    ) -> UUID:
        """Add member to account."""
        membership_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.account_membership (
                    membership_id, account_id, user_id, role,
                    permissions, granted_by, status, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, 'active', NOW())
                ON CONFLICT (account_id, user_id) DO UPDATE
                SET role = EXCLUDED.role,
                    permissions = EXCLUDED.permissions,
                    status = 'active',
                    updated_at = NOW()
                """,
                membership_id, account_id, user_id, role, permissions, granted_by,
            )
        
        logger.info(f"Added member {user_id} to account {account_id} as {role}")
        return membership_id
    
    async def remove_member(
        self,
        account_id: UUID,
        user_id: UUID,
        removed_by: Optional[UUID] = None,
    ) -> bool:
        """Remove member from account."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.account_membership
                SET status = 'revoked', revoked_by = $3, revoked_at = NOW(), updated_at = NOW()
                WHERE account_id = $1 AND user_id = $2 AND status = 'active'
                """,
                account_id, user_id, removed_by,
            )
            return "UPDATE 1" in result
    
    async def get_membership(
        self,
        account_id: UUID,
        user_id: UUID,
    ) -> Optional[Dict[str, Any]]:
        """Get membership details."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.account_membership
                WHERE account_id = $1 AND user_id = $2
                AND status = 'active'
                """,
                account_id, user_id,
            )
            return dict(row) if row else None
    
    async def list_account_members(
        self,
        account_id: UUID,
    ) -> List[Dict[str, Any]]:
        """List all members of account."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT am.*, u.email, u.full_name
                FROM {self.schema}.account_membership am
                JOIN {self.schema}.users u ON am.user_id = u.user_id
                WHERE am.account_id = $1
                AND am.status = 'active'
                ORDER BY 
                    CASE am.role 
                        WHEN 'owner' THEN 1 
                        WHEN 'admin' THEN 2 
                        WHEN 'operator' THEN 3 
                        ELSE 4 
                    END
                """,
                account_id,
            )
            return [dict(row) for row in rows]
    
    async def list_user_accounts(self, user_id: UUID) -> List[Dict[str, Any]]:
        """List all accounts user has access to."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT am.*, a.account_number, a.account_name
                FROM {self.schema}.account_membership am
                JOIN core.accounts a ON am.account_id = a.account_id
                WHERE am.user_id = $1
                AND am.status = 'active'
                ORDER BY am.created_at DESC
                """,
                user_id,
            )
            return [dict(row) for row in rows]
    
    async def update_permissions(
        self,
        membership_id: UUID,
        permissions: List[str],
    ) -> bool:
        """Update member permissions."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.account_membership
                SET permissions = $2, updated_at = NOW()
                WHERE membership_id = $1
                """,
                membership_id, permissions,
            )
            return "UPDATE 1" in result


class PostgresqlApiQuotaTrackingRepository:
    """Repository for api_quota_tracking - API rate limiting per client."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "app"
    
    async def record_usage(
        self,
        client_id: str,
        endpoint: str,
        request_count: int = 1,
        response_time_ms: Optional[int] = None,
    ) -> UUID:
        """Record API usage."""
        usage_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.api_quota_tracking (
                    usage_id, client_id, endpoint, request_count,
                    response_time_ms, period_hour, created_at
                ) VALUES ($1, $2, $3, $4, $5, DATE_TRUNC('hour', NOW()), NOW())
                ON CONFLICT (client_id, endpoint, period_hour) DO UPDATE
                SET request_count = {self.schema}.api_quota_tracking.request_count + $4,
                    response_time_ms = COALESCE($5, {self.schema}.api_quota_tracking.response_time_ms),
                    updated_at = NOW()
                """,
                usage_id, client_id, endpoint, request_count, response_time_ms,
            )
        
        return usage_id
    
    async def get_usage(
        self,
        client_id: str,
        endpoint: Optional[str] = None,
        period_start: Optional[datetime] = None,
        period_end: Optional[datetime] = None,
    ) -> List[Dict[str, Any]]:
        """Get API usage for client."""
        async with self.pool.acquire() as conn:
            query = f"SELECT * FROM {self.schema}.api_quota_tracking WHERE client_id = $1"
            params = [client_id]
            
            if endpoint:
                query += f" AND endpoint = ${len(params) + 1}"
                params.append(endpoint)
            
            if period_start:
                query += f" AND created_at >= ${len(params) + 1}"
                params.append(period_start)
            
            if period_end:
                query += f" AND created_at <= ${len(params) + 1}"
                params.append(period_end)
            
            query += " ORDER BY created_at DESC"
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]
    
    async def check_quota(
        self,
        client_id: str,
        endpoint: str,
        quota_limit: int,
    ) -> Dict[str, Any]:
        """Check if client has remaining quota."""
        async with self.pool.acquire() as conn:
            # Get current hour usage
            current_usage = await conn.fetchval(
                f"""
                SELECT COALESCE(SUM(request_count), 0)
                FROM {self.schema}.api_quota_tracking
                WHERE client_id = $1
                AND endpoint = $2
                AND period_hour = DATE_TRUNC('hour', NOW())
                """,
                client_id, endpoint,
            )
            
            remaining = quota_limit - current_usage
            
            return {
                "client_id": client_id,
                "endpoint": endpoint,
                "quota_limit": quota_limit,
                "current_usage": current_usage,
                "remaining": remaining,
                "exceeded": remaining < 0,
            }


class PostgresqlEntitlementLimitRepository:
    """Repository for entitlement_limits - Feature entitlements per client."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "app"
    
    async def set_entitlement(
        self,
        client_id: str,
        entitlement_type: str,  # monthly_transactions, api_calls, storage
        limit_value: int,
        period: str = "monthly",  # daily, monthly, yearly
    ) -> UUID:
        """Set entitlement limit."""
        entitlement_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.entitlement_limits (
                    entitlement_id, client_id, entitlement_type,
                    limit_value, period, is_active, created_at
                ) VALUES ($1, $2, $3, $4, $5, true, NOW())
                ON CONFLICT (client_id, entitlement_type) DO UPDATE
                SET limit_value = EXCLUDED.limit_value,
                    period = EXCLUDED.period,
                    updated_at = NOW()
                """,
                entitlement_id, client_id, entitlement_type, limit_value, period,
            )
        
        return entitlement_id
    
    async def get_entitlements(self, client_id: str) -> List[Dict[str, Any]]:
        """Get all entitlements for client."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.entitlement_limits
                WHERE client_id = $1
                AND is_active = true
                ORDER BY entitlement_type
                """,
                client_id,
            )
            return [dict(row) for row in rows]
    
    async def check_entitlement(
        self,
        client_id: str,
        entitlement_type: str,
        requested: int = 1,
    ) -> Dict[str, Any]:
        """Check if client has entitlement available."""
        async with self.pool.acquire() as conn:
            entitlement = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.entitlement_limits
                WHERE client_id = $1
                AND entitlement_type = $2
                AND is_active = true
                """,
                client_id, entitlement_type,
            )
            
            if not entitlement:
                return {
                    "allowed": False,
                    "reason": "No entitlement configured",
                }
            
            # Get current usage
            period_start = self._get_period_start(entitlement["period"])
            
            used = await conn.fetchval(
                f"""
                SELECT COALESCE(SUM(usage_count), 0)
                FROM {self.schema}.entitlement_usage
                WHERE client_id = $1
                AND entitlement_type = $2
                AND created_at >= $3
                """,
                client_id, entitlement_type, period_start,
            )
            
            limit_value = entitlement["limit_value"]
            remaining = limit_value - used
            
            return {
                "allowed": (used + requested) <= limit_value,
                "limit": limit_value,
                "used": used,
                "remaining": remaining,
                "requested": requested,
                "period": entitlement["period"],
            }
    
    def _get_period_start(self, period: str) -> datetime:
        """Get start of entitlement period."""
        now = datetime.now(timezone.utc)
        if period == "daily":
            return now.replace(hour=0, minute=0, second=0, microsecond=0)
        elif period == "monthly":
            return now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        elif period == "yearly":
            return now.replace(month=1, day=1, hour=0, minute=0, second=0, microsecond=0)
        return now
    
    async def record_usage(
        self,
        client_id: str,
        entitlement_type: str,
        usage_count: int = 1,
    ) -> UUID:
        """Record entitlement usage."""
        usage_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.entitlement_usage (
                    usage_id, client_id, entitlement_type, usage_count, created_at
                ) VALUES ($1, $2, $3, $4, NOW())
                """,
                usage_id, client_id, entitlement_type, usage_count,
            )
        
        return usage_id


class PostgresqlRateLimitPolicyRepository:
    """Repository for rate_limit_policies - Rate limiting rules."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "app"
    
    async def create_policy(
        self,
        policy_name: str,
        endpoint_pattern: str,  # e.g., "/api/v1/*" or "/api/v1/transfer"
        limit_type: str,  # requests_per_second, requests_per_minute, requests_per_hour
        limit_value: int,
        burst_size: Optional[int] = None,
        client_scope: str = "global",  # global, per_ip, per_api_key
        is_active: bool = True,
    ) -> UUID:
        """Create rate limit policy."""
        policy_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.rate_limit_policies (
                    policy_id, policy_name, endpoint_pattern, limit_type,
                    limit_value, burst_size, client_scope, is_active, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())
                """,
                policy_id, policy_name, endpoint_pattern, limit_type,
                limit_value, burst_size, client_scope, is_active,
            )
        
        return policy_id
    
    async def get_applicable_policies(
        self,
        endpoint: str,
    ) -> List[Dict[str, Any]]:
        """Get policies applicable to endpoint."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.rate_limit_policies
                WHERE is_active = true
                AND ($1 LIKE endpoint_pattern OR endpoint_pattern = '*')
                ORDER BY priority DESC, created_at ASC
                """,
                endpoint,
            )
            return [dict(row) for row in rows]
    
    async def record_violation(
        self,
        client_id: str,
        endpoint: str,
        policy_id: UUID,
        requested_at: datetime,
    ) -> UUID:
        """Record rate limit violation."""
        violation_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.rate_limit_violations (
                    violation_id, client_id, endpoint, policy_id, requested_at, created_at
                ) VALUES ($1, $2, $3, $4, $5, NOW())
                """,
                violation_id, client_id, endpoint, policy_id, requested_at,
            )
        
        logger.warning(f"Rate limit violation: {client_id} - {endpoint}")
        return violation_id


class PostgresqlUserRoleAssignmentRepository:
    """Repository for user_role_assignments - RBAC management."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "app"
    
    async def assign_role(
        self,
        user_id: UUID,
        role_id: UUID,
        assigned_by: Optional[UUID] = None,
        scope_type: Optional[str] = None,  # global, organization, account
        scope_id: Optional[UUID] = None,
    ) -> UUID:
        """Assign role to user."""
        assignment_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.user_role_assignments (
                    assignment_id, user_id, role_id, scope_type, scope_id,
                    assigned_by, status, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, 'active', NOW())
                ON CONFLICT (user_id, role_id, scope_type, scope_id) DO UPDATE
                SET status = 'active',
                    assigned_by = EXCLUDED.assigned_by,
                    updated_at = NOW()
                """,
                assignment_id, user_id, role_id, scope_type, scope_id, assigned_by,
            )
        
        return assignment_id
    
    async def revoke_role(
        self,
        assignment_id: UUID,
        revoked_by: UUID,
    ) -> bool:
        """Revoke role assignment."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.user_role_assignments
                SET status = 'revoked', revoked_by = $2, revoked_at = NOW(), updated_at = NOW()
                WHERE assignment_id = $1
                """,
                assignment_id, revoked_by,
            )
            return "UPDATE 1" in result
    
    async def get_user_roles(
        self,
        user_id: UUID,
        scope_type: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Get all roles assigned to user."""
        async with self.pool.acquire() as conn:
            query = f"""
                SELECT ura.*, r.role_name, r.permissions
                FROM {self.schema}.user_role_assignments ura
                JOIN {self.schema}.roles_permissions r ON ura.role_id = r.role_id
                WHERE ura.user_id = $1
                AND ura.status = 'active'
            """
            params = [user_id]
            
            if scope_type:
                query += f" AND ura.scope_type = ${len(params) + 1}"
                params.append(scope_type)
            
            query += " ORDER BY ura.created_at DESC"
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]
    
    async def check_permission(
        self,
        user_id: UUID,
        permission: str,
        scope_type: Optional[str] = None,
        scope_id: Optional[UUID] = None,
    ) -> bool:
        """Check if user has permission."""
        async with self.pool.acquire() as conn:
            has_permission = await conn.fetchval(
                f"""
                SELECT EXISTS (
                    SELECT 1 FROM {self.schema}.user_role_assignments ura
                    JOIN {self.schema}.roles_permissions r ON ura.role_id = r.role_id
                    WHERE ura.user_id = $1
                    AND ura.status = 'active'
                    AND $2 = ANY(r.permissions)
                    AND (ura.scope_type = $3 OR ura.scope_type = 'global' OR $3 IS NULL)
                    AND (ura.scope_id = $4 OR ura.scope_type = 'global' OR $4 IS NULL)
                )
                """,
                user_id, permission, scope_type, scope_id,
            )
            return has_permission


class PostgresqlBusinessCalendarRepository:
    """Repository for business_calendar - Business days configuration."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "app"
    
    async def create_calendar(
        self,
        calendar_name: str,
        country_code: str,
        timezone: str,
        weekend_days: List[int] = None,  # 0=Monday, 6=Sunday
    ) -> UUID:
        """Create business calendar."""
        calendar_id = uuid4()
        weekend_days = weekend_days or [5, 6]  # Saturday, Sunday default
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.business_calendar (
                    calendar_id, calendar_name, country_code, timezone,
                    weekend_days, is_active, created_at
                ) VALUES ($1, $2, $3, $4, $5, true, NOW())
                """,
                calendar_id, calendar_name, country_code, timezone, weekend_days,
            )
        
        return calendar_id
    
    async def add_holiday(
        self,
        calendar_id: UUID,
        holiday_date: datetime,
        holiday_name: str,
        is_recurring: bool = False,
    ) -> UUID:
        """Add holiday to calendar."""
        holiday_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.business_holidays (
                    holiday_id, calendar_id, holiday_date, holiday_name,
                    is_recurring, created_at
                ) VALUES ($1, $2, $3, $4, $5, NOW())
                ON CONFLICT (calendar_id, holiday_date) DO UPDATE
                SET holiday_name = EXCLUDED.holiday_name,
                    is_recurring = EXCLUDED.is_recurring,
                    updated_at = NOW()
                """,
                holiday_id, calendar_id, holiday_date, holiday_name, is_recurring,
            )
        
        return holiday_id
    
    async def is_business_day(
        self,
        calendar_id: UUID,
        check_date: datetime,
    ) -> bool:
        """Check if date is a business day."""
        async with self.pool.acquire() as conn:
            # Get calendar details
            calendar = await conn.fetchrow(
                f"SELECT weekend_days, timezone FROM {self.schema}.business_calendar WHERE calendar_id = $1",
                calendar_id,
            )
            
            if not calendar:
                return True  # Default to business day if no calendar
            
            # Check weekend
            weekday = check_date.weekday()
            if weekday in calendar["weekend_days"]:
                return False
            
            # Check holiday
            is_holiday = await conn.fetchval(
                f"""
                SELECT EXISTS (
                    SELECT 1 FROM {self.schema}.business_holidays
                    WHERE calendar_id = $1
                    AND (
                        (holiday_date = $2 AND is_recurring = false)
                        OR (
                            is_recurring = true
                            AND EXTRACT(MONTH FROM holiday_date) = EXTRACT(MONTH FROM $2)
                            AND EXTRACT(DAY FROM holiday_date) = EXTRACT(DAY FROM $2)
                        )
                    )
                )
                """,
                calendar_id, check_date,
            )
            
            return not is_holiday
    
    async def get_next_business_day(
        self,
        calendar_id: UUID,
        from_date: Optional[datetime] = None,
        days_offset: int = 1,
    ) -> datetime:
        """Get next business day."""
        from_date = from_date or datetime.now(timezone.utc)
        current_date = from_date
        
        while days_offset > 0:
            current_date += __import__('datetime').timedelta(days=1)
            if await self.is_business_day(calendar_id, current_date):
                days_offset -= 1
        
        return current_date


class PostgresqlErrorCodeRepository:
    """Repository for error_codes - Standardized error management."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "app"
    
    async def create_error_code(
        self,
        error_code: str,
        error_category: str,
        severity: str,  # info, warning, error, critical
        default_message: str,
        description: Optional[str] = None,
        http_status_code: Optional[int] = None,
        retryable: bool = False,
    ) -> UUID:
        """Create error code definition."""
        error_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.error_codes (
                    error_id, error_code, error_category, severity,
                    default_message, description, http_status_code, retryable,
                    is_active, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, true, NOW())
                ON CONFLICT (error_code) DO UPDATE
                SET default_message = EXCLUDED.default_message,
                    description = EXCLUDED.description,
                    severity = EXCLUDED.severity,
                    updated_at = NOW()
                """,
                error_id, error_code, error_category, severity,
                default_message, description, http_status_code, retryable,
            )
        
        return error_id
    
    async def get_error_code(self, error_code: str) -> Optional[Dict[str, Any]]:
        """Get error code details."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.error_codes
                WHERE error_code = $1 AND is_active = true
                """,
                error_code,
            )
            return dict(row) if row else None
    
    async def get_localized_message(
        self,
        error_code: str,
        locale: str = "en",
    ) -> Optional[str]:
        """Get localized error message."""
        async with self.pool.acquire() as conn:
            # Try localized version first
            localized = await conn.fetchval(
                f"""
                SELECT localized_message FROM {self.schema}.error_localizations
                WHERE error_code = $1 AND locale = $2
                """,
                error_code, locale,
            )
            
            if localized:
                return localized
            
            # Fall back to default
            default = await conn.fetchval(
                f"""
                SELECT default_message FROM {self.schema}.error_codes
                WHERE error_code = $1
                """,
                error_code,
            )
            
            return default
    
    async def add_localization(
        self,
        error_code: str,
        locale: str,
        localized_message: str,
    ) -> UUID:
        """Add error message localization."""
        localization_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.error_localizations (
                    localization_id, error_code, locale, localized_message, created_at
                ) VALUES ($1, $2, $3, $4, NOW())
                ON CONFLICT (error_code, locale) DO UPDATE
                SET localized_message = EXCLUDED.localized_message,
                    updated_at = NOW()
                """,
                localization_id, error_code, locale, localized_message,
            )
        
        return localization_id


__all__ = [
    "PostgresqlAccountMembershipRepository",
    "PostgresqlApiQuotaTrackingRepository",
    "PostgresqlEntitlementLimitRepository",
    "PostgresqlRateLimitPolicyRepository",
    "PostgresqlUserRoleAssignmentRepository",
    "PostgresqlBusinessCalendarRepository",
    "PostgresqlErrorCodeRepository",
]
