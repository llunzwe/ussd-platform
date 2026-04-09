"""PostgreSQL app layer repositories - Users, Roles, Configuration.

Implements repositories for:
- app.application_registry
- app.users
- app.roles_permissions
- app.configuration_store
"""

import json
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

import asyncpg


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
