"""PostgreSQL multi-tenancy repositories.

Implements multi-tenancy tables:
- tenants.organizations, tenants.settings
- tenants.billing, tenants.usage
- tenants.members, tenants.roles
- isolation.policies, isolation.resource_limits
"""

import json
import logging
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

import asyncpg

logger = logging.getLogger(__name__)


class PostgresqlTenantOrganizationRepository:
    """Repository for tenants.organizations - Multi-tenant support."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "tenants"
    
    async def create_tenant(
        self,
        tenant_code: str,
        tenant_name: str,
        admin_email: str,
        admin_user_id: UUID,
        tier: str = "standard",  # free, standard, premium, enterprise
        billing_email: Optional[str] = None,
        company_name: Optional[str] = None,
        company_address: Optional[Dict[str, str]] = None,
        tax_id: Optional[str] = None,
        settings: Optional[Dict[str, Any]] = None,
    ) -> UUID:
        """Create tenant organization."""
        tenant_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.organizations (
                    tenant_id, tenant_code, tenant_name, tier, admin_email,
                    admin_user_id, billing_email, company_name, company_address,
                    tax_id, settings, status, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 'active', NOW())
                ON CONFLICT (tenant_code) DO UPDATE
                SET tenant_name = EXCLUDED.tenant_name,
                    updated_at = NOW()
                """,
                tenant_id, tenant_code, tenant_name, admin_email,
                admin_user_id, tier, billing_email, company_name,
                json.dumps(company_address) if company_address else None,
                tax_id, json.dumps(settings) if settings else None,
            )
        
        return tenant_id
    
    async def get_tenant(self, tenant_id: UUID) -> Optional[Dict[str, Any]]:
        """Get tenant."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.organizations WHERE tenant_id = $1",
                tenant_id,
            )
            return dict(row) if row else None
    
    async def get_tenant_by_code(self, tenant_code: str) -> Optional[Dict[str, Any]]:
        """Get tenant by code."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.organizations WHERE tenant_code = $1 AND status = 'active'",
                tenant_code,
            )
            return dict(row) if row else None
    
    async def update_tenant(
        self,
        tenant_id: UUID,
        updates: Dict[str, Any],
    ) -> bool:
        """Update tenant."""
        allowed_fields = ["tenant_name", "tier", "billing_email", "company_name", "company_address", "tax_id", "settings"]
        filtered = {k: v for k, v in updates.items() if k in allowed_fields}
        
        if not filtered:
            return False
        
        # Handle JSON fields
        if "company_address" in filtered:
            filtered["company_address"] = json.dumps(filtered["company_address"])
        if "settings" in filtered:
            filtered["settings"] = json.dumps(filtered["settings"])
        
        set_clause = ", ".join([f"{k} = ${i+2}" for i, k in enumerate(filtered.keys())])
        
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.organizations
                SET {set_clause}, updated_at = NOW()
                WHERE tenant_id = $1
                """,
                tenant_id, *filtered.values(),
            )
            return "UPDATE 1" in result
    
    async def suspend_tenant(
        self,
        tenant_id: UUID,
        reason: str,
        suspended_by: UUID,
    ) -> bool:
        """Suspend tenant."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.organizations
                SET status = 'suspended', suspension_reason = $2, suspended_by = $3, suspended_at = NOW(), updated_at = NOW()
                WHERE tenant_id = $1
                """,
                tenant_id, reason, suspended_by,
            )
            return "UPDATE 1" in result
    
    async def activate_tenant(self, tenant_id: UUID) -> bool:
        """Activate suspended tenant."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.organizations
                SET status = 'active', suspension_reason = NULL, suspended_by = NULL, suspended_at = NULL, updated_at = NOW()
                WHERE tenant_id = $1
                """,
                tenant_id,
            )
            return "UPDATE 1" in result
    
    async def list_tenants(
        self,
        status: Optional[str] = None,
        tier: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """List tenants."""
        async with self.pool.acquire() as conn:
            conditions = []
            params = []
            
            if status:
                conditions.append(f"status = ${len(params) + 1}")
                params.append(status)
            
            if tier:
                conditions.append(f"tier = ${len(params) + 1}")
                params.append(tier)
            
            where_clause = " AND ".join(conditions) if conditions else "TRUE"
            
            query = f"SELECT * FROM {self.schema}.organizations WHERE {where_clause} ORDER BY created_at DESC"
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]


class PostgresqlTenantMemberRepository:
    """Repository for tenants.members - Tenant membership."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "tenants"
    
    async def add_member(
        self,
        tenant_id: UUID,
        user_id: UUID,
        role: str = "member",  # owner, admin, member, viewer
        invited_by: Optional[UUID] = None,
    ) -> UUID:
        """Add member to tenant."""
        membership_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.members (
                    membership_id, tenant_id, user_id, role, status, invited_by, joined_at
                ) VALUES ($1, $2, $3, $4, 'active', $5, NOW())
                ON CONFLICT (tenant_id, user_id) DO UPDATE
                SET role = EXCLUDED.role, status = 'active', updated_at = NOW()
                """,
                membership_id, tenant_id, user_id, role, invited_by,
            )
        
        return membership_id
    
    async def remove_member(
        self,
        tenant_id: UUID,
        user_id: UUID,
    ) -> bool:
        """Remove member from tenant."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.members
                SET status = 'removed', removed_at = NOW(), updated_at = NOW()
                WHERE tenant_id = $1 AND user_id = $2
                """,
                tenant_id, user_id,
            )
            return "UPDATE 1" in result
    
    async def update_role(
        self,
        tenant_id: UUID,
        user_id: UUID,
        new_role: str,
    ) -> bool:
        """Update member role."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.members
                SET role = $3, updated_at = NOW()
                WHERE tenant_id = $1 AND user_id = $2
                """,
                tenant_id, user_id, new_role,
            )
            return "UPDATE 1" in result
    
    async def get_members(self, tenant_id: UUID) -> List[Dict[str, Any]]:
        """Get tenant members."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT m.*, u.full_name, u.email
                FROM {self.schema}.members m
                JOIN {self.schema}.users u ON m.user_id = u.user_id
                WHERE m.tenant_id = $1
                AND m.status = 'active'
                ORDER BY 
                    CASE m.role
                        WHEN 'owner' THEN 1
                        WHEN 'admin' THEN 2
                        WHEN 'member' THEN 3
                        ELSE 4
                    END,
                    u.full_name
                """,
                tenant_id,
            )
            return [dict(row) for row in rows]
    
    async def get_user_tenants(self, user_id: UUID) -> List[Dict[str, Any]]:
        """Get tenants for user."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT m.*, o.tenant_code, o.tenant_name, o.tier
                FROM {self.schema}.members m
                JOIN {self.schema}.organizations o ON m.tenant_id = o.tenant_id
                WHERE m.user_id = $1
                AND m.status = 'active'
                AND o.status = 'active'
                ORDER BY o.tenant_name
                """,
                user_id,
            )
            return [dict(row) for row in rows]
    
    async def is_member(
        self,
        tenant_id: UUID,
        user_id: UUID,
        min_role: Optional[str] = None,
    ) -> bool:
        """Check if user is member with required role."""
        async with self.pool.acquire() as conn:
            if min_role:
                role_hierarchy = {"viewer": 1, "member": 2, "admin": 3, "owner": 4}
                min_level = role_hierarchy.get(min_role, 0)
                
                return await conn.fetchval(
                    f"""
                    SELECT EXISTS (
                        SELECT 1 FROM {self.schema}.members
                        WHERE tenant_id = $1 AND user_id = $2
                        AND status = 'active'
                        AND CASE role
                            WHEN 'owner' THEN 4
                            WHEN 'admin' THEN 3
                            WHEN 'member' THEN 2
                            ELSE 1
                        END >= $3
                    )
                    """,
                    tenant_id, user_id, min_level,
                )
            else:
                return await conn.fetchval(
                    f"""
                    SELECT EXISTS (
                        SELECT 1 FROM {self.schema}.members
                        WHERE tenant_id = $1 AND user_id = $2 AND status = 'active'
                    )
                    """,
                    tenant_id, user_id,
                )


class PostgresqlTenantBillingRepository:
    """Repository for tenants.billing - Billing management."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "tenants"
    
    async def record_usage(
        self,
        tenant_id: UUID,
        resource_type: str,  # api_calls, storage, bandwidth, compute
        quantity: Decimal,
        unit: str,
        period_start: datetime,
        period_end: datetime,
    ) -> UUID:
        """Record tenant usage."""
        usage_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.usage (
                    usage_id, tenant_id, resource_type, quantity, unit,
                    period_start, period_end, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
                ON CONFLICT (tenant_id, resource_type, period_start) DO UPDATE
                SET quantity = {self.schema}.usage.quantity + EXCLUDED.quantity,
                    updated_at = NOW()
                """,
                usage_id, tenant_id, resource_type, quantity, unit,
                period_start, period_end,
            )
        
        return usage_id
    
    async def get_usage_summary(
        self,
        tenant_id: UUID,
        period_start: datetime,
        period_end: datetime,
    ) -> Dict[str, Any]:
        """Get usage summary for period."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT resource_type, SUM(quantity) as total, unit
                FROM {self.schema}.usage
                WHERE tenant_id = $1
                AND period_start >= $2
                AND period_end <= $3
                GROUP BY resource_type, unit
                """,
                tenant_id, period_start, period_end,
            )
            
            return {row["resource_type"]: {"quantity": row["total"], "unit": row["unit"]} for row in rows}
    
    async def create_invoice(
        self,
        tenant_id: UUID,
        billing_period_start: datetime,
        billing_period_end: datetime,
        amount: Decimal,
        currency: str = "USD",
        line_items: Optional[List[Dict[str, Any]]] = None,
    ) -> UUID:
        """Create invoice."""
        invoice_id = uuid4()
        invoice_number = f"INV-{datetime.now(timezone.utc).strftime('%Y%m')}-{str(invoice_id)[:8].upper()}"
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.billing (
                    invoice_id, tenant_id, invoice_number, billing_period_start,
                    billing_period_end, amount, currency, line_items, status, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'pending', NOW())
                """,
                invoice_id, tenant_id, invoice_number, billing_period_start,
                billing_period_end, amount, currency,
                json.dumps(line_items) if line_items else None,
            )
        
        return invoice_id
    
    async def get_outstanding_invoices(self, tenant_id: UUID) -> List[Dict[str, Any]]:
        """Get outstanding invoices."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.billing
                WHERE tenant_id = $1
                AND status IN ('pending', 'overdue')
                ORDER BY created_at DESC
                """,
                tenant_id,
            )
            return [dict(row) for row in rows]


class PostgresqlResourceLimitRepository:
    """Repository for isolation.resource_limits - Per-tenant limits."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "isolation"
    
    async def set_limits(
        self,
        tenant_id: UUID,
        max_users: Optional[int] = None,
        max_storage_gb: Optional[int] = None,
        max_api_calls_per_minute: Optional[int] = None,
        max_api_calls_per_month: Optional[int] = None,
        max_workflows: Optional[int] = None,
        custom_limits: Optional[Dict[str, Any]] = None,
    ) -> UUID:
        """Set resource limits for tenant."""
        limit_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.resource_limits (
                    limit_id, tenant_id, max_users, max_storage_gb,
                    max_api_calls_per_minute, max_api_calls_per_month,
                    max_workflows, custom_limits, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())
                ON CONFLICT (tenant_id) DO UPDATE
                SET max_users = EXCLUDED.max_users,
                    max_storage_gb = EXCLUDED.max_storage_gb,
                    max_api_calls_per_minute = EXCLUDED.max_api_calls_per_minute,
                    max_api_calls_per_month = EXCLUDED.max_api_calls_per_month,
                    max_workflows = EXCLUDED.max_workflows,
                    custom_limits = EXCLUDED.custom_limits,
                    updated_at = NOW()
                """,
                limit_id, tenant_id, max_users, max_storage_gb,
                max_api_calls_per_minute, max_api_calls_per_month,
                max_workflows, json.dumps(custom_limits) if custom_limits else None,
            )
        
        return limit_id
    
    async def get_limits(self, tenant_id: UUID) -> Optional[Dict[str, Any]]:
        """Get resource limits."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.resource_limits WHERE tenant_id = $1",
                tenant_id,
            )
            return dict(row) if row else None
    
    async def check_limit(
        self,
        tenant_id: UUID,
        resource_type: str,
        requested_amount: int = 1,
    ) -> Dict[str, Any]:
        """Check if request is within limits."""
        limits = await self.get_limits(tenant_id)
        
        if not limits:
            return {"allowed": True, "current": 0, "limit": None, "remaining": None}
        
        # Get current usage based on resource type
        async with self.pool.acquire() as conn:
            current = 0
            
            if resource_type == "users":
                current = await conn.fetchval(
                    f"SELECT COUNT(*) FROM {self.schema}.members WHERE tenant_id = $1 AND status = 'active'",
                    tenant_id,
                )
                limit = limits.get("max_users")
            elif resource_type == "storage":
                # Would get from storage metrics
                current = 0
                limit = limits.get("max_storage_gb")
            elif resource_type == "workflows":
                current = await conn.fetchval(
                    f"SELECT COUNT(*) FROM workflow.instances wi JOIN tenants.organizations o ON wi.created_by = o.admin_user_id WHERE o.tenant_id = $1",
                    tenant_id,
                )
                limit = limits.get("max_workflows")
            else:
                limit = limits.get("custom_limits", {}).get(resource_type)
            
            allowed = limit is None or (current + requested_amount) <= limit
            remaining = limit - current if limit else None
            
            return {
                "allowed": allowed,
                "current": current,
                "limit": limit,
                "remaining": remaining,
            }


__all__ = [
    "PostgresqlTenantOrganizationRepository",
    "PostgresqlTenantMemberRepository",
    "PostgresqlTenantBillingRepository",
    "PostgresqlResourceLimitRepository",
]
