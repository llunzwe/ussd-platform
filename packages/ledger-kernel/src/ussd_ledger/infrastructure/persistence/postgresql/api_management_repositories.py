"""PostgreSQL API management repositories.

Implements API management tables:
- api_mgmt.api_keys, api_mgmt.rate_limits
- api_mgmt.usage_quotas, api_mgmt.usage_logs
- api_mgmt.endpoints, api_mgmt.policies
- throttling.rules, throttling.buckets
"""

import json
import logging
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

import asyncpg

logger = logging.getLogger(__name__)


class PostgresqlApiKeyRepository:
    """Repository for api_mgmt.api_keys - API authentication."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "api_mgmt"
    
    async def create_key(
        self,
        key_hash: str,
        key_prefix: str,
        name: str,
        owner_id: UUID,
        scopes: List[str],
        owner_type: str = "user",  # user, service, application
        rate_limit_tier: str = "standard",  # free, standard, premium, enterprise
        allowed_ips: Optional[List[str]] = None,
        allowed_origins: Optional[List[str]] = None,
        expires_at: Optional[datetime] = None,
    ) -> UUID:
        """Create API key."""
        key_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.api_keys (
                    key_id, key_hash, key_prefix, name, owner_id, owner_type,
                    scopes, rate_limit_tier, allowed_ips, allowed_origins,
                    expires_at, status, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 'active', NOW())
                """,
                key_id, key_hash, key_prefix, name, owner_id, scopes, owner_type,
                rate_limit_tier, allowed_ips, allowed_origins, expires_at,
            )
        
        return key_id
    
    async def get_key_by_hash(self, key_hash: str) -> Optional[Dict[str, Any]]:
        """Get API key by hash."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.api_keys
                WHERE key_hash = $1
                AND status = 'active'
                AND (expires_at IS NULL OR expires_at > NOW())
                """,
                key_hash,
            )
            return dict(row) if row else None
    
    async def validate_key(
        self,
        key_hash: str,
        required_scope: Optional[str] = None,
        client_ip: Optional[str] = None,
        origin: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """Validate API key."""
        key = await self.get_key_by_hash(key_hash)
        
        if not key:
            return None
        
        # Check scope
        if required_scope and required_scope not in key.get("scopes", []):
            return None
        
        # Check IP allowlist
        allowed_ips = key.get("allowed_ips")
        if allowed_ips and client_ip and client_ip not in allowed_ips:
            return None
        
        # Check origin
        allowed_origins = key.get("allowed_origins")
        if allowed_origins and origin:
            if origin not in allowed_origins and "*" not in allowed_origins:
                return None
        
        return key
    
    async def revoke_key(self, key_id: UUID, revoked_by: UUID, reason: str) -> bool:
        """Revoke API key."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.api_keys
                SET status = 'revoked', revoked_by = $2, revoked_at = NOW(),
                    revocation_reason = $3, updated_at = NOW()
                WHERE key_id = $1
                """,
                key_id, revoked_by, reason,
            )
            return "UPDATE 1" in result
    
    async def rotate_key(
        self,
        old_key_id: UUID,
        new_key_hash: str,
        new_key_prefix: str,
        rotated_by: UUID,
    ) -> UUID:
        """Rotate API key."""
        async with self.pool.acquire() as conn:
            # Get old key data
            old_key = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.api_keys WHERE key_id = $1",
                old_key_id,
            )
            
            if not old_key:
                raise ValueError(f"Key {old_key_id} not found")
            
            # Create new key
            new_key_id = uuid4()
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.api_keys (
                    key_id, key_hash, key_prefix, name, owner_id, owner_type,
                    scopes, rate_limit_tier, allowed_ips, allowed_origins,
                    expires_at, status, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 'active', NOW())
                """,
                new_key_id, new_key_hash, new_key_prefix,
                f"{old_key['name']} (rotated)",
                old_key["owner_id"], old_key["owner_type"],
                old_key["scopes"], old_key["rate_limit_tier"],
                old_key["allowed_ips"], old_key["allowed_origins"],
                old_key["expires_at"],
            )
            
            # Revoke old key
            await conn.execute(
                f"""
                UPDATE {self.schema}.api_keys
                SET status = 'rotated', rotated_to = $2, rotated_at = NOW(), updated_at = NOW()
                WHERE key_id = $1
                """,
                old_key_id, new_key_id,
            )
        
        return new_key_id
    
    async def get_keys_for_owner(
        self,
        owner_id: UUID,
        status: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Get API keys for owner."""
        async with self.pool.acquire() as conn:
            if status:
                rows = await conn.fetch(
                    f"SELECT * FROM {self.schema}.api_keys WHERE owner_id = $1 AND status = $2 ORDER BY created_at DESC",
                    owner_id, status,
                )
            else:
                rows = await conn.fetch(
                    f"SELECT * FROM {self.schema}.api_keys WHERE owner_id = $1 ORDER BY created_at DESC",
                    owner_id,
                )
            return [dict(row) for row in rows]


class PostgresqlRateLimitRepository:
    """Repository for api_mgmt.rate_limits - Rate limiting configuration."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "api_mgmt"
    
    async def configure_limit(
        self,
        tier_name: str,
        requests_per_second: int,
        requests_per_minute: int,
        requests_per_hour: int,
        requests_per_day: int,
        burst_size: int,
        description: Optional[str] = None,
    ) -> UUID:
        """Configure rate limit tier."""
        limit_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.rate_limits (
                    limit_id, tier_name, requests_per_second, requests_per_minute,
                    requests_per_hour, requests_per_day, burst_size, description,
                    is_active, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, true, NOW())
                ON CONFLICT (tier_name) DO UPDATE
                SET requests_per_second = EXCLUDED.requests_per_second,
                    requests_per_minute = EXCLUDED.requests_per_minute,
                    requests_per_hour = EXCLUDED.requests_per_hour,
                    requests_per_day = EXCLUDED.requests_per_day,
                    burst_size = EXCLUDED.burst_size,
                    updated_at = NOW()
                """,
                limit_id, tier_name, requests_per_second, requests_per_minute,
                requests_per_hour, requests_per_day, burst_size, description,
            )
        
        return limit_id
    
    async def get_limit(self, tier_name: str) -> Optional[Dict[str, Any]]:
        """Get rate limit configuration."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.rate_limits WHERE tier_name = $1 AND is_active = true",
                tier_name,
            )
            return dict(row) if row else None


class PostgresqlApiUsageLogRepository:
    """Repository for api_mgmt.usage_logs - API usage tracking."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "api_mgmt"
    
    async def log_request(
        self,
        endpoint: str,
        method: str,
        status_code: int,
        response_time_ms: int,
        api_key_id: Optional[UUID] = None,
        request_size_bytes: int = 0,
        response_size_bytes: int = 0,
        client_ip: Optional[str] = None,
        user_agent: Optional[str] = None,
        error_code: Optional[str] = None,
    ) -> UUID:
        """Log API request."""
        log_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.usage_logs (
                    log_id, api_key_id, endpoint, method, status_code,
                    response_time_ms, request_size_bytes, response_size_bytes,
                    client_ip, user_agent, error_code, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, NOW())
                """,
                log_id, api_key_id, endpoint, method, status_code,
                response_time_ms, request_size_bytes, response_size_bytes,
                client_ip, user_agent, error_code,
            )
        
        return log_id
    
    async def get_usage_stats(
        self,
        api_key_id: UUID,
        start_date: datetime,
        end_date: datetime,
    ) -> Dict[str, Any]:
        """Get usage statistics."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT 
                    COUNT(*) as total_requests,
                    COUNT(*) FILTER (WHERE status_code < 400) as successful,
                    COUNT(*) FILTER (WHERE status_code >= 400) as errors,
                    AVG(response_time_ms) as avg_response_time,
                    PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY response_time_ms) as p95_response_time,
                    SUM(request_size_bytes) as total_request_bytes,
                    SUM(response_size_bytes) as total_response_bytes
                FROM {self.schema}.usage_logs
                WHERE api_key_id = $1
                AND created_at BETWEEN $2 AND $3
                """,
                api_key_id, start_date, end_date,
            )
            
            return {
                "total_requests": row["total_requests"] or 0,
                "successful": row["successful"] or 0,
                "errors": row["errors"] or 0,
                "avg_response_time_ms": round(row["avg_response_time"] or 0, 2),
                "p95_response_time_ms": round(row["p95_response_time"] or 0, 2),
                "total_request_mb": round((row["total_request_bytes"] or 0) / (1024 * 1024), 2),
                "total_response_mb": round((row["total_response_bytes"] or 0) / (1024 * 1024), 2),
            }
    
    async def get_top_endpoints(
        self,
        start_date: datetime,
        end_date: datetime,
        limit: int = 10,
    ) -> List[Dict[str, Any]]:
        """Get most used endpoints."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT 
                    endpoint,
                    method,
                    COUNT(*) as request_count,
                    AVG(response_time_ms) as avg_response_time,
                    COUNT(*) FILTER (WHERE status_code >= 400) as error_count
                FROM {self.schema}.usage_logs
                WHERE created_at BETWEEN $1 AND $2
                GROUP BY endpoint, method
                ORDER BY request_count DESC
                LIMIT $3
                """,
                start_date, end_date, limit,
            )
            return [dict(row) for row in rows]


class PostgresqlThrottlingBucketRepository:
    """Repository for throttling.buckets - Token bucket algorithm."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "throttling"
    
    async def get_or_create_bucket(
        self,
        bucket_key: str,
        capacity: int,
        refill_rate: float,  # tokens per second
        refill_period: int = 1,  # seconds
    ) -> Dict[str, Any]:
        """Get or create token bucket."""
        async with self.pool.acquire() as conn:
            # Try to get existing bucket
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.buckets WHERE bucket_key = $1",
                bucket_key,
            )
            
            if row:
                return dict(row)
            
            # Create new bucket
            bucket_id = uuid4()
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.buckets (
                    bucket_id, bucket_key, capacity, tokens, refill_rate,
                    refill_period, last_refill_at, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, NOW(), NOW())
                ON CONFLICT (bucket_key) DO NOTHING
                """,
                bucket_id, bucket_key, capacity, capacity, refill_rate, refill_period,
            )
            
            # Return the bucket
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.buckets WHERE bucket_key = $1",
                bucket_key,
            )
            return dict(row) if row else {}
    
    async def consume_token(
        self,
        bucket_key: str,
        tokens: int = 1,
    ) -> Dict[str, Any]:
        """Try to consume tokens from bucket."""
        async with self.pool.acquire() as conn:
            async with conn.transaction():
                # Get bucket with lock
                bucket = await conn.fetchrow(
                    f"SELECT * FROM {self.schema}.buckets WHERE bucket_key = $1 FOR UPDATE",
                    bucket_key,
                )
                
                if not bucket:
                    return {"allowed": False, "remaining": 0, "reset_after": 0}
                
                # Calculate refill
                now = datetime.now(timezone.utc)
                last_refill = bucket["last_refill_at"]
                time_passed = (now - last_refill).total_seconds()
                tokens_to_add = time_passed * bucket["refill_rate"]
                
                new_tokens = min(bucket["capacity"], bucket["tokens"] + tokens_to_add)
                
                # Check if we can consume
                if new_tokens >= tokens:
                    new_tokens -= tokens
                    allowed = True
                else:
                    allowed = False
                
                # Update bucket
                await conn.execute(
                    f"""
                    UPDATE {self.schema}.buckets
                    SET tokens = $2, last_refill_at = $3, updated_at = NOW()
                    WHERE bucket_id = $1
                    """,
                    bucket["bucket_id"], new_tokens, now,
                )
                
                # Calculate reset time
                tokens_needed = bucket["capacity"] - new_tokens
                reset_after = tokens_needed / bucket["refill_rate"] if bucket["refill_rate"] > 0 else 0
                
                return {
                    "allowed": allowed,
                    "remaining": int(new_tokens),
                    "reset_after": int(reset_after),
                }


class PostgresqlApiEndpointRepository:
    """Repository for api_mgmt.endpoints - API endpoint definitions."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "api_mgmt"
    
    async def register_endpoint(
        self,
        path: str,
        method: str,
        name: str,
        created_by: UUID,
        description: Optional[str] = None,
        required_scopes: Optional[List[str]] = None,
        rate_limit_override: Optional[str] = None,
        request_schema: Optional[Dict[str, Any]] = None,
        response_schema: Optional[Dict[str, Any]] = None,
        deprecated: bool = False,
    ) -> UUID:
        """Register API endpoint."""
        endpoint_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.endpoints (
                    endpoint_id, path, method, name, description,
                    required_scopes, rate_limit_override, request_schema,
                    response_schema, deprecated, created_by, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, NOW())
                ON CONFLICT (path, method) DO UPDATE
                SET name = EXCLUDED.name,
                    description = EXCLUDED.description,
                    required_scopes = EXCLUDED.required_scopes,
                    request_schema = EXCLUDED.request_schema,
                    response_schema = EXCLUDED.response_schema,
                    updated_at = NOW()
                """,
                endpoint_id, path, method, name, created_by, description,
                required_scopes, rate_limit_override,
                json.dumps(request_schema) if request_schema else None,
                json.dumps(response_schema) if response_schema else None,
                deprecated,
            )
        
        return endpoint_id
    
    async def get_endpoint(self, path: str, method: str) -> Optional[Dict[str, Any]]:
        """Get endpoint definition."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.endpoints WHERE path = $1 AND method = $2",
                path, method,
            )
            return dict(row) if row else None
    
    async def list_endpoints(
        self,
        deprecated: Optional[bool] = None,
    ) -> List[Dict[str, Any]]:
        """List API endpoints."""
        async with self.pool.acquire() as conn:
            if deprecated is not None:
                rows = await conn.fetch(
                    f"SELECT * FROM {self.schema}.endpoints WHERE deprecated = $1 ORDER BY path, method",
                    deprecated,
                )
            else:
                rows = await conn.fetch(f"SELECT * FROM {self.schema}.endpoints ORDER BY path, method")
            return [dict(row) for row in rows]
    
    async def deprecate_endpoint(
        self,
        endpoint_id: UUID,
        deprecation_message: str,
        sunset_date: Optional[datetime] = None,
    ) -> bool:
        """Deprecate endpoint."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.endpoints
                SET deprecated = true,
                    deprecation_message = $2,
                    sunset_date = $3,
                    updated_at = NOW()
                WHERE endpoint_id = $1
                """,
                endpoint_id, deprecation_message, sunset_date,
            )
            return "UPDATE 1" in result


__all__ = [
    "PostgresqlApiKeyRepository",
    "PostgresqlRateLimitRepository",
    "PostgresqlApiUsageLogRepository",
    "PostgresqlThrottlingBucketRepository",
    "PostgresqlApiEndpointRepository",
]
