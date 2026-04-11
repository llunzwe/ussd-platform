"""
API dependencies for USSD platform.

Provides dependency injection for:
- Database connection pool (with RLS support)
- Redis cache
- Encryption service (AES-GCM)
- Repositories for USSD operations
- Unit of Work pattern implementation

Architecture: Clean Architecture with Dependency Injection
Compliance: ISO 27001 A.9.4.1 (Access Control Policy)
"""

from typing import Optional

from redis.asyncio import Redis as AsyncRedis
import asyncpg
from fastapi import Depends, Header, HTTPException, Request

from ussd_ledger.application.commands.ussd import (
    CreateSessionHandler,
    ProcessUssdInputHandler,
)
from ussd_ledger.config import Settings, get_settings
from ussd_ledger.domain.services.encryption import (
    AesGcmEncryptionService,
    EncryptionService,
)
from ussd_ledger.infrastructure.persistence.cache.redis_cache import RedisCache
from ussd_ledger.domain.ports.auth import AuthContext
from ussd_ledger.interfaces.api.middleware.auth import RequireAuth, TokenPayload
from ussd_ledger.infrastructure.persistence.postgresql.repositories import (
    PostgresqlAuditRepository,
    PostgresqlEncryptionKeyRepository,
    PostgresqlIdempotencyRepository,
)
from ussd_ledger.infrastructure.persistence.postgresql.ussd_repositories import (
    PostgresqlDeviceFingerprintRepository,
    PostgresqlUssdSessionRepository,
)


# Global container for dependency injection
_container: Optional["Container"] = None


def set_container(container: "Container") -> None:
    """Set global container for dependency injection."""
    global _container
    _container = container


def get_container() -> "Container":
    """Get global container."""
    if _container is None:
        raise RuntimeError("Container not initialized")
    return _container


class Container:
    """
    Dependency injection container for USSD platform.
    
    Manages:
    - Database connection pool
    - Redis client
    - Repository instances
    - Service instances
    - Command/Query handlers
    """
    
    def __init__(
        self,
        db_pool: Optional[asyncpg.Pool] = None,
        redis: Optional[AsyncRedis] = None,
    ):
        self.db_pool = db_pool
        self.redis = redis
        
        # Repository instances (lazy initialization)
        self._repositories: dict = {}
        self._services: dict = {}
        self._handlers: dict = {}
    
    async def initialize(self) -> None:
        """Initialize all services and repositories."""
        if self.db_pool:
            # Initialize repositories
            self._repositories["sessions"] = PostgresqlUssdSessionRepository(self.db_pool)
            self._repositories["device_fingerprints"] = PostgresqlDeviceFingerprintRepository(self.db_pool)
            self._repositories["audit"] = PostgresqlAuditRepository(self.db_pool)
            self._repositories["idempotency"] = PostgresqlIdempotencyRepository(self.db_pool)
            self._repositories["encryption_keys"] = PostgresqlEncryptionKeyRepository(self.db_pool)
        
        if self.redis:
            # Initialize Redis cache
            self._repositories["redis_cache"] = RedisCache(self.redis)
        
        # Initialize encryption service
        settings = get_settings()
        self._services["encryption"] = AesGcmEncryptionService(
            master_key=settings.encryption_key
        )
    
    # =============================================================================
    # Repository Accessors
    # =============================================================================
    
    @property
    def sessions(self) -> PostgresqlUssdSessionRepository:
        """Get USSD session repository."""
        return self._repositories.get("sessions")
    
    @property
    def device_fingerprints(self) -> PostgresqlDeviceFingerprintRepository:
        """Get device fingerprint repository."""
        return self._repositories.get("device_fingerprints")
    
    @property
    def audit(self) -> PostgresqlAuditRepository:
        """Get audit repository."""
        return self._repositories.get("audit")
    
    @property
    def idempotency(self) -> PostgresqlIdempotencyRepository:
        """Get idempotency repository."""
        return self._repositories.get("idempotency")
    
    @property
    def encryption_keys(self) -> PostgresqlEncryptionKeyRepository:
        """Get encryption key repository."""
        return self._repositories.get("encryption_keys")
    
    @property
    def redis_cache(self) -> Optional[RedisCache]:
        """Get Redis cache."""
        return self._repositories.get("redis_cache")
    
    # =============================================================================
    # Service Accessors
    # =============================================================================
    
    @property
    def encryption(self) -> EncryptionService:
        """Get encryption service."""
        return self._services.get("encryption")
    
    # =============================================================================
    # Handler Factory Methods
    # =============================================================================
    
    def create_session_handler(self) -> CreateSessionHandler:
        """Create session handler."""
        return CreateSessionHandler(
            session_repo=self.sessions,
            device_repo=self.device_fingerprints,
        )
    
    def process_input_handler(self) -> ProcessUssdInputHandler:
        """Process input handler."""
        return ProcessUssdInputHandler(
            session_repo=self.sessions,
        )


# =============================================================================
# FastAPI Dependencies
# =============================================================================

async def get_settings_dep() -> Settings:
    """Get application settings."""
    return get_settings()


async def get_container_dep() -> Container:
    """Get dependency injection container."""
    return get_container()


async def get_db_pool(
    container: Container = Depends(get_container_dep),
) -> asyncpg.Pool:
    """Get database connection pool."""
    if container.db_pool is None:
        raise HTTPException(status_code=503, detail="Database not available")
    return container.db_pool


async def get_redis(
    container: Container = Depends(get_container_dep),
) -> AsyncRedis:
    """Get Redis client."""
    if container.redis is None:
        raise HTTPException(status_code=503, detail="Redis not available")
    return container.redis


async def get_encryption_service(
    container: Container = Depends(get_container_dep),
) -> EncryptionService:
    """Get encryption service."""
    return container.encryption


async def get_unit_of_work(
    container: Container = Depends(get_container_dep),
):
    """Get unit of work for database transactions."""
    return container.get_unit_of_work()


async def get_session_repository(
    container: Container = Depends(get_container_dep),
) -> PostgresqlUssdSessionRepository:
    """Get USSD session repository."""
    if container.sessions is None:
        raise HTTPException(status_code=503, detail="Session repository not available")
    return container.sessions


async def get_current_application(
    x_application_id: Optional[str] = Header(None, alias="X-Application-ID"),
    x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
) -> dict:
    """
    Validate and return current application from API key.
    
    This dependency validates the API key and returns the application
    context for multi-tenant isolation.
    """
    if not x_api_key:
        raise HTTPException(status_code=401, detail="API key required")
    
    # TODO: Implement API key validation against database
    # For now, return a mock application context
    return {
        "application_id": x_application_id or "default",
        "api_key": x_api_key,
        "permissions": ["ussd:read", "ussd:write"],
    }


async def require_auth(
    authorization: Optional[str] = Header(None),
) -> TokenPayload:
    """
    Require valid JWT authentication.
    
    Validates the Authorization header and returns the token payload.
    """
    if not authorization:
        raise HTTPException(status_code=401, detail="Authorization header required")
    
    # Extract token from "Bearer <token>"
    parts = authorization.split()
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise HTTPException(status_code=401, detail="Invalid authorization format")
    
    token = parts[1]
    
    # TODO: Implement JWT validation
    # For now, return a mock payload
    return TokenPayload(
        sub="user-id",
        app_id="application-id",
        permissions=["ussd:read", "ussd:write"],
    )


async def get_auth_context(
    authorization: Optional[str] = Header(None),
) -> AuthContext:
    """
    Extract authentication context from request.
    
    Validates the Authorization header and returns an AuthContext
    for use in protected endpoints.
    """
    if not authorization:
        raise HTTPException(status_code=401, detail="Authorization header required")
    
    # Extract token from "Bearer <token>"
    parts = authorization.split()
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise HTTPException(status_code=401, detail="Invalid authorization format")
    
    # TODO: Implement JWT validation and extract actual claims
    # For now, return a mock auth context
    from datetime import datetime, timezone
    from uuid import UUID
    
    return AuthContext(
        user_id=UUID("550e8400-e29b-41d4-a716-446655440000"),
        application_id=UUID("660f9511-f30c-52e5-b827-557766551111"),
        scopes=["ussd:read", "ussd:write"],
        authenticated_at=datetime.now(timezone.utc),
        session_id="mock-session-id",
    )


# =============================================================================
# Handler Dependencies
# =============================================================================

async def get_create_session_handler(
    container: Container = Depends(get_container_dep),
) -> CreateSessionHandler:
    """Get create session handler."""
    return container.create_session_handler()


async def get_process_input_handler(
    container: Container = Depends(get_container_dep),
) -> ProcessUssdInputHandler:
    """Get process input handler."""
    return container.process_input_handler()
