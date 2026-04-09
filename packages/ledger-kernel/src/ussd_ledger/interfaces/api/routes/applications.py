"""Applications API routes - Application Registry, Users, Roles, Configuration.

Provides endpoints for:
- Application registration and management
- User management per application
- Role and permission management
- Configuration store (key-value settings)
"""

from typing import Any, Dict, List, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field

from ussd_ledger.infrastructure.persistence.postgresql.app_repositories import (
    PostgresqlApplicationRegistryRepository,
    PostgresqlConfigurationStoreRepository,
    PostgresqlRolePermissionRepository,
    PostgresqlUserRepository,
)
from ussd_ledger.infrastructure.security.auth import TokenPayload
from ussd_ledger.interfaces.api.dependencies import Container, get_container
from ussd_ledger.interfaces.api.middleware.auth import RequireAuth
from ussd_ledger.infrastructure.observability.audit_logger import (
    AuditLogger,
    AuditEventType,
    get_audit_logger,
)

router = APIRouter(tags=["Applications"])


# =============================================================================
# Pagination Model
# =============================================================================

class PaginationParams:
    """Pagination parameters."""
    
    def __init__(
        self,
        limit: int = Query(50, ge=1, le=100),
        offset: int = Query(0, ge=0),
    ):
        self.limit = limit
        self.offset = offset


# =============================================================================
# Application Registry Models
# =============================================================================

class CreateApplicationRequest(BaseModel):
    """Create application request."""
    
    name: str = Field(..., min_length=3, max_length=100)
    description: Optional[str] = Field(None, max_length=500)


class CreateApplicationResponse(BaseModel):
    """Create application response with API key."""
    
    application_id: UUID
    name: str
    api_key: str
    message: str = "Store this API key securely. It will not be shown again."


class ApplicationResponse(BaseModel):
    """Application response."""
    
    application_id: UUID
    name: str
    description: Optional[str]
    status: str
    created_at: str


class ApplicationListResponse(BaseModel):
    """Application list response."""
    
    items: List[ApplicationResponse]
    total_count: int
    limit: int
    offset: int


class UpdateApplicationStatusRequest(BaseModel):
    """Update application status request."""
    
    status: str = Field(..., pattern="^(active|suspended|inactive)$")


# =============================================================================
# User Management Models
# =============================================================================

class CreateUserRequest(BaseModel):
    """Create user request."""
    
    email: str = Field(..., pattern=r'^[^@]+@[^@]+\.[^@]+$')
    password: str = Field(..., min_length=8)
    first_name: str = Field(..., min_length=1, max_length=100)
    last_name: str = Field(..., min_length=1, max_length=100)


class UserResponse(BaseModel):
    """User response."""
    
    user_id: UUID
    email: str
    first_name: str
    last_name: str
    status: str
    created_at: Optional[str]


class UserListResponse(BaseModel):
    """User list response."""
    
    items: List[UserResponse]
    total_count: int
    limit: int
    offset: int


class UpdateUserPasswordRequest(BaseModel):
    """Update user password request."""
    
    new_password: str = Field(..., min_length=8)


# =============================================================================
# Role Management Models
# =============================================================================

class CreateRoleRequest(BaseModel):
    """Create role request."""
    
    name: str = Field(..., min_length=3, max_length=50)
    permissions: List[str] = Field(default_factory=list)


class RoleResponse(BaseModel):
    """Role response."""
    
    role_id: UUID
    role_name: str
    permissions: List[str]


class AssignRoleRequest(BaseModel):
    """Assign role to user request."""
    
    user_id: UUID
    role_id: UUID


class UserPermissionsResponse(BaseModel):
    """User permissions response."""
    
    user_id: UUID
    permissions: List[str]


# =============================================================================
# Configuration Store Models
# =============================================================================

class ConfigurationEntry(BaseModel):
    """Configuration entry."""
    
    key: str
    value: str
    namespace: str = "default"
    environment: str = "production"
    encrypted: bool = False


class SetConfigurationRequest(BaseModel):
    """Set configuration request."""
    
    key: str = Field(..., min_length=1, max_length=255)
    value: str
    namespace: str = "default"
    environment: str = "production"
    encrypted: bool = False


class ConfigurationResponse(BaseModel):
    """Configuration response."""
    
    key: str
    value: str
    namespace: str
    environment: str
    encrypted: bool


class ConfigurationListResponse(BaseModel):
    """Configuration list response."""
    
    namespace: str
    environment: str
    items: Dict[str, str]


# =============================================================================
# Dependency Injection
# =============================================================================

def get_app_registry_repo(
    container: Container = Depends(get_container),
) -> PostgresqlApplicationRegistryRepository:
    """Get application registry repository."""
    if not container.db_pool:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database not initialized",
        )
    return PostgresqlApplicationRegistryRepository(container.db_pool)


def get_user_repo(
    container: Container = Depends(get_container),
) -> PostgresqlUserRepository:
    """Get user repository."""
    if not container.db_pool:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database not initialized",
        )
    return PostgresqlUserRepository(container.db_pool)


def get_role_repo(
    container: Container = Depends(get_container),
) -> PostgresqlRolePermissionRepository:
    """Get role permission repository."""
    if not container.db_pool:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database not initialized",
        )
    return PostgresqlRolePermissionRepository(container.db_pool)


def get_config_repo(
    container: Container = Depends(get_container),
) -> PostgresqlConfigurationStoreRepository:
    """Get configuration store repository."""
    if not container.db_pool:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database not initialized",
        )
    return PostgresqlConfigurationStoreRepository(container.db_pool)


# =============================================================================
# Application Registry Endpoints
# =============================================================================

@router.post(
    "",
    response_model=CreateApplicationResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create Application",
    description="Register a new USSD application with the kernel",
)
async def create_application(
    request: CreateApplicationRequest,
    token_payload: TokenPayload = Depends(RequireAuth),
    repo: PostgresqlApplicationRegistryRepository = Depends(get_app_registry_repo),
):
    """
    Create a new USSD application.
    
    Returns the application ID and API key.
    **Store the API key securely - it will not be shown again!**
    """
    application_id, api_key = await repo.create_application(
        name=request.name,
        description=request.description,
    )
    
    # Audit log
    audit_logger = get_audit_logger()
    await audit_logger.log(
        event_type=AuditEventType.DATA_CREATED,
        actor_id=token_payload.user_id if hasattr(token_payload, 'user_id') else None,
        actor_type="admin",
        target_type="application",
        target_id=application_id,
        action="create_application",
        action_status="success",
        data_summary=f"Created application: {request.name}",
        application_id=application_id,
    )
    
    return CreateApplicationResponse(
        application_id=application_id,
        name=request.name,
        api_key=api_key,
    )


@router.get(
    "",
    response_model=ApplicationListResponse,
    summary="List Applications",
    description="List all registered USSD applications",
)
async def list_applications(
    pagination: PaginationParams = Depends(),
    token_payload: TokenPayload = Depends(RequireAuth),
    repo: PostgresqlApplicationRegistryRepository = Depends(get_app_registry_repo),
):
    """List all applications with pagination."""
    result = await repo.list_all(pagination)
    
    items = [
        ApplicationResponse(
            application_id=row["application_id"],
            name=row["name"],
            description=row.get("description"),
            status=row["status"],
            created_at=row["created_at"].isoformat() if row.get("created_at") else None,
        )
        for row in result["items"]
    ]
    
    return ApplicationListResponse(
        items=items,
        total_count=result["total_count"],
        limit=result["limit"],
        offset=result["offset"],
    )


@router.get(
    "/{application_id}",
    response_model=ApplicationResponse,
    summary="Get Application",
    description="Get application details by ID",
)
async def get_application(
    application_id: UUID,
    token_payload: TokenPayload = Depends(RequireAuth),
    repo: PostgresqlApplicationRegistryRepository = Depends(get_app_registry_repo),
):
    """Get application by ID."""
    app = await repo.get_by_id(application_id)
    
    if not app:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Application not found",
        )
    
    return ApplicationResponse(
        application_id=app["application_id"],
        name=app["name"],
        description=app.get("description"),
        status=app["status"],
        created_at=app["created_at"].isoformat() if app.get("created_at") else None,
    )


@router.patch(
    "/{application_id}/status",
    summary="Update Application Status",
    description="Activate, suspend, or deactivate an application",
)
async def update_application_status(
    application_id: UUID,
    request: UpdateApplicationStatusRequest,
    token_payload: TokenPayload = Depends(RequireAuth),
    repo: PostgresqlApplicationRegistryRepository = Depends(get_app_registry_repo),
):
    """Update application status."""
    # Check if application exists
    app = await repo.get_by_id(application_id)
    if not app:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Application not found",
        )
    
    await repo.update_status(application_id, request.status)
    
    # Audit log
    audit_logger = get_audit_logger()
    await audit_logger.log(
        event_type=AuditEventType.DATA_UPDATED,
        actor_id=token_payload.user_id if hasattr(token_payload, 'user_id') else None,
        actor_type="admin",
        target_type="application",
        target_id=application_id,
        action="update_application_status",
        action_status="success",
        data_summary=f"Updated application {application_id} status to {request.status}",
        application_id=application_id,
    )
    
    return {"message": f"Application status updated to {request.status}"}


# =============================================================================
# User Management Endpoints
# =============================================================================

@router.post(
    "/{application_id}/users",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create User",
    description="Create a new user for the application",
)
async def create_user(
    application_id: UUID,
    request: CreateUserRequest,
    token_payload: TokenPayload = Depends(RequireAuth),
    user_repo: PostgresqlUserRepository = Depends(get_user_repo),
):
    """Create a new user."""
    import bcrypt
    
    # Hash password
    password_hash = bcrypt.hashpw(
        request.password.encode(),
        bcrypt.gensalt(rounds=12)
    ).decode()
    
    user_id = await user_repo.create_user(
        email=request.email,
        password_hash=password_hash,
        first_name=request.first_name,
        last_name=request.last_name,
    )
    
    # Audit log
    audit_logger = get_audit_logger()
    await audit_logger.log(
        event_type=AuditEventType.USER_CREATED,
        actor_id=token_payload.user_id if hasattr(token_payload, 'user_id') else None,
        actor_type="admin",
        target_type="user",
        target_id=user_id,
        action="create_user",
        action_status="success",
        data_summary=f"Created user {request.email} for application {application_id}",
        application_id=application_id,
    )
    
    return UserResponse(
        user_id=user_id,
        email=request.email,
        first_name=request.first_name,
        last_name=request.last_name,
        status="active",
        created_at=None,
    )


@router.get(
    "/{application_id}/users",
    response_model=UserListResponse,
    summary="List Users",
    description="List all users for the application",
)
async def list_users(
    application_id: UUID,
    pagination: PaginationParams = Depends(),
    token_payload: TokenPayload = Depends(RequireAuth),
    user_repo: PostgresqlUserRepository = Depends(get_user_repo),
):
    """List users by application."""
    result = await user_repo.list_by_application(application_id, pagination)
    
    items = [
        UserResponse(
            user_id=row["id"],
            email=row["email"],
            first_name=row["first_name"],
            last_name=row["last_name"],
            status=row["status"],
            created_at=None,
        )
        for row in result["items"]
    ]
    
    return UserListResponse(
        items=items,
        total_count=result["total_count"],
        limit=result["limit"],
        offset=result["offset"],
    )


@router.get(
    "/{application_id}/users/{user_id}",
    response_model=UserResponse,
    summary="Get User",
    description="Get user details",
)
async def get_user(
    application_id: UUID,
    user_id: UUID,
    token_payload: TokenPayload = Depends(RequireAuth),
    user_repo: PostgresqlUserRepository = Depends(get_user_repo),
):
    """Get user by ID."""
    user = await user_repo.get_by_id(user_id)
    
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )
    
    return UserResponse(
        user_id=user["user_id"],
        email=user["email"],
        first_name=user["first_name"],
        last_name=user["last_name"],
        status=user["status"],
        created_at=user["created_at"].isoformat() if user.get("created_at") else None,
    )


@router.patch(
    "/{application_id}/users/{user_id}/password",
    summary="Update User Password",
    description="Update user password",
)
async def update_user_password(
    application_id: UUID,
    user_id: UUID,
    request: UpdateUserPasswordRequest,
    token_payload: TokenPayload = Depends(RequireAuth),
    user_repo: PostgresqlUserRepository = Depends(get_user_repo),
):
    """Update user password."""
    import bcrypt
    
    # Check if user exists
    user = await user_repo.get_by_id(user_id)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )
    
    # Hash new password
    password_hash = bcrypt.hashpw(
        request.new_password.encode(),
        bcrypt.gensalt(rounds=12)
    ).decode()
    
    await user_repo.update_password(user_id, password_hash)
    
    # Audit log
    audit_logger = get_audit_logger()
    await audit_logger.log(
        event_type=AuditEventType.PASSWORD_CHANGE,
        actor_id=token_payload.user_id if hasattr(token_payload, 'user_id') else None,
        actor_type="admin",
        target_type="user",
        target_id=user_id,
        action="update_user_password",
        action_status="success",
        data_summary=f"Updated password for user {user_id}",
        application_id=application_id,
    )
    
    return {"message": "Password updated successfully"}


# =============================================================================
# Role Management Endpoints
# =============================================================================

@router.post(
    "/{application_id}/roles",
    response_model=RoleResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create Role",
    description="Create a new role with permissions",
)
async def create_role(
    application_id: UUID,
    request: CreateRoleRequest,
    token_payload: TokenPayload = Depends(RequireAuth),
    role_repo: PostgresqlRolePermissionRepository = Depends(get_role_repo),
):
    """Create a new role."""
    role_id = await role_repo.create_role(
        name=request.name,
        permissions=request.permissions,
    )
    
    # Audit log
    audit_logger = get_audit_logger()
    await audit_logger.log(
        event_type=AuditEventType.DATA_CREATED,
        actor_id=token_payload.user_id if hasattr(token_payload, 'user_id') else None,
        actor_type="admin",
        target_type="role",
        target_id=role_id,
        action="create_role",
        action_status="success",
        data_summary=f"Created role {request.name} with {len(request.permissions)} permissions",
        application_id=application_id,
    )
    
    return RoleResponse(
        role_id=role_id,
        role_name=request.name,
        permissions=request.permissions,
    )


@router.post(
    "/{application_id}/users/{user_id}/roles",
    summary="Assign Role to User",
    description="Assign a role to a user",
)
async def assign_role_to_user(
    application_id: UUID,
    user_id: UUID,
    request: AssignRoleRequest,
    token_payload: TokenPayload = Depends(RequireAuth),
    role_repo: PostgresqlRolePermissionRepository = Depends(get_role_repo),
):
    """Assign role to user."""
    await role_repo.assign_role_to_user(
        user_id=request.user_id,
        role_id=request.role_id,
        application_id=application_id,
    )
    
    # Audit log
    audit_logger = get_audit_logger()
    await audit_logger.log(
        event_type=AuditEventType.ROLE_ASSIGNED,
        actor_id=token_payload.user_id if hasattr(token_payload, 'user_id') else None,
        actor_type="admin",
        target_type="user",
        target_id=request.user_id,
        action="assign_role_to_user",
        action_status="success",
        data_summary=f"Assigned role {request.role_id} to user {request.user_id}",
        application_id=application_id,
    )
    
    return {"message": "Role assigned successfully"}


@router.get(
    "/{application_id}/users/{user_id}/permissions",
    response_model=UserPermissionsResponse,
    summary="Get User Permissions",
    description="Get all permissions for a user",
)
async def get_user_permissions(
    application_id: UUID,
    user_id: UUID,
    token_payload: TokenPayload = Depends(RequireAuth),
    role_repo: PostgresqlRolePermissionRepository = Depends(get_role_repo),
):
    """Get user permissions."""
    permissions = await role_repo.list_user_permissions(user_id, application_id)
    
    return UserPermissionsResponse(
        user_id=user_id,
        permissions=permissions,
    )


@router.post(
    "/{application_id}/permissions/check",
    summary="Check Permission",
    description="Check if user has a specific permission",
)
async def check_permission(
    application_id: UUID,
    user_id: UUID,
    permission: str,
    token_payload: TokenPayload = Depends(RequireAuth),
    role_repo: PostgresqlRolePermissionRepository = Depends(get_role_repo),
):
    """Check if user has permission."""
    has_permission = await role_repo.check_permission(
        user_id=user_id,
        permission=permission,
        application_id=application_id,
    )
    
    return {
        "user_id": user_id,
        "permission": permission,
        "has_permission": has_permission,
    }


# =============================================================================
# Configuration Store Endpoints
# =============================================================================

@router.post(
    "/{application_id}/config",
    response_model=ConfigurationResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Set Configuration",
    description="Set a configuration value",
)
async def set_configuration(
    application_id: UUID,
    request: SetConfigurationRequest,
    token_payload: TokenPayload = Depends(RequireAuth),
    config_repo: PostgresqlConfigurationStoreRepository = Depends(get_config_repo),
):
    """Set configuration value."""
    await config_repo.set_value(
        key=request.key,
        value=request.value,
        namespace=f"app:{application_id}:{request.namespace}",
        environment=request.environment,
        encrypted=request.encrypted,
    )
    
    # Audit log
    audit_logger = get_audit_logger()
    await audit_logger.log(
        event_type=AuditEventType.CONFIG_CHANGED,
        actor_id=token_payload.user_id if hasattr(token_payload, 'user_id') else None,
        actor_type="admin",
        target_type="configuration",
        action="set_configuration",
        action_status="success",
        data_summary=f"Set configuration {request.key} in namespace {request.namespace}",
        application_id=application_id,
    )
    
    return ConfigurationResponse(
        key=request.key,
        value=request.value,
        namespace=request.namespace,
        environment=request.environment,
        encrypted=request.encrypted,
    )


@router.get(
    "/{application_id}/config/{key}",
    response_model=ConfigurationResponse,
    summary="Get Configuration",
    description="Get a configuration value",
)
async def get_configuration(
    application_id: UUID,
    key: str,
    namespace: str = "default",
    environment: str = "production",
    token_payload: TokenPayload = Depends(RequireAuth),
    config_repo: PostgresqlConfigurationStoreRepository = Depends(get_config_repo),
):
    """Get configuration value."""
    value = await config_repo.get_value(
        key=key,
        namespace=f"app:{application_id}:{namespace}",
        environment=environment,
    )
    
    if value is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Configuration key not found",
        )
    
    return ConfigurationResponse(
        key=key,
        value=value,
        namespace=namespace,
        environment=environment,
        encrypted=False,
    )


@router.get(
    "/{application_id}/config",
    response_model=ConfigurationListResponse,
    summary="List Configuration",
    description="List all configuration values in a namespace",
)
async def list_configuration(
    application_id: UUID,
    namespace: str = "default",
    environment: str = "production",
    token_payload: TokenPayload = Depends(RequireAuth),
    config_repo: PostgresqlConfigurationStoreRepository = Depends(get_config_repo),
):
    """List configurations by namespace."""
    items = await config_repo.list_by_namespace(
        namespace=f"app:{application_id}:{namespace}",
        environment=environment,
    )
    
    return ConfigurationListResponse(
        namespace=namespace,
        environment=environment,
        items=items,
    )
