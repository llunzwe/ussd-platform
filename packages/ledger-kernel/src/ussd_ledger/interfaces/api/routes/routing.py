"""USSD Routing API routes - Shortcode Routing and Menu Configuration.

This module provides enterprise-grade endpoints for:
- Shortcode routing rule management
- Menu configuration and versioning
- Routing metrics and circuit breaker status

Security Features:
- JWT authentication required
- RLS (Row Level Security) via application context
- Input validation
- Audit logging

Architecture:
- Circuit breaker pattern for fault tolerance
- Menu versioning for zero-downtime updates
- Operator-specific routing
- Priority-based route selection

Example Flow:
    1. Create routing rule: *123# -> Application A
    2. Create menu configuration with version
    3. USSD requests are routed based on shortcode
    4. Circuit breaker opens if app is unhealthy
    5. Menu versions can be rolled back instantly
"""

from typing import Any, Dict, List, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field

from ussd_ledger.domain.ports.repositories import Pagination
from ussd_ledger.infrastructure.persistence.postgresql.routing_repositories import (
    PostgresqlMenuConfigurationRepository,
    PostgresqlShortcodeRoutingRepository,
)
from ussd_ledger.infrastructure.security.auth import TokenPayload
from ussd_ledger.interfaces.api.dependencies import Container, get_container
from ussd_ledger.interfaces.api.middleware.auth import RequireAuth, require_scope

router = APIRouter(tags=["USSD Routing"])


# =============================================================================
# Shortcode Routing Models
# =============================================================================

class CreateRouteRequest(BaseModel):
    """Create routing rule request.
    
    Example:
        {
            "ussd_pattern": "*123#",
            "operator_codes": ["SAF", "MTN"],
            "priority": 100,
            "is_active": true
        }
    """
    
    ussd_pattern: str = Field(
        ..., 
        min_length=3, 
        max_length=50, 
        description="USSD pattern (e.g., *123#, *384*1#)",
        examples=["*123#", "*384*1#", "*713*1234"]
    )
    operator_codes: List[str] = Field(
        default_factory=lambda: ["*"], 
        description="List of operator codes or [*] for all"
    )
    priority: int = Field(
        100, 
        ge=1, 
        le=1000, 
        description="Routing priority (lower = higher priority)"
    )
    is_active: bool = Field(True, description="Whether route is active")
    metadata: Optional[Dict[str, Any]] = Field(None, description="Additional metadata")


class RouteResponse(BaseModel):
    """Routing rule response."""
    
    routing_id: UUID = Field(..., description="Unique routing rule ID")
    ussd_pattern: str = Field(..., description="USSD pattern")
    application_id: UUID = Field(..., description="Application ID")
    operator_codes: List[str] = Field(..., description="Operator codes")
    priority: int = Field(..., description="Priority")
    is_active: bool = Field(..., description="Whether active")
    circuit_breaker_state: str = Field(..., description="Circuit breaker state")
    created_at: Optional[str] = Field(None, description="Creation timestamp")


class RouteListResponse(BaseModel):
    """Route list response."""
    
    items: List[RouteResponse] = Field(..., description="List of routes")
    total_count: int = Field(..., description="Total count")


class UpdateCircuitBreakerRequest(BaseModel):
    """Update circuit breaker request."""
    
    state: str = Field(
        ..., 
        pattern="^(closed|open|half_open)$",
        description="Circuit breaker state: closed, open, half_open"
    )
    reason: Optional[str] = Field(None, description="Reason for state change")


class RouteMetricsResponse(BaseModel):
    """Route metrics response."""
    
    routing_id: UUID = Field(..., description="Routing rule ID")
    total_requests: int = Field(..., description="Total requests")
    successful: int = Field(..., description="Successful requests")
    failed: int = Field(..., description="Failed requests")
    success_rate: float = Field(..., description="Success rate (0-1)")
    avg_response_time: float = Field(..., description="Average response time (ms)")
    p95_response_time: float = Field(..., description="95th percentile response time (ms)")


# =============================================================================
# Menu Configuration Models
# =============================================================================

class MenuOption(BaseModel):
    """Menu option definition.
    
    Example:
        {
            "key": "1",
            "label": "Check Balance",
            "action": "check_balance"
        }
    """
    
    key: str = Field(..., description="Option key (e.g., '1', '2')")
    label: str = Field(..., description="Display label")
    action: str = Field(..., description="Action to perform")


class MenuDefinition(BaseModel):
    """Menu definition.
    
    Example:
        {
            "id": "main_menu",
            "title": "Welcome",
            "type": "options",
            "options": [...]
        }
    """
    
    id: str = Field(..., description="Menu ID")
    title: str = Field(..., description="Menu title")
    type: str = Field("options", description="Menu type: options, input, display")
    options: Optional[List[MenuOption]] = Field(None, description="Menu options")
    content: Optional[str] = Field(None, description="Content for display menus")
    footer: Optional[str] = Field(None, description="Menu footer")


class CreateMenuRequest(BaseModel):
    """Create menu configuration request.
    
    Example:
        {
            "menu_name": "Main Menu",
            "menu_code": "main_menu",
            "menu_tree": {...},
            "languages": ["en", "sw"]
        }
    """
    
    menu_name: str = Field(
        ..., 
        min_length=3, 
        max_length=100,
        description="Menu name"
    )
    menu_code: str = Field(
        ..., 
        min_length=3, 
        max_length=50, 
        description="Unique menu code"
    )
    menu_tree: Dict[str, Any] = Field(..., description="Menu tree structure")
    languages: List[str] = Field(
        default_factory=lambda: ["en"],
        description="Supported languages"
    )


class MenuResponse(BaseModel):
    """Menu configuration response."""
    
    menu_id: UUID = Field(..., description="Menu ID")
    application_id: UUID = Field(..., description="Application ID")
    menu_name: str = Field(..., description="Menu name")
    menu_code: str = Field(..., description="Menu code")
    version: int = Field(..., description="Version number")
    is_active: bool = Field(..., description="Whether active")
    languages: List[str] = Field(..., description="Supported languages")
    created_at: Optional[str] = Field(None, description="Creation timestamp")
    updated_at: Optional[str] = Field(None, description="Update timestamp")


class MenuDetailResponse(MenuResponse):
    """Menu detail response with tree."""
    
    menu_tree: Dict[str, Any] = Field(..., description="Menu tree structure")


class MenuListResponse(BaseModel):
    """Menu list response."""
    
    items: List[MenuResponse] = Field(..., description="List of menus")


class UpdateMenuRequest(BaseModel):
    """Update menu request (creates new version).
    
    Example:
        {
            "menu_tree": {...},
            "languages": ["en", "sw", "fr"]
        }
    """
    
    menu_tree: Dict[str, Any] = Field(..., description="Updated menu tree")
    languages: Optional[List[str]] = Field(None, description="Updated languages")


# =============================================================================
# Dependency Injection
# =============================================================================

def get_routing_repo(
    container: Container = Depends(get_container),
) -> PostgresqlShortcodeRoutingRepository:
    """Get routing repository."""
    if not container.db_pool:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database not initialized",
        )
    return PostgresqlShortcodeRoutingRepository(container.db_pool)


def get_menu_repo(
    container: Container = Depends(get_container),
) -> PostgresqlMenuConfigurationRepository:
    """Get menu configuration repository."""
    if not container.db_pool:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database not initialized",
        )
    return PostgresqlMenuConfigurationRepository(container.db_pool)


# =============================================================================
# Shortcode Routing Endpoints
# =============================================================================

@router.post(
    "/routes",
    response_model=RouteResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create Routing Rule",
    description="Create a new USSD shortcode routing rule",
    dependencies=[Depends(require_scope("routing:write"))],
)
async def create_route(
    application_id: UUID,
    request: CreateRouteRequest,
    token_payload: TokenPayload = Depends(RequireAuth),
    repo: PostgresqlShortcodeRoutingRepository = Depends(get_routing_repo),
):
    """
    Create a routing rule that maps a USSD pattern to an application.
    
    **Authentication:** Requires JWT with `routing:write` scope
    
    **Pattern Examples:**
    - `*123#` - Exact match
    - `*123*` - Prefix match (any sub-code)
    - `*384*1#` - Specific service code
    
    **Priority:**
    - Lower numbers = higher priority
    - Used when multiple patterns match
    
    **Operators:**
    - `["*"]` - All operators
    - `["SAF", "MTN"]` - Specific operators only
    """
    routing_id = await repo.create_route(
        ussd_pattern=request.ussd_pattern,
        application_id=application_id,
        operator_codes=request.operator_codes,
        priority=request.priority,
        is_active=request.is_active,
        metadata=request.metadata,
    )
    
    return RouteResponse(
        routing_id=routing_id,
        ussd_pattern=request.ussd_pattern,
        application_id=application_id,
        operator_codes=request.operator_codes,
        priority=request.priority,
        is_active=request.is_active,
        circuit_breaker_state="closed",
        created_at=None,
    )


@router.get(
    "/routes",
    response_model=RouteListResponse,
    summary="List Routing Rules",
    description="List USSD routing rules with optional filtering",
    dependencies=[Depends(require_scope("routing:read"))],
)
async def list_routes(
    application_id: Optional[UUID] = None,
    is_active: Optional[bool] = None,
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
    token_payload: TokenPayload = Depends(RequireAuth),
    repo: PostgresqlShortcodeRoutingRepository = Depends(get_routing_repo),
):
    """
    List routing rules with pagination and filtering.
    
    **Authentication:** Requires JWT with `routing:read` scope
    
    **Filters:**
    - application_id: Filter by application
    - is_active: Filter by active status
    
    **Pagination:**
    - limit: Results per page (1-100)
    - offset: Skip N results
    """
    pagination = Pagination(limit=limit, offset=offset)
    
    result = await repo.list_routes(
        application_id=application_id,
        is_active=is_active,
        pagination=pagination,
    )
    
    items = [
        RouteResponse(
            routing_id=row["routing_id"],
            ussd_pattern=row["ussd_pattern"],
            application_id=row["application_id"],
            operator_codes=row["operator_codes"],
            priority=row["priority"],
            is_active=row["is_active"],
            circuit_breaker_state=row.get("circuit_breaker_state", "closed"),
            created_at=row["created_at"].isoformat() if row.get("created_at") else None,
        )
        for row in result.items
    ]
    
    return RouteListResponse(
        items=items,
        total_count=result.total_count,
    )


@router.get(
    "/routes/{routing_id}/metrics",
    response_model=RouteMetricsResponse,
    summary="Get Route Metrics",
    description="Get routing metrics for circuit breaker analysis",
    dependencies=[Depends(require_scope("routing:read"))],
)
async def get_route_metrics(
    routing_id: UUID,
    hours: int = Query(24, ge=1, le=168),
    token_payload: TokenPayload = Depends(RequireAuth),
    repo: PostgresqlShortcodeRoutingRepository = Depends(get_routing_repo),
):
    """
    Get routing metrics for the specified time period.
    
    **Authentication:** Requires JWT with `routing:read` scope
    
    **Metrics:**
    - Total requests
    - Success/failure counts
    - Success rate
    - Response times (avg, p95)
    
    **Circuit Breaker:**
    - Used to determine when to open circuit
    - Thresholds configurable per route
    """
    metrics = await repo.get_route_metrics(routing_id, hours)
    
    return RouteMetricsResponse(
        routing_id=routing_id,
        total_requests=metrics["total_requests"],
        successful=metrics["successful"],
        failed=metrics["failed"],
        success_rate=metrics["success_rate"],
        avg_response_time=metrics["avg_response_time"],
        p95_response_time=metrics["p95_response_time"],
    )


@router.patch(
    "/routes/{routing_id}/circuit-breaker",
    summary="Update Circuit Breaker",
    description="Manually update circuit breaker state",
    dependencies=[Depends(require_scope("routing:admin"))],
)
async def update_circuit_breaker(
    routing_id: UUID,
    request: UpdateCircuitBreakerRequest,
    token_payload: TokenPayload = Depends(RequireAuth),
    repo: PostgresqlShortcodeRoutingRepository = Depends(get_routing_repo),
):
    """
    Update circuit breaker state for a routing rule.
    
    **Authentication:** Requires JWT with `routing:admin` scope
    
    **States:**
    - `closed`: Normal operation (requests pass through)
    - `open`: Route disabled due to failures
    - `half_open`: Testing if route has recovered
    
    **Use Cases:**
    - Manual failover during maintenance
    - Emergency shutdown
    - Recovery testing
    """
    await repo.update_circuit_breaker(
        routing_id=routing_id,
        state=request.state,
        reason=request.reason,
    )
    
    return {
        "routing_id": routing_id,
        "state": request.state,
        "reason": request.reason,
        "message": f"Circuit breaker updated to {request.state}",
    }


# =============================================================================
# Menu Configuration Endpoints
# =============================================================================

@router.post(
    "/menus",
    response_model=MenuResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create Menu",
    description="Create a new USSD menu configuration",
    dependencies=[Depends(require_scope("menu:write"))],
)
async def create_menu(
    application_id: UUID,
    request: CreateMenuRequest,
    token_payload: TokenPayload = Depends(RequireAuth),
    repo: PostgresqlMenuConfigurationRepository = Depends(get_menu_repo),
):
    """
    Create a menu configuration for an application.
    
    **Authentication:** Requires JWT with `menu:write` scope
    
    **Menu Trees:**
    Define the USSD navigation structure with:
    - Menu states (pages)
    - Options and actions
    - Input validation
    - Multi-language support
    
    **Versioning:**
    - Initial version is 1
    - Updates create new versions
    - Old versions preserved for active sessions
    
    **Example Menu Tree:**
    ```json
    {
        "main_menu": {
            "type": "options",
            "title": "Welcome",
            "options": [
                {"key": "1", "label": "Check Balance", "action": "balance"},
                {"key": "2", "label": "Send Money", "action": "send_money"}
            ]
        }
    }
    ```
    """
    menu_id = await repo.create_menu(
        application_id=application_id,
        menu_name=request.menu_name,
        menu_code=request.menu_code,
        menu_tree=request.menu_tree,
        languages=request.languages,
    )
    
    return MenuResponse(
        menu_id=menu_id,
        application_id=application_id,
        menu_name=request.menu_name,
        menu_code=request.menu_code,
        version=1,
        is_active=True,
        languages=request.languages,
        created_at=None,
        updated_at=None,
    )


@router.get(
    "/menus",
    response_model=MenuListResponse,
    summary="List Menus",
    description="List menu configurations for an application",
    dependencies=[Depends(require_scope("menu:read"))],
)
async def list_menus(
    application_id: UUID,
    token_payload: TokenPayload = Depends(RequireAuth),
    repo: PostgresqlMenuConfigurationRepository = Depends(get_menu_repo),
):
    """
    List all menus for an application.
    
    **Authentication:** Requires JWT with `menu:read` scope
    
    Returns all menu configurations with metadata.
    Use `/menus/{menu_id}` to get full menu tree.
    """
    menus = await repo.list_menus_by_application(application_id)
    
    items = [
        MenuResponse(
            menu_id=menu.menu_id,
            application_id=menu.application_id,
            menu_name=menu.menu_name,
            menu_code=menu.menu_code,
            version=menu.version,
            is_active=menu.is_active,
            languages=menu.languages,
            created_at=menu.created_at.isoformat() if menu.created_at else None,
            updated_at=menu.updated_at.isoformat() if menu.updated_at else None,
        )
        for menu in menus
    ]
    
    return MenuListResponse(items=items)


@router.get(
    "/menus/{menu_id}",
    response_model=MenuDetailResponse,
    summary="Get Menu",
    description="Get menu configuration details",
    dependencies=[Depends(require_scope("menu:read"))],
)
async def get_menu(
    menu_id: UUID,
    version: Optional[int] = None,
    token_payload: TokenPayload = Depends(RequireAuth),
    repo: PostgresqlMenuConfigurationRepository = Depends(get_menu_repo),
):
    """
    Get menu configuration by ID.
    
    **Authentication:** Requires JWT with `menu:read` scope
    
    **Version:**
    - Omit for latest version
    - Specify number for specific version
    
    Returns complete menu tree and metadata.
    """
    menu = await repo.get_menu(menu_id, version)
    
    if not menu:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Menu not found",
        )
    
    return MenuDetailResponse(
        menu_id=menu.menu_id,
        application_id=menu.application_id,
        menu_name=menu.menu_name,
        menu_code=menu.menu_code,
        version=menu.version,
        is_active=menu.is_active,
        languages=menu.languages,
        created_at=menu.created_at.isoformat() if menu.created_at else None,
        updated_at=menu.updated_at.isoformat() if menu.updated_at else None,
        menu_tree=menu.menu_tree,
    )


@router.get(
    "/menus/by-code/{menu_code}",
    response_model=MenuDetailResponse,
    summary="Get Menu by Code",
    description="Get menu configuration by code",
    dependencies=[Depends(require_scope("menu:read"))],
)
async def get_menu_by_code(
    menu_code: str,
    application_id: UUID,
    token_payload: TokenPayload = Depends(RequireAuth),
    repo: PostgresqlMenuConfigurationRepository = Depends(get_menu_repo),
):
    """
    Get menu configuration by code.
    
    **Authentication:** Requires JWT with `menu:read` scope
    
    Alternative to getting menu by ID.
    Useful when you know the menu_code but not the ID.
    """
    menu = await repo.get_menu_by_code(menu_code, application_id)
    
    if not menu:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Menu not found",
        )
    
    return MenuDetailResponse(
        menu_id=menu.menu_id,
        application_id=menu.application_id,
        menu_name=menu.menu_name,
        menu_code=menu.menu_code,
        version=menu.version,
        is_active=menu.is_active,
        languages=menu.languages,
        created_at=menu.created_at.isoformat() if menu.created_at else None,
        updated_at=menu.updated_at.isoformat() if menu.updated_at else None,
        menu_tree=menu.menu_tree,
    )


@router.put(
    "/menus/{menu_id}",
    response_model=MenuResponse,
    summary="Update Menu",
    description="Update menu configuration (creates new version)",
    dependencies=[Depends(require_scope("menu:write"))],
)
async def update_menu(
    menu_id: UUID,
    request: UpdateMenuRequest,
    token_payload: TokenPayload = Depends(RequireAuth),
    repo: PostgresqlMenuConfigurationRepository = Depends(get_menu_repo),
):
    """
    Update menu configuration.
    
    **Authentication:** Requires JWT with `menu:write` scope
    
    **Versioning:**
    - Creates new version automatically
    - Old version preserved for active sessions
    - Zero-downtime updates
    
    **Rollback:**
    - Use `/menus/{menu_id}/activate` to activate old version
    - Instant rollback capability
    
    **Best Practices:**
    - Test new versions before activating
    - Keep old versions for rollback
    - Document menu changes
    """
    menu = await repo.get_menu(menu_id)
    if not menu:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Menu not found",
        )
    
    new_version = await repo.update_menu(
        menu_id=menu_id,
        menu_tree=request.menu_tree,
        languages=request.languages or menu.languages,
    )
    
    return MenuResponse(
        menu_id=menu.menu_id,
        application_id=menu.application_id,
        menu_name=menu.menu_name,
        menu_code=menu.menu_code,
        version=new_version,
        is_active=True,
        languages=request.languages or menu.languages,
        created_at=menu.created_at.isoformat() if menu.created_at else None,
        updated_at=None,
    )


@router.post(
    "/menus/{menu_id}/activate",
    summary="Activate Menu Version",
    description="Activate a specific menu version",
    dependencies=[Depends(require_scope("menu:admin"))],
)
async def activate_menu_version(
    menu_id: UUID,
    version: int,
    token_payload: TokenPayload = Depends(RequireAuth),
    repo: PostgresqlMenuConfigurationRepository = Depends(get_menu_repo),
):
    """
    Activate a specific menu version.
    
    **Authentication:** Requires JWT with `menu:admin` scope
    
    **Use Cases:**
    - Rollback to previous version
    - A/B testing
    - Hotfix deployment
    
    **Effects:**
    - New sessions use activated version
    - Existing sessions continue with their version
    - Instant switchover
    """
    await repo.activate_version(menu_id, version)
    
    return {
        "menu_id": menu_id,
        "version": version,
        "message": f"Menu version {version} activated",
    }


@router.delete(
    "/menus/{menu_id}",
    summary="Delete Menu",
    description="Soft delete a menu configuration",
    dependencies=[Depends(require_scope("menu:admin"))],
)
async def delete_menu(
    menu_id: UUID,
    token_payload: TokenPayload = Depends(RequireAuth),
    repo: PostgresqlMenuConfigurationRepository = Depends(get_menu_repo),
):
    """
    Soft delete a menu configuration.
    
    **Authentication:** Requires JWT with `menu:admin` scope
    
    **Soft Delete:**
    - Marks as deleted but preserves data
    - Existing sessions continue to work
    - Can be restored if needed
    """
    await repo.delete_menu(menu_id)
    
    return {
        "menu_id": menu_id,
        "deleted": True,
        "message": "Menu soft-deleted successfully",
    }


@router.get(
    "/resolve",
    summary="Resolve Shortcode",
    description="Resolve a USSD shortcode to an application",
    dependencies=[Depends(require_scope("routing:read"))],
)
async def resolve_shortcode(
    shortcode: str,
    operator_code: Optional[str] = None,
    token_payload: TokenPayload = Depends(RequireAuth),
    repo: PostgresqlShortcodeRoutingRepository = Depends(get_routing_repo),
):
    """
    Resolve a USSD shortcode to an application.
    
    **Authentication:** Requires JWT with `routing:read` scope
    
    **Resolution Logic:**
    1. Match by pattern (exact > prefix)
    2. Filter by operator code
    3. Select by priority (lowest number wins)
    4. Check circuit breaker state
    
    **Use Cases:**
    - Debug routing issues
    - Test new routes
    - Monitor routing health
    """
    route = await repo.resolve_route(shortcode, operator_code)
    
    if not route:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No route found for shortcode",
        )
    
    return {
        "shortcode": shortcode,
        "operator_code": operator_code,
        "route": {
            "routing_id": route["routing_id"],
            "application_id": route["application_id"],
            "ussd_pattern": route["ussd_pattern"],
            "circuit_breaker_state": route.get("circuit_breaker_state", "closed"),
        },
        "resolved": True,
    }
