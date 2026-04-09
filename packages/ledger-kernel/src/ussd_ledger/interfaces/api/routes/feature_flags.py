"""Feature flag API routes.

Provides endpoints for feature flag management and evaluation.
"""

from decimal import Decimal
from typing import Any, Dict, List, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status

from ussd_ledger.domain.ports.auth import AuthContext
from ussd_ledger.interfaces.api.dependencies import get_auth_context, get_container
from ussd_ledger.infrastructure.security.auth import TokenPayload
from ussd_ledger.interfaces.api.middleware.auth import RequireAuth
from ussd_ledger.infrastructure.observability.audit_logger import (
    AuditLogger,
    AuditEventType,
    get_audit_logger,
)

router = APIRouter(tags=["Feature Flags"])


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_feature_flag(
    flag_key: str,
    flag_name: str,
    description: Optional[str] = None,
    default_value: bool = False,
    rules: Optional[List[Dict[str, Any]]] = None,
    targeting: Optional[Dict[str, Any]] = None,
    is_active: bool = True,
    application_id: Optional[UUID] = None,
    auth: AuthContext = Depends(get_auth_context),
    container = Depends(get_container),
    token_payload: TokenPayload = Depends(RequireAuth),
):
    """Create new feature flag."""
    repo = container.feature_flag_repository()
    
    # Prefix flag_key with application_id for multi-tenancy
    if application_id:
        flag_key = f"app:{application_id}:{flag_key}"
    
    flag_id = await repo.create_flag(
        flag_key=flag_key,
        flag_name=flag_name,
        description=description,
        default_value=default_value,
        rules=rules,
        targeting=targeting,
        is_active=is_active,
    )
    
    # Audit log
    audit_logger = get_audit_logger()
    await audit_logger.log(
        event_type=AuditEventType.DATA_CREATED,
        actor_id=token_payload.user_id if hasattr(token_payload, 'user_id') else None,
        actor_type="admin",
        target_type="feature_flag",
        target_id=flag_id,
        action="create_feature_flag",
        action_status="success",
        data_summary=f"Created feature flag: {flag_key}",
        application_id=application_id,
    )
    
    return {
        "flag_id": str(flag_id),
        "flag_key": flag_key,
        "status": "created",
    }


@router.get("/{flag_key}")
async def get_feature_flag(
    flag_key: str,
    include_inactive: bool = False,
    application_id: Optional[UUID] = None,
    auth: AuthContext = Depends(get_auth_context),
    container = Depends(get_container),
):
    """Get feature flag details."""
    repo = container.feature_flag_repository()
    
    # Prefix flag_key with application_id for multi-tenancy
    if application_id:
        flag_key = f"app:{application_id}:{flag_key}"
    
    flag = await repo.get_flag(flag_key, include_inactive)
    if not flag:
        raise HTTPException(status_code=404, detail="Flag not found")
    return flag


@router.get("")
async def list_feature_flags(
    is_active: Optional[bool] = True,
    application_id: Optional[UUID] = None,
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
    auth: AuthContext = Depends(get_auth_context),
    container = Depends(get_container),
):
    """List feature flags."""
    repo = container.feature_flag_repository()
    from ussd_ledger.domain.ports.repositories import Pagination
    pagination = Pagination(limit=limit, offset=offset)
    result = await repo.list_flags(is_active=is_active, pagination=pagination)
    
    # Filter by application_id if provided
    if application_id:
        prefix = f"app:{application_id}:"
        result.items = [f for f in result.items if f.get("flag_key", "").startswith(prefix)]
    
    return result


@router.post("/{flag_key}/evaluate")
async def evaluate_feature_flag(
    flag_key: str,
    context: Optional[Dict[str, Any]] = None,
    auth: AuthContext = Depends(get_auth_context),
    container = Depends(get_container),
):
    """Evaluate feature flag for context."""
    repo = container.feature_flag_repository()
    result = await repo.evaluate_flag(flag_key, context)
    return {
        "flag_key": flag_key,
        "result": result,
        "context": context,
    }


@router.post("/evaluate/batch")
async def evaluate_feature_flags(
    flag_keys: List[str],
    context: Optional[Dict[str, Any]] = None,
    auth: AuthContext = Depends(get_auth_context),
    container = Depends(get_container),
):
    """Evaluate multiple feature flags."""
    repo = container.feature_flag_repository()
    results = await repo.evaluate_flags(flag_keys, context)
    return {
        "results": results,
        "context": context,
    }


@router.patch("/{flag_key}")
async def update_feature_flag(
    flag_key: str,
    flag_name: Optional[str] = None,
    description: Optional[str] = None,
    default_value: Optional[bool] = None,
    rules: Optional[List[Dict[str, Any]]] = None,
    targeting: Optional[Dict[str, Any]] = None,
    is_active: Optional[bool] = None,
    application_id: Optional[UUID] = None,
    auth: AuthContext = Depends(get_auth_context),
    container = Depends(get_container),
    token_payload: TokenPayload = Depends(RequireAuth),
):
    """Update feature flag."""
    repo = container.feature_flag_repository()
    
    # Prefix flag_key with application_id for multi-tenancy
    if application_id:
        flag_key = f"app:{application_id}:{flag_key}"
    
    updated = await repo.update_flag(
        flag_key=flag_key,
        flag_name=flag_name,
        description=description,
        default_value=default_value,
        rules=rules,
        targeting=targeting,
        is_active=is_active,
    )
    if not updated:
        raise HTTPException(status_code=404, detail="Flag not found")
    
    # Audit log
    audit_logger = get_audit_logger()
    await audit_logger.log(
        event_type=AuditEventType.DATA_UPDATED,
        actor_id=token_payload.user_id if hasattr(token_payload, 'user_id') else None,
        actor_type="admin",
        target_type="feature_flag",
        action="update_feature_flag",
        action_status="success",
        data_summary=f"Updated feature flag: {flag_key}",
        application_id=application_id,
    )
    
    return {"status": "updated"}


@router.post("/{flag_key}/toggle")
async def toggle_feature_flag(
    flag_key: str,
    value: bool,
    application_id: Optional[UUID] = None,
    auth: AuthContext = Depends(get_auth_context),
    container = Depends(get_container),
    token_payload: TokenPayload = Depends(RequireAuth),
):
    """Toggle feature flag value."""
    repo = container.feature_flag_repository()
    
    # Prefix flag_key with application_id for multi-tenancy
    if application_id:
        flag_key = f"app:{application_id}:{flag_key}"
    
    updated = await repo.toggle_flag(flag_key, value)
    if not updated:
        raise HTTPException(status_code=404, detail="Flag not found")
    
    # Audit log
    audit_logger = get_audit_logger()
    await audit_logger.log(
        event_type=AuditEventType.DATA_UPDATED,
        actor_id=token_payload.user_id if hasattr(token_payload, 'user_id') else None,
        actor_type="admin",
        target_type="feature_flag",
        action="toggle_feature_flag",
        action_status="success",
        data_summary=f"Toggled feature flag {flag_key} to {value}",
        application_id=application_id,
    )
    
    return {"flag_key": flag_key, "value": value}


@router.delete("/{flag_key}")
async def delete_feature_flag(
    flag_key: str,
    application_id: Optional[UUID] = None,
    auth: AuthContext = Depends(get_auth_context),
    container = Depends(get_container),
    token_payload: TokenPayload = Depends(RequireAuth),
):
    """Soft delete feature flag."""
    repo = container.feature_flag_repository()
    
    # Prefix flag_key with application_id for multi-tenancy
    if application_id:
        flag_key = f"app:{application_id}:{flag_key}"
    
    deleted = await repo.delete_flag(flag_key)
    if not deleted:
        raise HTTPException(status_code=404, detail="Flag not found")
    
    # Audit log
    audit_logger = get_audit_logger()
    await audit_logger.log(
        event_type=AuditEventType.DATA_DELETED,
        actor_id=token_payload.user_id if hasattr(token_payload, 'user_id') else None,
        actor_type="admin",
        target_type="feature_flag",
        action="delete_feature_flag",
        action_status="success",
        data_summary=f"Deleted feature flag: {flag_key}",
        application_id=application_id,
    )
    
    return {"status": "deleted"}


@router.get("/{flag_key}/stats")
async def get_flag_stats(
    flag_key: str,
    hours: int = Query(24, ge=1, le=168),
    application_id: Optional[UUID] = None,
    auth: AuthContext = Depends(get_auth_context),
    container = Depends(get_container),
):
    """Get feature flag evaluation statistics."""
    repo = container.feature_flag_repository()
    
    # Prefix flag_key with application_id for multi-tenancy
    if application_id:
        flag_key = f"app:{application_id}:{flag_key}"
    
    return await repo.get_evaluation_stats(flag_key, hours)



