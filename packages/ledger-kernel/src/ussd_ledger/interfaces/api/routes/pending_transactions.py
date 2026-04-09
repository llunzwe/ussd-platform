"""Pending USSD transaction API routes.

Provides endpoints for managing pending USSD transactions.
"""

from decimal import Decimal
from datetime import datetime, timedelta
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

router = APIRouter(tags=["Pending Transactions"])


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_pending_transaction(
    session_id: UUID,
    msisdn: str,
    transaction_type: str,
    amount: Decimal,
    currency_code: str = "KES",
    recipient_msisdn: Optional[str] = None,
    recipient_account: Optional[str] = None,
    description: Optional[str] = None,
    confirmation_code: Optional[str] = None,
    expires_at: Optional[datetime] = None,
    application_id: Optional[UUID] = None,
    auth: AuthContext = Depends(get_auth_context),
    container = Depends(get_container),
    token_payload: TokenPayload = Depends(RequireAuth),
):
    """Create pending USSD transaction."""
    repo = container.pending_ussd_transaction_repository()
    
    # Set default expiration to 5 minutes if not provided
    if expires_at is None:
        expires_at = datetime.utcnow() + timedelta(minutes=5)
    
    tx_id = await repo.create_pending_transaction(
        session_id=session_id,
        msisdn=msisdn,
        transaction_type=transaction_type,
        amount=amount,
        currency_code=currency_code,
        recipient_msisdn=recipient_msisdn,
        recipient_account=recipient_account,
        description=description,
        confirmation_code=confirmation_code,
        expires_at=expires_at,
        application_id=application_id,
    )
    
    # Log event
    event_repo = container.pending_tx_event_repository()
    await event_repo.log_event(
        pending_tx_id=tx_id,
        event_type="created",
        event_data={
            "amount": str(amount),
            "currency_code": currency_code,
            "transaction_type": transaction_type,
        },
        triggered_by="system",
    )
    
    # Audit log
    audit_logger = get_audit_logger()
    await audit_logger.log(
        event_type=AuditEventType.TRANSACTION_CREATED,
        actor_id=token_payload.user_id if hasattr(token_payload, 'user_id') else None,
        actor_type="user",
        target_type="pending_transaction",
        target_id=tx_id,
        action="create_pending_transaction",
        action_status="success",
        data_summary=f"Created pending {transaction_type} of {amount} {currency_code} for {msisdn}",
        application_id=application_id,
        session_id=str(session_id),
    )
    
    return {
        "pending_tx_id": str(tx_id),
        "status": "pending",
        "expires_at": expires_at.isoformat(),
    }


@router.get("/{pending_tx_id}")
async def get_pending_transaction(
    pending_tx_id: UUID,
    include_expired: bool = False,
    auth: AuthContext = Depends(get_auth_context),
    container = Depends(get_container),
):
    """Get pending transaction by ID."""
    repo = container.pending_ussd_transaction_repository()
    tx = await repo.get_by_id(pending_tx_id, include_expired)
    if not tx:
        raise HTTPException(status_code=404, detail="Transaction not found")
    return tx


@router.post("/{pending_tx_id}/confirm")
async def confirm_pending_transaction(
    pending_tx_id: UUID,
    confirmed_by: Optional[str] = None,
    auth: AuthContext = Depends(get_auth_context),
    container = Depends(get_container),
    token_payload: TokenPayload = Depends(RequireAuth),
):
    """Confirm pending transaction (MNO callback simulation)."""
    repo = container.pending_ussd_transaction_repository()
    
    # Get transaction details for audit
    tx = await repo.get_by_id(pending_tx_id)
    if not tx:
        raise HTTPException(
            status_code=404,
            detail="Transaction not found"
        )
    
    confirmed = await repo.confirm_transaction(pending_tx_id, confirmed_by)
    if not confirmed:
        raise HTTPException(
            status_code=400,
            detail="Transaction already processed, or expired"
        )
    
    # Log event
    event_repo = container.pending_tx_event_repository()
    await event_repo.log_event(
        pending_tx_id=pending_tx_id,
        event_type="confirmed",
        event_data={"confirmed_by": confirmed_by},
        triggered_by=confirmed_by or "system",
    )
    
    # Audit log
    audit_logger = get_audit_logger()
    await audit_logger.log(
        event_type=AuditEventType.TRANSACTION_CONFIRMED,
        actor_id=token_payload.user_id if hasattr(token_payload, 'user_id') else None,
        actor_type="system",
        target_type="pending_transaction",
        target_id=pending_tx_id,
        action="confirm_pending_transaction",
        action_status="success",
        data_summary=f"Confirmed pending transaction {pending_tx_id}",
        application_id=tx.get("application_id"),
        session_id=str(tx.get("session_id")),
    )
    
    return {"status": "confirmed", "pending_tx_id": str(pending_tx_id)}


@router.post("/{pending_tx_id}/cancel")
async def cancel_pending_transaction(
    pending_tx_id: UUID,
    reason: Optional[str] = None,
    auth: AuthContext = Depends(get_auth_context),
    container = Depends(get_container),
    token_payload: TokenPayload = Depends(RequireAuth),
):
    """Cancel pending transaction."""
    repo = container.pending_ussd_transaction_repository()
    
    # Get transaction details for audit
    tx = await repo.get_by_id(pending_tx_id)
    if not tx:
        raise HTTPException(status_code=404, detail="Transaction not found")
    
    cancelled = await repo.cancel_transaction(pending_tx_id, reason)
    if not cancelled:
        raise HTTPException(status_code=400, detail="Transaction already processed")
    
    # Log event
    event_repo = container.pending_tx_event_repository()
    await event_repo.log_event(
        pending_tx_id=pending_tx_id,
        event_type="cancelled",
        event_data={"reason": reason},
        triggered_by="user",
    )
    
    # Audit log
    audit_logger = get_audit_logger()
    await audit_logger.log(
        event_type=AuditEventType.TRANSACTION_FAILED,
        actor_id=token_payload.user_id if hasattr(token_payload, 'user_id') else None,
        actor_type="user",
        target_type="pending_transaction",
        target_id=pending_tx_id,
        action="cancel_pending_transaction",
        action_status="success",
        data_summary=f"Cancelled pending transaction {pending_tx_id}. Reason: {reason}",
        application_id=tx.get("application_id"),
        session_id=str(tx.get("session_id")),
    )
    
    return {"status": "cancelled", "pending_tx_id": str(pending_tx_id)}


@router.post("/verify-confirmation")
async def verify_confirmation(
    msisdn: str,
    confirmation_code: str,
    auth: AuthContext = Depends(get_auth_context),
    container = Depends(get_container),
):
    """Verify confirmation code for MSISDN."""
    repo = container.pending_ussd_transaction_repository()
    tx = await repo.get_by_confirmation_code(msisdn, confirmation_code)
    if not tx:
        raise HTTPException(status_code=404, detail="Invalid confirmation code")
    return tx


@router.get("")
async def list_pending_transactions(
    msisdn: Optional[str] = None,
    status: Optional[str] = "pending",
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
    auth: AuthContext = Depends(get_auth_context),
    container = Depends(get_container),
):
    """List pending transactions."""
    repo = container.pending_ussd_transaction_repository()
    from ussd_ledger.domain.ports.repositories import Pagination
    pagination = Pagination(limit=limit, offset=offset)
    return await repo.list_pending(msisdn, status, pagination)


@router.get("/stats/summary")
async def get_pending_stats(
    msisdn: Optional[str] = None,
    application_id: Optional[UUID] = None,
    auth: AuthContext = Depends(get_auth_context),
    container = Depends(get_container),
):
    """Get pending transaction statistics."""
    repo = container.pending_ussd_transaction_repository()
    stats = await repo.get_stats(msisdn)
    
    # Filter by application_id if provided
    if application_id and stats:
        stats["application_id"] = str(application_id)
    
    return stats


@router.post("/cleanup-expired")
async def cleanup_expired(
    auth: AuthContext = Depends(get_auth_context),
    container = Depends(get_container),
    token_payload: TokenPayload = Depends(RequireAuth),
):
    """Mark expired transactions as expired."""
    repo = container.pending_ussd_transaction_repository()
    count = await repo.mark_expired()
    
    # Audit log if any expired
    if count > 0:
        audit_logger = get_audit_logger()
        await audit_logger.log(
            event_type=AuditEventType.DATA_UPDATED,
            actor_id=token_payload.user_id if hasattr(token_payload, 'user_id') else None,
            actor_type="system",
            target_type="pending_transaction",
            action="cleanup_expired",
            action_status="success",
            data_summary=f"Marked {count} expired transactions as expired",
        )
    
    return {"expired_count": count}


# =============================================================================
# Session-based operations
# =============================================================================

@router.get("/by-session/{session_id}")
async def get_pending_by_session(
    session_id: UUID,
    status: Optional[str] = None,
    auth: AuthContext = Depends(get_auth_context),
    container = Depends(get_container),
):
    """Get pending transactions for session."""
    repo = container.pending_ussd_transaction_repository()
    return await repo.get_by_session(session_id, status)


# =============================================================================
# Confirmation management
# =============================================================================

@router.post("/{pending_tx_id}/confirmations")
async def create_confirmation(
    pending_tx_id: UUID,
    confirmation_code: str,
    confirmation_method: str = "ussd",
    expires_at: Optional[datetime] = None,
    auth: AuthContext = Depends(get_auth_context),
    container = Depends(get_container),
):
    """Create confirmation record for transaction."""
    repo = container.pending_confirmation_repository()
    confirmation_id = await repo.create_confirmation(
        pending_tx_id=pending_tx_id,
        confirmation_code=confirmation_code,
        confirmation_method=confirmation_method,
        expires_at=expires_at,
    )
    return {"confirmation_id": str(confirmation_id)}


# =============================================================================
# Event history
# =============================================================================

@router.get("/{pending_tx_id}/events")
async def get_event_history(
    pending_tx_id: UUID,
    auth: AuthContext = Depends(get_auth_context),
    container = Depends(get_container),
):
    """Get event history for pending transaction."""
    repo = container.pending_tx_event_repository()
    return await repo.get_event_history(pending_tx_id)


@router.post("/{pending_tx_id}/events")
async def log_event(
    pending_tx_id: UUID,
    event_type: str,
    event_data: Optional[Dict[str, Any]] = None,
    triggered_by: Optional[str] = None,
    auth: AuthContext = Depends(get_auth_context),
    container = Depends(get_container),
):
    """Log event for pending transaction."""
    repo = container.pending_tx_event_repository()
    event_id = await repo.log_event(pending_tx_id, event_type, event_data, triggered_by)
    return {"event_id": str(event_id)}
