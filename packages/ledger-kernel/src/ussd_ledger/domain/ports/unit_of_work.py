"""
Unit of Work pattern for the USSD platform.

Coordinates transactions across multiple repositories ensuring
atomicity, consistency, and proper event publishing.

Architecture Pattern: Unit of Work, Repository Pattern
ISO 27001: A.12.4 (Transaction Integrity), A.14.1 (Secure Development)
PCI DSS 4.0: Req 10.2 (Audit Trail), Req 10.3 (Audit Coverage)
SOC 2 Type II: CC6.1 (Logical Security), CC6.2 (Access Removal)
"""

from typing import Protocol, runtime_checkable

from ussd_ledger.domain.ports.repositories import (
    ApplicationRegistryRepository,
    AuditTrailRepository,
    ConfigurationStoreRepository,
    DeviceFingerprintRepository,
    EncryptionKeyRepository,
    IdempotencyKeyRepository,
    NotificationQueueRepository,
    RolePermissionRepository,
    UserRepository,
    UssdSessionRepository,
    WebhookDeliveryRepository,
)


@runtime_checkable
class UnitOfWork(Protocol):
    """
    Unit of Work pattern for transaction management.
    
    Coordinates transactions across:
    - USSD tables (sessions, device fingerprints)
    - App layer tables (users, roles, permissions, configuration)
    - Audit & security tables (audit trail, idempotency keys, encryption keys)
    - Notification tables (notification queue, webhook delivery)
    
    Usage:
        async with unit_of_work as uow:
            session = await uow.sessions.get_by_id(session_id)
            session.process_input("1")
            await uow.sessions.save(session)
            
            await uow.audit_trail.log_event(
                table_name="sessions",
                record_id=session_id,
                action="INPUT_RECEIVED",
                new_data={"input": "1"},
            )
            
            await uow.commit()
            uow.publish_events()
    """
    
    # =============================================================================
    # USSD REPOSITORIES
    # =============================================================================
    
    sessions: UssdSessionRepository
    """USSD session repository for ussd.ussd_sessions."""
    
    device_fingerprints: DeviceFingerprintRepository
    """Device fingerprint repository for ussd.device_fingerprints."""
    
    # =============================================================================
    # APP LAYER REPOSITORIES
    # =============================================================================
    
    applications: ApplicationRegistryRepository
    """Application registry repository for app.application_registry."""
    
    users: UserRepository
    """User repository for app.users."""
    
    roles_permissions: RolePermissionRepository
    """Role and permission repository for app.roles_permissions."""
    
    configuration: ConfigurationStoreRepository
    """Configuration repository for app.configuration_store."""
    
    # =============================================================================
    # AUDIT & SECURITY REPOSITORIES
    # =============================================================================
    
    audit_trail: AuditTrailRepository
    """Audit trail repository for core.audit_trail."""
    
    idempotency_keys: IdempotencyKeyRepository
    """Idempotency key repository for core.idempotency_keys."""
    
    encryption_keys: EncryptionKeyRepository
    """Encryption key repository for security.encryption_keys."""
    
    # =============================================================================
    # NOTIFICATION REPOSITORIES
    # =============================================================================
    
    notifications: NotificationQueueRepository
    """Notification queue repository for notification.queue."""
    
    webhooks: WebhookDeliveryRepository
    """Webhook delivery repository for webhook.delivery_queue."""
    
    # =============================================================================
    # TRANSACTION MANAGEMENT
    # =============================================================================
    
    async def __aenter__(self) -> "UnitOfWork":
        """Enter context and start transaction."""
        ...
    
    async def __aexit__(self, exc_type, exc_val, exc_tb) -> None:
        """Exit context and cleanup."""
        ...
    
    async def commit(self) -> None:
        """Commit transaction."""
        ...
    
    async def rollback(self) -> None:
        """Rollback transaction."""
        ...
    
    def publish_events(self) -> None:
        """Publish domain events."""
        ...
    
    async def execute_in_transaction(self, callback) -> any:
        """Execute callback within transaction."""
        ...
