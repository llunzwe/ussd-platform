"""
Repository ports (interfaces) for the USSD platform.

Following Ports & Adapters architecture (Hexagonal Architecture).
These interfaces define contracts between domain and infrastructure.

This file extends the existing repositories with EcoCash payment support
using the existing immutable ledger tables:
- core.transaction_log
- core.movement_legs
- core.account_registry
"""

from typing import Any, Dict, List, Optional, Protocol
from uuid import UUID
from decimal import Decimal
from datetime import datetime


class Pagination:
    """Pagination parameters."""
    
    def __init__(self, cursor: Optional[str] = None, limit: int = 50, offset: int = 0):
        self.cursor = cursor
        self.limit = limit
        self.offset = offset


class PaginatedResult:
    """Paginated query result."""
    
    def __init__(
        self,
        items: List[Any],
        total_count: int,
        next_cursor: Optional[str] = None,
        previous_cursor: Optional[str] = None,
    ):
        self.items = items
        self.total_count = total_count
        self.next_cursor = next_cursor
        self.previous_cursor = previous_cursor


# =============================================================================
# EXISTING USSD REPOSITORIES (Preserved)
# =============================================================================

class UssdSessionRepository(Protocol):
    """USSD session repository for ussd.ussd_sessions."""
    
    async def get_by_id(
        self,
        session_id: UUID,
        application_id: Optional[UUID] = None,
    ) -> Optional[Any]:
        """Get session by ID with optional RLS."""
        ...
    
    async def get_by_code(
        self,
        session_code: str,
        application_id: Optional[UUID] = None,
    ) -> Optional[Any]:
        """Get session by session code."""
        ...
    
    async def save(
        self,
        session: Any,
        application_id: Optional[UUID] = None,
    ) -> None:
        """Save session with encryption."""
        ...


class DeviceFingerprintRepository(Protocol):
    """Device fingerprint repository for ussd.device_fingerprints."""
    
    async def get_by_hash(
        self,
        fingerprint_hash: str,
        application_id: UUID,
    ) -> Optional[Any]:
        """Get device fingerprint by hash."""
        ...
    
    async def save(self, fingerprint: Any) -> None:
        """Save device fingerprint."""
        ...


# =============================================================================
# EXISTING LEDGER REPOSITORIES - EcoCash Uses These
# =============================================================================

class TransactionLogRepository(Protocol):
    """
    Repository for core.transaction_log - THE IMMUTABLE LEDGER.
    
    This is the SINGLE SOURCE OF TRUTH for all transactions including EcoCash.
    All payment transactions are recorded here, not in separate tables.
    
    WORM Compliance: Write Once Read Many
    - No updates allowed (enforced by database trigger)
    - No deletes allowed (enforced by database trigger)
    - Hash chain for integrity verification
    """
    
    async def get_by_id(
        self,
        transaction_id: int,
        application_id: Optional[UUID] = None,
    ) -> Optional[Dict[str, Any]]:
        """
        Get transaction by ID.
        
        Args:
            transaction_id: The transaction ID (BIGSERIAL)
            application_id: For RLS filtering
            
        Returns:
            Transaction record or None
        """
        ...
    
    async def get_by_idempotency_key(
        self,
        idempotency_key: str,
        application_id: UUID,
    ) -> Optional[Dict[str, Any]]:
        """
        Get transaction by idempotency key.
        
        Used for duplicate detection.
        """
        ...
    
    async def get_by_provider_transaction_id(
        self,
        provider_transaction_id: str,
        application_id: UUID,
    ) -> Optional[Dict[str, Any]]:
        """
        Get transaction by provider's transaction ID.
        
        For EcoCash: Looks up by eco_transaction_id in payload.
        """
        ...
    
    async def create(
        self,
        idempotency_key: str,
        transaction_type_id: UUID,
        application_id: UUID,
        initiator_account_id: UUID,
        beneficiary_account_id: UUID,
        amount: Decimal,
        currency: str,
        status: str,
        payload: Dict[str, Any],
        session_id: Optional[str] = None,
    ) -> int:
        """
        Create new transaction in the immutable ledger.
        
        Args:
            idempotency_key: Unique key for duplicate prevention
            transaction_type_id: Reference to core.transaction_types
            application_id: Application ID
            initiator_account_id: Customer account
            beneficiary_account_id: Merchant account
            amount: Transaction amount
            currency: Currency code (USD, ZWL, ZiG)
            status: Initial status (pending)
            payload: EcoCash-specific data (JSONB)
            session_id: USSD session ID
            
        Returns:
            The created transaction_id (BIGSERIAL)
        """
        ...
    
    async def update_status(
        self,
        transaction_id: int,
        status: str,
        provider_transaction_id: Optional[str] = None,
        provider_response: Optional[Dict[str, Any]] = None,
        error_code: Optional[str] = None,
        error_message: Optional[str] = None,
    ) -> None:
        """
        Update transaction status.
        
        Note: This updates ONLY allowed mutable fields (status, timestamps).
        Core transaction data is immutable per WORM compliance.
        
        Args:
            transaction_id: Transaction to update
            status: New status (completed, failed, etc.)
            provider_transaction_id: Provider's transaction ID
            provider_response: Provider response data
            error_code: Error code if failed
            error_message: Error message if failed
        """
        ...
    
    async def list_by_session(
        self,
        session_id: str,
        application_id: UUID,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """List transactions for a USSD session."""
        ...
    
    async def list_pending(
        self,
        application_id: UUID,
        older_than_minutes: int = 5,
    ) -> List[Dict[str, Any]]:
        """List pending transactions for polling."""
        ...


class MovementLegsRepository(Protocol):
    """
    Repository for core.movement_legs - DOUBLE-ENTRY BOOKKEEPING.
    
    Each transaction creates 2+ movement legs that must balance:
    SUM(debits) = SUM(credits)
    
    This is the existing double-entry table, NOT a new payments.movements.
    """
    
    async def create(
        self,
        transaction_id: int,
        partition_date: str,
        leg_sequence: int,
        account_id: UUID,
        direction: str,  # 'DEBIT' or 'CREDIT'
        amount: Decimal,
        currency: str,
        coa_code: str,
        description: str,
    ) -> UUID:
        """
        Create a movement leg.
        
        Args:
            transaction_id: Parent transaction
            partition_date: Partition key (YYYY-MM-DD)
            leg_sequence: Order within transaction (1, 2, 3...)
            account_id: Account being debited/credited
            direction: 'DEBIT' or 'CREDIT'
            amount: Amount
            currency: Currency code
            coa_code: Chart of accounts code
            description: Human-readable description
            
        Returns:
            The created leg_id (UUID)
        """
        ...
    
    async def get_by_transaction(
        self,
        transaction_id: int,
    ) -> List[Dict[str, Any]]:
        """Get all movement legs for a transaction."""
        ...
    
    async def verify_balance(
        self,
        transaction_id: int,
    ) -> bool:
        """
        Verify that debits equal credits for a transaction.
        
        Returns:
            True if balanced, False otherwise
        """
        ...


class AccountRegistryRepository(Protocol):
    """
    Repository for core.account_registry - ACCOUNT MANAGEMENT.
    
    All accounts (customers, merchants, providers) are stored here.
    EcoCash provider account is just another account in this registry.
    """
    
    async def get_by_id(
        self,
        account_id: UUID,
        application_id: Optional[UUID] = None,
    ) -> Optional[Dict[str, Any]]:
        """Get account by ID."""
        ...
    
    async def get_by_identifier(
        self,
        identifier: str,
        application_id: Optional[UUID] = None,
    ) -> Optional[Dict[str, Any]]:
        """Get account by primary identifier."""
        ...
    
    async def create(
        self,
        account_type: str,
        display_name: str,
        primary_identifier: str,
        application_id: Optional[UUID] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> UUID:
        """Create new account."""
        ...
    
    async def get_or_create_customer_account(
        self,
        msisdn_hash: str,
        application_id: UUID,
    ) -> UUID:
        """
        Get or create customer account by MSISDN hash.
        
        For EcoCash: Customer account is created on first payment.
        """
        ...


class TransactionTypesRepository(Protocol):
    """
    Repository for core.transaction_types - TRANSACTION TYPE DEFINITIONS.
    
    EcoCash transaction types (ECOCASH_PAYMENT, ECOCASH_REFUND) are stored here.
    """
    
    async def get_by_code(
        self,
        type_code: str,
    ) -> Optional[Dict[str, Any]]:
        """Get transaction type by code."""
        ...
    
    async def get_by_id(
        self,
        type_id: UUID,
    ) -> Optional[Dict[str, Any]]:
        """Get transaction type by ID."""
        ...
    
    async def list_active(
        self,
    ) -> List[Dict[str, Any]]:
        """List all active transaction types."""
        ...


# =============================================================================
# NEW: PAYMENT PROVIDER REPOSITORIES (Only for Integration)
# =============================================================================

class PaymentProviderConfigRepository(Protocol):
    """
    Repository for payments.provider_configs.
    
    This is NEW - stores EcoCash API configuration.
    NOT a transaction table - just provider settings.
    """
    
    async def get_by_application(
        self,
        application_id: UUID,
        provider_code: str = "ecocash",
    ) -> Optional[Dict[str, Any]]:
        """Get provider config for application."""
        ...
    
    async def create_or_update(
        self,
        application_id: UUID,
        provider_code: str,
        api_key_encrypted: bytes,
        webhook_secret_encrypted: Optional[bytes],
        base_url: str,
        webhook_url: str,
        is_sandbox: bool = True,
    ) -> None:
        """Create or update provider configuration."""
        ...


class WebhookEventRepository(Protocol):
    """
    Repository for payments.webhook_events.
    
    This is NEW - stores webhook events for idempotency.
    NOT a transaction table - just webhook log.
    """
    
    async def get_by_provider_event_id(
        self,
        provider_code: str,
        provider_event_id: str,
    ) -> Optional[Dict[str, Any]]:
        """Check if webhook event was already processed."""
        ...
    
    async def create(
        self,
        provider_code: str,
        provider_event_id: str,
        event_type: str,
        transaction_id: Optional[int],
        provider_transaction_id: Optional[str],
        payload: Dict[str, Any],
        headers: Optional[Dict[str, str]],
        signature_valid: bool,
    ) -> UUID:
        """Record webhook event."""
        ...
    
    async def mark_processed(
        self,
        event_id: UUID,
        error: Optional[str] = None,
    ) -> None:
        """Mark webhook event as processed."""
        ...
    
    async def list_unprocessed(
        self,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """List unprocessed webhook events for retry."""
        ...


# =============================================================================
# EXISTING AUDIT REPOSITORY (Preserved)
# =============================================================================

class AuditTrailRepository(Protocol):
    """Repository for core.audit_trail - IMMUTABLE AUDIT LOGGING."""
    
    async def log_event(
        self,
        table_name: str,
        record_id: Any,
        action: str,
        old_data: Optional[Dict[str, Any]] = None,
        new_data: Optional[Dict[str, Any]] = None,
        performed_by: Optional[UUID] = None,
    ) -> UUID:
        """Log audit event."""
        ...


# =============================================================================
# UNIT OF WORK EXTENSION
# =============================================================================

class UnitOfWork(Protocol):
    """
    Unit of Work pattern for transaction management.
    
    Coordinates transactions across repositories ensuring atomicity.
    """
    
    # Existing repositories
    sessions: UssdSessionRepository
    device_fingerprints: DeviceFingerprintRepository
    audit_trail: AuditTrailRepository
    
    # Ledger repositories (EcoCash uses these)
    transaction_log: TransactionLogRepository
    movement_legs: MovementLegsRepository
    account_registry: AccountRegistryRepository
    transaction_types: TransactionTypesRepository
    
    # Provider integration (NEW)
    provider_configs: PaymentProviderConfigRepository
    webhook_events: WebhookEventRepository
    
    async def commit(self) -> None:
        """Commit the unit of work."""
        ...
    
    async def rollback(self) -> None:
        """Rollback the unit of work."""
        ...
    
    def publish(self, event: Any) -> None:
        """Publish domain event."""
        ...
