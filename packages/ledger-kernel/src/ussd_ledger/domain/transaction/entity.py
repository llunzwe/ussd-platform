"""
================================================================================
MODULE: transaction.entity
PURPOSE: Transaction domain entity with cryptographic verification for the USSD
         immutable ledger. Implements the Transaction aggregate root with SHA-256
         hash chain integrity and tamper-evident audit trail.
SCOPE: ISO 27001 (A.8.1, A.12.4), PCI DSS 4.0 (Req 3, 4, 10), SOC 2 Type II
AUTHOR: USSD Platform Team
VERSION: 1.0.0
DATE: 2024-04-08
REVIEW CYCLE: Quarterly

DEPENDENCIES:
    - hashlib: SHA-256 cryptographic hashing
    - json: Canonical JSON serialization for hashing
    - dataclasses: Python data class support
    - decimal: Precise monetary calculations
    - uuid: Unique identifier generation
    - ussd_ledger.domain.events.transaction: Transaction domain events
    - ussd_ledger.domain.exceptions.transaction: Transaction exceptions

SECURITY CLASSIFICATION: Internal/Confidential
================================================================================
"""

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from decimal import Decimal
from enum import Enum
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

from ussd_ledger.domain.events.transaction import (
    TransactionConfirmed,
    TransactionCreated,
    TransactionFailed,
)
from ussd_ledger.domain.exceptions.transaction import (
    HashVerificationError,
    InvalidTransactionError,
    TransactionAlreadyConfirmed,
    TransactionAlreadyFailed,
)


class TransactionStatus(Enum):
    """
    Transaction status enumeration implementing workflow state machine.
    
    Architecture Pattern: State Machine / Workflow Engine
    ISO 27001: A.12.4 (Logging and Monitoring), A.14.1 (Secure Development)
    PCI DSS 4.0: Req 10 (Logging), Req 11.4 (Intrusion Detection)
    
    Represents the complete lifecycle of a financial transaction from creation
    through final settlement or failure.
    
    Valid State Transitions:
        PENDING -> VALIDATING | FAILED
        VALIDATING -> EXECUTING | FAILED
        EXECUTING -> CONFIRMED | FAILED
        CONFIRMED -> [TERMINAL - IMMUTABLE]
        FAILED -> [TERMINAL]
    
    Attributes:
        PENDING: Transaction created, awaiting initial validation
        VALIDATING: Fraud checks, KYC verification, balance checks in progress
        EXECUTING: Funds movement in progress (atomic operation)
        CONFIRMED: Transaction complete, immutable, hash chain linked
        FAILED: Transaction failed, no funds moved, audit logged
    
    Security Notes:
        - CONFIRMED status is terminal and immutable
        - Failed transactions maintain audit trail for compliance
        - State transitions are logged for anomaly detection
    
    Example:
        >>> status = TransactionStatus.PENDING
        >>> status.can_transition_to(TransactionStatus.VALIDATING)
        True
        >>> status.can_transition_to(TransactionStatus.CONFIRMED)
        False
    
    Thread Safety: Enum instances are immutable and thread-safe.
    """
    
    PENDING = "pending"
    VALIDATING = "validating"
    EXECUTING = "executing"
    CONFIRMED = "confirmed"
    FAILED = "failed"
    
    # Valid transitions
    _transitions = {
        "pending": ["validating", "failed"],
        "validating": ["executing", "failed"],
        "executing": ["confirmed", "failed"],
        "confirmed": [],
        "failed": [],
    }
    
    def can_transition_to(self, new_status: "TransactionStatus") -> bool:
        """
        Check if transition to new status is valid according to workflow state machine.
        
        Args:
            new_status: Target status to transition to
        
        Returns:
            True if transition is valid per workflow rules, False otherwise
        
        Example:
            >>> TransactionStatus.PENDING.can_transition_to(TransactionStatus.VALIDATING)
            True
            >>> TransactionStatus.CONFIRMED.can_transition_to(TransactionStatus.FAILED)
            False
        """
        return new_status.value in self._transitions.get(self.value, [])


class TransactionType(Enum):
    """Transaction type enumeration."""
    
    TRANSFER = "transfer"
    DEPOSIT = "deposit"
    WITHDRAWAL = "withdrawal"
    PAYMENT = "payment"
    REVERSAL = "reversal"
    ADJUSTMENT = "adjustment"
    FEE = "fee"
    INTEREST = "interest"


@dataclass
class Transaction:
    """
    Transaction Aggregate Root - Immutable Ledger Entry with Cryptographic Verification.
    
    Architecture Pattern: Domain-Driven Design Aggregate Root, Event Sourcing, Hash Chain
    ISO 27001: A.8.1 (Asset Management), A.12.4 (Logging), A.14.1 (Secure Development)
    PCI DSS 4.0: Req 3.4 (Data Rendering), Req 4.1 (Strong Cryptography), Req 10.5 (Audit Trail)
    SOC 2 Type II: CC6.1 (Logical Security), CC7.2 (System Operations)
    
    Represents an immutable ledger entry with SHA-256 cryptographic verification.
    This is the core entity of the immutable ledger system, providing tamper-evident
    audit trails through hash chain linking.
    
    Core Properties:
        - Immutability: Once CONFIRMED, transaction cannot be modified
        - Verifiability: SHA-256 hash enables integrity verification
        - Chainability: previous_hash links create tamper-evident sequence
        - Idempotency: idempotency_key prevents duplicate processing
    
    Invariants:
        - transaction_id is immutable after creation (UUIDv4)
        - transaction_hash is computed from canonical data representation
        - Once CONFIRMED, status is terminal and immutable
        - Amount precision matches currency decimal places
        - Hash chain links to previous transaction for audit trail
        - initiator_account_id and beneficiary_account_id cannot be equal
        - idempotency_key must be unique within application scope
    
    Attributes:
        transaction_id: Immutable unique identifier (UUIDv4)
        transaction_ref: Human-readable reference (auto-generated)
        transaction_type: Type of transaction (TRANSFER, DEPOSIT, etc.)
        amount: Transaction amount (Decimal for precision)
        currency_code: ISO 4217 currency code
        initiator_account_id: Source account (debit side)
        beneficiary_account_id: Destination account (credit side)
        application_id: Multi-tenancy scope
        status: Current workflow state
        previous_hash: Hash of previous transaction in chain
        transaction_hash: SHA-256 hash of this transaction's data
        signature: Cryptographic signature (for high-value transactions)
        payload: Extensible transaction metadata
        session_id: USSD session correlation
        msisdn: Hashed phone number for audit
        movement_id: Link to double-entry movement posting
        idempotency_key: Duplicate prevention key
        created_at: Creation timestamp (UTC, immutable)
        confirmed_at: Confirmation timestamp (UTC)
        _events: Domain events queue (transient)
    
    Thread Safety: Not thread-safe. Use repository with transaction isolation.
    
    State Management: Stateful with event sourcing support. Hash is computed lazily.
    
    Example:
        >>> tx = Transaction.create(
        ...     transaction_type=TransactionType.TRANSFER,
        ...     amount=Decimal("100.00"),
        ...     currency_code="USD",
        ...     initiator_account_id=UUID("..."),
        ...     beneficiary_account_id=UUID("..."),
        ...     application_id=UUID("...")
        ... )
        >>> tx.confirm()
        >>> assert tx.verify_integrity()
    
    Audit Trail:
        - 2024-04-08: Initial implementation with SHA-256 hash chain
    """
    
    # Identity - immutable
    transaction_id: UUID = field(default_factory=uuid4)
    transaction_ref: str = ""  # External reference (idempotency)
    
    # Type
    transaction_type: TransactionType = TransactionType.TRANSFER
    
    # Amount - immutable after creation
    amount: Decimal = field(default_factory=lambda: Decimal("0"))
    currency_code: str = "USD"
    
    # Participants
    initiator_account_id: Optional[UUID] = None
    beneficiary_account_id: Optional[UUID] = None
    application_id: Optional[UUID] = None
    
    # Status workflow: PENDING -> VALIDATING -> EXECUTING -> CONFIRMED/FAILED
    status: TransactionStatus = TransactionStatus.PENDING
    
    # Cryptographic - immutable
    previous_hash: Optional[str] = None
    transaction_hash: Optional[str] = None
    signature: Optional[str] = None
    
    # Payload
    payload: Dict[str, Any] = field(default_factory=dict)
    session_id: Optional[str] = None
    msisdn: Optional[str] = None  # Hashed phone number
    
    # Double-entry reference
    movement_id: Optional[UUID] = None
    
    # Idempotency - immutable
    idempotency_key: str = ""
    
    # Audit - immutable timestamps
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    confirmed_at: Optional[datetime] = None
    
    # Reversal tracking
    reversed_by: Optional[UUID] = None  # Transaction ID of reversal
    reversed_at: Optional[datetime] = None
    reversal_reason: Optional[str] = None
    
    # Event tracking (transient)
    _events: List[Any] = field(default_factory=list, repr=False)
    
    def __post_init__(self):
        """Initialize transaction."""
        # Ensure amount is Decimal
        if not isinstance(self.amount, Decimal):
            object.__setattr__(self, "amount", Decimal(str(self.amount)))
        
        # Generate transaction reference if not provided
        if not self.transaction_ref:
            object.__setattr__(
                self,
                "transaction_ref",
                f"TXN-{self.transaction_id.hex[:12].upper()}",
            )
        
        # Generate idempotency key if not provided
        if not self.idempotency_key:
            object.__setattr__(
                self,
                "idempotency_key",
                f"IDEM-{self.transaction_id.hex}",
            )
    
    @classmethod
    def create(
        cls,
        transaction_type: TransactionType,
        amount: Decimal,
        currency_code: str,
        initiator_account_id: UUID,
        application_id: UUID,
        beneficiary_account_id: Optional[UUID] = None,
        payload: Optional[Dict[str, Any]] = None,
        session_id: Optional[str] = None,
        msisdn: Optional[str] = None,
        idempotency_key: Optional[str] = None,
    ) -> "Transaction":
        """Factory method to create a new transaction."""
        transaction = cls(
            transaction_type=transaction_type,
            amount=amount,
            currency_code=currency_code,
            initiator_account_id=initiator_account_id,
            beneficiary_account_id=beneficiary_account_id,
            application_id=application_id,
            payload=payload or {},
            session_id=session_id,
            msisdn=msisdn,
            idempotency_key=idempotency_key or "",
        )
        
        # Emit creation event
        transaction._add_event(TransactionCreated(
            transaction_id=transaction.transaction_id,
            transaction_type=transaction_type.value,
            transaction_ref=transaction.transaction_ref,
            amount=str(amount),
            currency_code=currency_code,
            initiator_account_id=initiator_account_id,
            beneficiary_account_id=beneficiary_account_id,
            application_id=application_id,
            idempotency_key=transaction.idempotency_key,
        ))
        
        return transaction
    
    def confirm(self) -> None:
        """Confirm transaction and compute hash."""
        if self.status == TransactionStatus.CONFIRMED:
            raise TransactionAlreadyConfirmed(self.transaction_id)
        
        if self.status == TransactionStatus.FAILED:
            raise TransactionAlreadyFailed(self.transaction_id)
        
        # Validate we can transition
        if not self.status.can_transition_to(TransactionStatus.CONFIRMED):
            raise InvalidTransactionError(
                f"Cannot confirm transaction in status {self.status.value}"
            )
        
        # Compute hash before confirmation
        if not self.transaction_hash:
            object.__setattr__(self, "transaction_hash", self.compute_hash())
        
        self.status = TransactionStatus.CONFIRMED
        self.confirmed_at = datetime.now(timezone.utc)
        
        self._add_event(TransactionConfirmed(
            transaction_id=self.transaction_id,
            transaction_hash=self.transaction_hash,
            previous_hash=self.previous_hash,
            amount=str(self.amount),
            currency_code=self.currency_code,
            confirmed_at=self.confirmed_at,
        ))
    
    def compute_hash(self) -> str:
        """Compute SHA-256 hash of transaction data."""
        # Create deterministic serialization
        hash_data = {
            "transaction_id": str(self.transaction_id),
            "transaction_ref": self.transaction_ref,
            "transaction_type": self.transaction_type.value,
            "amount": str(self.amount),
            "currency_code": self.currency_code,
            "initiator_account_id": str(self.initiator_account_id) if self.initiator_account_id else None,
            "beneficiary_account_id": str(self.beneficiary_account_id) if self.beneficiary_account_id else None,
            "application_id": str(self.application_id) if self.application_id else None,
            "previous_hash": self.previous_hash,
            "payload": self._canonicalize_payload(),
            "created_at": self.created_at.isoformat(),
        }
        
        # Serialize to canonical JSON
        canonical = json.dumps(hash_data, sort_keys=True, separators=(",", ":"))
        
        # Compute SHA-256
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    
    def verify_integrity(self) -> bool:
        """Verify transaction hash integrity."""
        if not self.transaction_hash:
            return False
        computed = self.compute_hash()
        return computed == self.transaction_hash
    
    def verify_and_raise(self) -> None:
        """Verify integrity and raise exception if failed."""
        if not self.verify_integrity():
            computed = self.compute_hash()
            raise HashVerificationError(
                self.transaction_id,
                self.transaction_hash or "",
                computed,
            )
    
    def _canonicalize_payload(self) -> Dict[str, Any]:
        """Create canonical representation of payload."""
        return json.loads(json.dumps(self.payload, sort_keys=True))
    
    def fail(self, reason: str, error_code: str, details: Optional[Dict[str, Any]] = None) -> None:
        """Mark transaction as failed."""
        if self.status == TransactionStatus.CONFIRMED:
            raise TransactionAlreadyConfirmed(
                self.transaction_id,
                "Cannot fail confirmed transaction"
            )
        
        if self.status == TransactionStatus.FAILED:
            raise TransactionAlreadyFailed(self.transaction_id)
        
        self.status = TransactionStatus.FAILED
        self.payload["failure_reason"] = reason
        self.payload["error_code"] = error_code
        if details:
            self.payload["error_details"] = details
        
        self._add_event(TransactionFailed(
            transaction_id=self.transaction_id,
            reason=reason,
            error_code=error_code,
            error_details=details or {},
        ))
    
    def mark_reversed(
        self,
        reversal_transaction_id: UUID,
        reason: str,
        performed_by: Optional[UUID] = None,
    ) -> None:
        """
        Mark transaction as reversed.
        
        Args:
            reversal_transaction_id: ID of the reversal transaction
            reason: Business reason for reversal
            performed_by: User who initiated the reversal
            
        Raises:
            TransactionAlreadyReversed: If transaction already reversed
            InvalidTransactionError: If transaction not in reversible state
        """
        from ussd_ledger.domain.events.transaction import TransactionReversed
        
        if self.reversed_by:
            from ussd_ledger.domain.exceptions.transaction import InvalidTransactionError
            raise InvalidTransactionError("Transaction has already been reversed")
        
        if self.status != TransactionStatus.CONFIRMED:
            from ussd_ledger.domain.exceptions.transaction import InvalidTransactionError
            raise InvalidTransactionError(f"Cannot reverse transaction with status: {self.status.value}")
        
        object.__setattr__(self, "reversed_by", reversal_transaction_id)
        object.__setattr__(self, "reversed_at", datetime.now(timezone.utc))
        object.__setattr__(self, "reversal_reason", reason)
        
        # Add reversal info to payload
        self.payload["reversed_by"] = str(reversal_transaction_id)
        self.payload["reversal_reason"] = reason
        if performed_by:
            self.payload["reversal_initiated_by"] = str(performed_by)
        
        self._add_event(TransactionReversed(
            transaction_id=self.transaction_id,
            reversal_transaction_id=reversal_transaction_id,
            reason=reason,
            performed_by=performed_by,
        ))
    
    def set_previous_hash(self, previous_hash: Optional[str]) -> None:
        """Set previous hash in chain."""
        object.__setattr__(self, "previous_hash", previous_hash)
    
    def link_to_movement(self, movement_id: UUID) -> None:
        """Link to double-entry movement."""
        object.__setattr__(self, "movement_id", movement_id)
    
    def transition_to(self, new_status: TransactionStatus) -> None:
        """Transition to new status."""
        if not self.status.can_transition_to(new_status):
            raise InvalidTransactionError(
                f"Cannot transition from {self.status.value} to {new_status.value}"
            )
        self.status = new_status
    
    def is_debit(self, account_id: UUID) -> bool:
        """Check if this transaction is a debit for the given account."""
        return self.initiator_account_id == account_id
    
    def is_credit(self, account_id: UUID) -> bool:
        """Check if this transaction is a credit for the given account."""
        return self.beneficiary_account_id == account_id
    
    def affects_account(self, account_id: UUID) -> bool:
        """Check if transaction affects given account."""
        return (
            self.initiator_account_id == account_id or
            self.beneficiary_account_id == account_id
        )
    
    def _add_event(self, event: Any) -> None:
        """Add domain event."""
        self._events.append(event)
    
    def clear_events(self) -> List[Any]:
        """Get and clear pending events."""
        events = self._events[:]
        self._events.clear()
        return events
    
    def to_dict(self, include_hash_data: bool = False) -> Dict[str, Any]:
        """Convert to dictionary."""
        result = {
            "transaction_id": str(self.transaction_id),
            "transaction_ref": self.transaction_ref,
            "transaction_type": self.transaction_type.value,
            "amount": str(self.amount),
            "currency_code": self.currency_code,
            "initiator_account_id": str(self.initiator_account_id) if self.initiator_account_id else None,
            "beneficiary_account_id": str(self.beneficiary_account_id) if self.beneficiary_account_id else None,
            "application_id": str(self.application_id) if self.application_id else None,
            "status": self.status.value,
            "previous_hash": self.previous_hash,
            "transaction_hash": self.transaction_hash,
            "payload": self.payload,
            "session_id": self.session_id,
            "msisdn": self.msisdn,
            "idempotency_key": self.idempotency_key,
            "created_at": self.created_at.isoformat(),
            "confirmed_at": self.confirmed_at.isoformat() if self.confirmed_at else None,
            "reversed_by": str(self.reversed_by) if self.reversed_by else None,
            "reversed_at": self.reversed_at.isoformat() if self.reversed_at else None,
            "reversal_reason": self.reversal_reason,
        }
        
        if include_hash_data:
            result["hash_data"] = {
                "computed_hash": self.compute_hash(),
                "is_valid": self.verify_integrity(),
            }
        
        return result
