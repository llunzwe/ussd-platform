"""
================================================================================
MODULE: movement.entity
PURPOSE: Double-Entry Movement aggregate for accounting integrity in the USSD
         ledger. Implements traditional double-entry bookkeeping with modern
         cryptographic verification and immutable audit trails.
SCOPE: ISO 27001 (A.8.1, A.12.4), PCI DSS 4.0 (Req 3, 10), SOC 2 Type II
AUTHOR: USSD Platform Team
VERSION: 1.0.0
DATE: 2024-04-08
REVIEW CYCLE: Quarterly

DEPENDENCIES:
    - hashlib: SHA-256 cryptographic hashing for leg integrity
    - dataclasses: Python data class support
    - decimal: Precise monetary calculations
    - uuid: Unique identifier generation

SECURITY CLASSIFICATION: Internal/Confidential
================================================================================
"""

import hashlib
import json
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from decimal import Decimal
from enum import Enum, auto
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4


class MovementStatus(Enum):
    """
    Movement status enumeration for double-entry bookkeeping workflow.
    
    Architecture Pattern: Accounting State Machine
    ISO 27001: A.12.4 (Logging), A.14.1 (Secure Development)
    PCI DSS 4.0: Req 10 (Audit Trail)
    
    Represents the lifecycle of a double-entry movement from draft through
    posting to potential reversal.
    
    Valid State Transitions:
        DRAFT -> PENDING | POSTED (if auto-approved)
        PENDING -> POSTED | CANCELLED
        POSTED -> REVERSED (via compensating entry)
        REVERSED -> [TERMINAL]
    
    Thread Safety: Enum instances are immutable and thread-safe.
    
    Example:
        >>> MovementStatus.DRAFT.value
        'draft'
    """
    
    DRAFT = "draft"
    PENDING = "pending"
    POSTED = "posted"
    REVERSED = "reversed"
    CANCELLED = "cancelled"


class Direction(Enum):
    """Movement direction enumeration."""
    
    DEBIT = "debit"
    CREDIT = "credit"
    
    @classmethod
    def opposite(cls, direction: "Direction") -> "Direction":
        """Get opposite direction."""
        return cls.CREDIT if direction == cls.DEBIT else cls.DEBIT


@dataclass
class MovementLeg:
    """Individual debit or credit leg of a movement."""
    
    # Identity
    leg_id: UUID = field(default_factory=uuid4)
    movement_id: Optional[UUID] = None
    sequence_number: int = 0
    
    # Account reference
    account_id: Optional[UUID] = None
    
    # Direction and amount
    direction: Direction = Direction.DEBIT
    amount: Decimal = field(default_factory=lambda: Decimal("0"))
    currency_code: str = "USD"
    
    # Optional COA mapping
    coa_account_code: Optional[str] = None
    
    # Hash for integrity
    leg_hash: Optional[str] = None
    
    # Metadata
    description: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    def __post_init__(self):
        """Ensure amount is Decimal."""
        if not isinstance(self.amount, Decimal):
            object.__setattr__(self, "amount", Decimal(str(self.amount)))
        
        # Compute leg hash if not set
        if not self.leg_hash:
            object.__setattr__(self, "leg_hash", self.compute_hash())
    
    def compute_hash(self) -> str:
        """Compute hash of leg data."""
        data = {
            "leg_id": str(self.leg_id),
            "movement_id": str(self.movement_id) if self.movement_id else None,
            "sequence_number": self.sequence_number,
            "account_id": str(self.account_id) if self.account_id else None,
            "direction": self.direction.value,
            "amount": str(self.amount),
            "currency_code": self.currency_code,
        }
        canonical = json.dumps(data, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    
    def is_debit(self) -> bool:
        """Check if this is a debit leg."""
        return self.direction == Direction.DEBIT
    
    def is_credit(self) -> bool:
        """Check if this is a credit leg."""
        return self.direction == Direction.CREDIT
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "leg_id": str(self.leg_id),
            "movement_id": str(self.movement_id) if self.movement_id else None,
            "sequence_number": self.sequence_number,
            "account_id": str(self.account_id) if self.account_id else None,
            "direction": self.direction.value,
            "amount": str(self.amount),
            "currency_code": self.currency_code,
            "coa_account_code": self.coa_account_code,
            "leg_hash": self.leg_hash,
            "description": self.description,
        }


@dataclass
class Movement:
    """
    Double-Entry Movement Aggregate - Core Accounting Entity.
    
    Architecture Pattern: Domain-Driven Design Aggregate Root, Double-Entry Bookkeeping
    ISO 27001: A.8.1 (Asset Inventory), A.12.4 (Logging and Monitoring)
    PCI DSS 4.0: Req 3 (Data Storage), Req 10.2 (Audit Trail)
    SOC 2 Type II: CC6.1 (Logical Security), CC6.3 (System Access)
    
    Ensures fundamental accounting conservation: sum(debits) = sum(credits)
    Implements traditional double-entry bookkeeping with modern cryptographic
    verification and comprehensive audit trails.
    
    Core Principles:
        - Every debit has a corresponding credit (conservation of value)
        - Immutable once posted (append-only ledger)
        - Reversible via compensating entries (never delete)
        - Hash-based integrity verification per leg
    
    Invariants:
        - Total debits must equal total credits (balance check)
        - At least 2 legs (minimum double-entry requirement)
        - All legs must be in the same currency
        - Immutable once posted (no modifications allowed)
        - Reversal creates new movement with opposite legs
    
    Attributes:
        movement_id: Immutable unique identifier (UUIDv4)
        movement_type: Classification (transfer, fee, interest, etc.)
        status: Current posting state (draft, pending, posted, reversed)
        total_debits: Sum of all debit legs (computed)
        total_credits: Sum of all credit legs (computed)
        legs: List of MovementLeg entries (debits and credits)
        transaction_id: Link to external transaction reference
        correlation_id: Distributed tracing identifier
        reference: Human-readable reference code
        external_reference: External system reference
        currency_code: ISO 4217 currency code (all legs must match)
        entry_date: Accounting entry date
        value_date: Effective value date (for interest calculation)
        posted_at: Timestamp when movement was posted
        reversed_by: Movement ID of reversal entry
        reverses: Movement ID being reversed (if this is a reversal)
        description: Human-readable description
        metadata: Extensible key-value storage
        created_at: Creation timestamp (UTC)
        updated_at: Last modification timestamp (UTC)
        _events: Domain events queue (transient)
    
    Thread Safety: Not thread-safe. Use repository with transaction isolation.
    
    State Management: Stateful with event sourcing support. Computed fields cached.
    
    Example:
        >>> movement = Movement.create_transfer(
        ...     from_account_id=UUID("..."),
        ...     to_account_id=UUID("..."),
        ...     amount=Decimal("100.00"),
        ...     currency_code="USD"
        ... )
        >>> movement.validate_and_raise()
        >>> movement.post()
    
    Audit Trail:
        - 2024-04-08: Initial implementation with double-entry validation
    """
    
    # Identity
    movement_id: UUID = field(default_factory=uuid4)
    
    # Movement type
    movement_type: str = "transfer"
    
    # Status
    status: MovementStatus = MovementStatus.DRAFT
    
    # Balancing (computed from legs)
    total_debits: Decimal = field(default_factory=lambda: Decimal("0"))
    total_credits: Decimal = field(default_factory=lambda: Decimal("0"))
    
    # Legs
    legs: List[MovementLeg] = field(default_factory=list)
    
    # References
    transaction_id: Optional[UUID] = None  # Link to transaction log
    correlation_id: str = ""  # For tracing
    reference: str = ""  # Human-readable reference
    external_reference: Optional[str] = None
    
    # Currency
    currency_code: str = "USD"
    
    # Timing
    entry_date: date = field(default_factory=date.today)
    value_date: date = field(default_factory=date.today)
    posted_at: Optional[datetime] = None
    
    # Reversal tracking
    reversed_by: Optional[UUID] = None
    reverses: Optional[UUID] = None
    
    # Metadata
    description: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    # Audit
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    
    # Events
    _events: List[Any] = field(default_factory=list, repr=False)
    
    def __post_init__(self):
        """Initialize movement."""
        # Generate reference if not provided
        if not self.reference:
            object.__setattr__(
                self,
                "reference",
                f"MV-{self.movement_id.hex[:12].upper()}",
            )
    
    @classmethod
    def create_transfer(
        cls,
        from_account_id: UUID,
        to_account_id: UUID,
        amount: Decimal,
        currency_code: str = "USD",
        transaction_id: Optional[UUID] = None,
        description: Optional[str] = None,
    ) -> "Movement":
        """Factory method to create a transfer movement."""
        movement = cls(
            movement_type="transfer",
            currency_code=currency_code,
            transaction_id=transaction_id,
            description=description,
        )
        
        # Add debit leg (from)
        movement.add_leg(MovementLeg(
            account_id=from_account_id,
            direction=Direction.DEBIT,
            amount=amount,
            currency_code=currency_code,
            sequence_number=1,
            description=f"Transfer from {from_account_id}",
        ))
        
        # Add credit leg (to)
        movement.add_leg(MovementLeg(
            account_id=to_account_id,
            direction=Direction.CREDIT,
            amount=amount,
            currency_code=currency_code,
            sequence_number=2,
            description=f"Transfer to {to_account_id}",
        ))
        
        return movement
    
    def add_leg(self, leg: MovementLeg) -> None:
        """Add movement leg with validation."""
        if self.status == MovementStatus.POSTED:
            raise ValueError("Cannot add legs to posted movement")
        
        # Validate currency
        if leg.currency_code != self.currency_code:
            raise ValueError(
                f"Leg currency {leg.currency_code} does not match movement currency {self.currency_code}"
            )
        
        # Set movement reference
        leg.movement_id = self.movement_id
        leg.sequence_number = len(self.legs) + 1
        
        # Add leg
        self.legs.append(leg)
        
        # Update totals
        if leg.direction == Direction.DEBIT:
            self.total_debits += leg.amount
        else:
            self.total_credits += leg.amount
        
        self.updated_at = datetime.now(timezone.utc)
    
    def validate_balance(self) -> bool:
        """Validate that debits equal credits."""
        return self.total_debits == self.total_credits
    
    def validate_and_raise(self) -> None:
        """Validate and raise exception if invalid."""
        if len(self.legs) < 2:
            raise ValueError("Movement must have at least 2 legs")
        
        if not self.validate_balance():
            raise ValueError(
                f"Movement is not balanced: debits={self.total_debits}, credits={self.total_credits}"
            )
    
    def post(self) -> None:
        """Post movement (immutable)."""
        if self.status == MovementStatus.POSTED:
            raise ValueError("Movement is already posted")
        
        # Validate
        self.validate_and_raise()
        
        self.status = MovementStatus.POSTED
        self.posted_at = datetime.now(timezone.utc)
        self.updated_at = datetime.now(timezone.utc)
    
    def create_reversal(self, reason: str) -> "Movement":
        """Create compensating reversal movement."""
        if self.status != MovementStatus.POSTED:
            raise ValueError("Can only reverse posted movements")
        
        reversal = Movement(
            movement_type=f"reversal_of_{self.movement_type}",
            currency_code=self.currency_code,
            reverses=self.movement_id,
            description=f"Reversal of {self.reference}: {reason}",
        )
        
        # Reverse each leg
        for leg in self.legs:
            reversal.add_leg(MovementLeg(
                account_id=leg.account_id,
                direction=Direction.opposite(leg.direction),
                amount=leg.amount,
                currency_code=leg.currency_code,
                description=f"Reversal: {leg.description}",
            ))
        
        return reversal
    
    def get_debit_legs(self) -> List[MovementLeg]:
        """Get all debit legs."""
        return [leg for leg in self.legs if leg.is_debit()]
    
    def get_credit_legs(self) -> List[MovementLeg]:
        """Get all credit legs."""
        return [leg for leg in self.legs if leg.is_credit()]
    
    def get_leg_for_account(self, account_id: UUID) -> Optional[MovementLeg]:
        """Get leg for specific account."""
        for leg in self.legs:
            if leg.account_id == account_id:
                return leg
        return None
    
    def affects_account(self, account_id: UUID) -> bool:
        """Check if movement affects given account."""
        return any(leg.account_id == account_id for leg in self.legs)
    
    def get_net_amount_for_account(self, account_id: UUID) -> Decimal:
        """Get net amount for account (positive for credit, negative for debit)."""
        net = Decimal("0")
        for leg in self.legs:
            if leg.account_id == account_id:
                if leg.is_credit():
                    net += leg.amount
                else:
                    net -= leg.amount
        return net
    
    def _add_event(self, event: Any) -> None:
        """Add domain event."""
        self._events.append(event)
    
    def clear_events(self) -> List[Any]:
        """Get and clear pending events."""
        events = self._events[:]
        self._events.clear()
        return events
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "movement_id": str(self.movement_id),
            "movement_type": self.movement_type,
            "status": self.status.value,
            "total_debits": str(self.total_debits),
            "total_credits": str(self.total_credits),
            "is_balanced": self.validate_balance(),
            "legs": [leg.to_dict() for leg in self.legs],
            "transaction_id": str(self.transaction_id) if self.transaction_id else None,
            "correlation_id": self.correlation_id,
            "reference": self.reference,
            "currency_code": self.currency_code,
            "entry_date": self.entry_date.isoformat(),
            "value_date": self.value_date.isoformat(),
            "posted_at": self.posted_at.isoformat() if self.posted_at else None,
            "reversed_by": str(self.reversed_by) if self.reversed_by else None,
            "reverses": str(self.reverses) if self.reverses else None,
            "description": self.description,
            "created_at": self.created_at.isoformat(),
        }
