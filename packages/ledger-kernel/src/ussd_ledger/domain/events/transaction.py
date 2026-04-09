"""
================================================================================
MODULE: events.transaction
PURPOSE: Transaction domain events for the USSD immutable ledger.
         Provides events for transaction lifecycle, hash chain verification,
         and failure handling following Event Sourcing patterns.
SCOPE: ISO 27001 (A.12.4, A.14.1), PCI DSS 4.0 (Req 10, 11.4), SOC 2 Type II
AUTHOR: USSD Platform Team
VERSION: 1.0.0
DATE: 2024-04-08
REVIEW CYCLE: Quarterly

DEPENDENCIES:
    - dataclasses: Python data class support
    - datetime: Timezone-aware timestamp generation
    - uuid: Unique identifier support
    - events.base: DomainEvent base class

SECURITY CLASSIFICATION: Internal/Confidential
================================================================================
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Optional
from uuid import UUID, uuid4

from .base import DomainEvent


@dataclass(frozen=True)
class TransactionEvent(DomainEvent):
    """Base transaction event."""
    
    transaction_id: UUID = field(default_factory=uuid4)
    
    def __post_init__(self):
        super().__post_init__()
        object.__setattr__(self, "aggregate_id", self.transaction_id)
    
    @classmethod
    def _from_dict_with_data(cls, data: Dict[str, Any], base_kwargs: Dict[str, Any]) -> "TransactionEvent":
        """Deserialize transaction event from dictionary."""
        transaction_id = cls._parse_uuid(data.get("transaction_id"))
        if transaction_id is None:
            transaction_id = uuid4()
        return cls(transaction_id=transaction_id, **base_kwargs)


@dataclass(frozen=True)
class TransactionCreated(TransactionEvent):
    """Emitted when transaction is created."""
    
    transaction_type: str = ""
    transaction_ref: str = ""
    amount: str = "0"
    currency_code: str = "USD"
    initiator_account_id: UUID = field(default_factory=uuid4)
    beneficiary_account_id: Optional[UUID] = None
    application_id: UUID = field(default_factory=uuid4)
    idempotency_key: str = ""
    
    def to_dict(self) -> Dict[str, Any]:
        base = super().to_dict()
        base.update({
            "transaction_id": str(self.transaction_id),
            "transaction_type": self.transaction_type,
            "transaction_ref": self.transaction_ref,
            "amount": self.amount,
            "currency_code": self.currency_code,
            "initiator_account_id": str(self.initiator_account_id),
            "beneficiary_account_id": str(self.beneficiary_account_id) if self.beneficiary_account_id else None,
            "application_id": str(self.application_id),
            "idempotency_key": self.idempotency_key,
        })
        return base
    
    @classmethod
    def _from_dict_with_data(cls, data: Dict[str, Any], base_kwargs: Dict[str, Any]) -> "TransactionCreated":
        """Deserialize TransactionCreated from dictionary."""
        transaction_id = cls._parse_uuid(data.get("transaction_id"))
        if transaction_id is None:
            transaction_id = uuid4()
        initiator_account_id = cls._parse_uuid(data.get("initiator_account_id"))
        if initiator_account_id is None:
            initiator_account_id = uuid4()
        beneficiary_account_id = cls._parse_uuid(data.get("beneficiary_account_id"))
        application_id = cls._parse_uuid(data.get("application_id"))
        if application_id is None:
            application_id = uuid4()
        return cls(
            transaction_id=transaction_id,
            transaction_type=data.get("transaction_type", ""),
            transaction_ref=data.get("transaction_ref", ""),
            amount=data.get("amount", "0"),
            currency_code=data.get("currency_code", "USD"),
            initiator_account_id=initiator_account_id,
            beneficiary_account_id=beneficiary_account_id,
            application_id=application_id,
            idempotency_key=data.get("idempotency_key", ""),
            **{k: v for k, v in base_kwargs.items() if k != "aggregate_id"},
        )


@dataclass(frozen=True)
class TransactionSubmitted(TransactionEvent):
    """Emitted when transaction is submitted for processing."""
    
    transaction_type: str = ""
    amount: str = "0"
    currency_code: str = "USD"
    
    def to_dict(self) -> Dict[str, Any]:
        base = super().to_dict()
        base.update({
            "transaction_id": str(self.transaction_id),
            "transaction_type": self.transaction_type,
            "amount": self.amount,
            "currency_code": self.currency_code,
        })
        return base
    
    @classmethod
    def _from_dict_with_data(cls, data: Dict[str, Any], base_kwargs: Dict[str, Any]) -> "TransactionSubmitted":
        """Deserialize TransactionSubmitted from dictionary."""
        transaction_id = cls._parse_uuid(data.get("transaction_id"))
        if transaction_id is None:
            transaction_id = uuid4()
        return cls(
            transaction_id=transaction_id,
            transaction_type=data.get("transaction_type", ""),
            amount=data.get("amount", "0"),
            currency_code=data.get("currency_code", "USD"),
            **{k: v for k, v in base_kwargs.items() if k != "aggregate_id"},
        )


@dataclass(frozen=True)
class TransactionConfirmed(TransactionEvent):
    """Emitted when transaction is confirmed."""
    
    transaction_hash: str = ""
    previous_hash: Optional[str] = None
    amount: str = "0"
    currency_code: str = "USD"
    confirmed_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    
    def to_dict(self) -> Dict[str, Any]:
        base = super().to_dict()
        base.update({
            "transaction_id": str(self.transaction_id),
            "transaction_hash": self.transaction_hash,
            "previous_hash": self.previous_hash,
            "amount": self.amount,
            "currency_code": self.currency_code,
            "confirmed_at": self.confirmed_at.isoformat(),
        })
        return base
    
    @classmethod
    def _from_dict_with_data(cls, data: Dict[str, Any], base_kwargs: Dict[str, Any]) -> "TransactionConfirmed":
        """Deserialize TransactionConfirmed from dictionary."""
        transaction_id = cls._parse_uuid(data.get("transaction_id"))
        if transaction_id is None:
            transaction_id = uuid4()
        confirmed_at = cls._parse_datetime(data.get("confirmed_at")) or datetime.now(timezone.utc)
        return cls(
            transaction_id=transaction_id,
            transaction_hash=data.get("transaction_hash", ""),
            previous_hash=data.get("previous_hash"),
            amount=data.get("amount", "0"),
            currency_code=data.get("currency_code", "USD"),
            confirmed_at=confirmed_at,
            **{k: v for k, v in base_kwargs.items() if k != "aggregate_id"},
        )


@dataclass(frozen=True)
class TransactionFailed(TransactionEvent):
    """Emitted when transaction fails."""
    
    reason: str = ""
    error_code: str = ""
    error_details: Dict[str, Any] = field(default_factory=dict)
    
    def to_dict(self) -> Dict[str, Any]:
        base = super().to_dict()
        base.update({
            "transaction_id": str(self.transaction_id),
            "reason": self.reason,
            "error_code": self.error_code,
            "error_details": self.error_details,
        })
        return base
    
    @classmethod
    def _from_dict_with_data(cls, data: Dict[str, Any], base_kwargs: Dict[str, Any]) -> "TransactionFailed":
        """Deserialize TransactionFailed from dictionary."""
        transaction_id = cls._parse_uuid(data.get("transaction_id"))
        if transaction_id is None:
            transaction_id = uuid4()
        return cls(
            transaction_id=transaction_id,
            reason=data.get("reason", ""),
            error_code=data.get("error_code", ""),
            error_details=data.get("error_details", {}),
            **{k: v for k, v in base_kwargs.items() if k != "aggregate_id"},
        )


@dataclass(frozen=True)
class TransactionReversed(TransactionEvent):
    """Emitted when transaction is reversed."""
    
    original_transaction_id: UUID = field(default_factory=UUID)
    reversal_transaction_id: UUID = field(default_factory=UUID)
    reason: str = ""
    performed_by: Optional[UUID] = None
    
    def to_dict(self) -> Dict[str, Any]:
        base = super().to_dict()
        base.update({
            "transaction_id": str(self.transaction_id),
            "original_transaction_id": str(self.original_transaction_id),
            "reversal_transaction_id": str(self.reversal_transaction_id),
            "reason": self.reason,
            "performed_by": str(self.performed_by) if self.performed_by else None,
        })
        return base
    
    @classmethod
    def _from_dict_with_data(cls, data: Dict[str, Any], base_kwargs: Dict[str, Any]) -> "TransactionReversed":
        """Deserialize TransactionReversed from dictionary."""
        transaction_id = cls._parse_uuid(data.get("transaction_id"))
        if transaction_id is None:
            transaction_id = uuid4()
        original_transaction_id = cls._parse_uuid(data.get("original_transaction_id")) or uuid4()
        reversal_transaction_id = cls._parse_uuid(data.get("reversal_transaction_id")) or uuid4()
        performed_by = cls._parse_uuid(data.get("performed_by"))
        return cls(
            transaction_id=transaction_id,
            original_transaction_id=original_transaction_id,
            reversal_transaction_id=reversal_transaction_id,
            reason=data.get("reason", ""),
            performed_by=performed_by,
            **{k: v for k, v in base_kwargs.items() if k != "aggregate_id"},
        )


@dataclass(frozen=True)
class HashChainVerified(TransactionEvent):
    """Emitted when hash chain is verified."""
    
    verified_count: int = 0
    chain_length: int = 0
    started_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    completed_at: Optional[datetime] = None
    
    def to_dict(self) -> Dict[str, Any]:
        base = super().to_dict()
        base.update({
            "verified_count": self.verified_count,
            "chain_length": self.chain_length,
            "started_at": self.started_at.isoformat(),
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
        })
        return base
    
    @classmethod
    def _from_dict_with_data(cls, data: Dict[str, Any], base_kwargs: Dict[str, Any]) -> "HashChainVerified":
        """Deserialize HashChainVerified from dictionary."""
        started_at = cls._parse_datetime(data.get("started_at")) or datetime.now(timezone.utc)
        completed_at = cls._parse_datetime(data.get("completed_at"))
        return cls(
            verified_count=data.get("verified_count", 0),
            chain_length=data.get("chain_length", 0),
            started_at=started_at,
            completed_at=completed_at,
            **base_kwargs,
        )


@dataclass(frozen=True)
class HashChainVerificationFailed(TransactionEvent):
    """Emitted when hash chain verification fails."""
    
    failed_at_transaction_id: UUID = field(default_factory=uuid4)
    expected_hash: str = ""
    actual_hash: str = ""
    
    def to_dict(self) -> Dict[str, Any]:
        base = super().to_dict()
        base.update({
            "failed_at_transaction_id": str(self.failed_at_transaction_id),
            "expected_hash": self.expected_hash,
            "actual_hash": self.actual_hash,
        })
        return base
    
    @classmethod
    def _from_dict_with_data(cls, data: Dict[str, Any], base_kwargs: Dict[str, Any]) -> "HashChainVerificationFailed":
        """Deserialize HashChainVerificationFailed from dictionary."""
        failed_at_transaction_id = cls._parse_uuid(data.get("failed_at_transaction_id"))
        if failed_at_transaction_id is None:
            failed_at_transaction_id = uuid4()
        return cls(
            failed_at_transaction_id=failed_at_transaction_id,
            expected_hash=data.get("expected_hash", ""),
            actual_hash=data.get("actual_hash", ""),
            **base_kwargs,
        )
