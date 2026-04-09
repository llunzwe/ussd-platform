"""
================================================================================
MODULE: events.account
PURPOSE: Account domain events for the USSD ledger event-driven architecture.
         Provides events for account lifecycle, KYC verification, and balance
         changes following Event Sourcing patterns.
SCOPE: ISO 27001 (A.12.4, A.16.1), PCI DSS 4.0 (Req 10), SOC 2 Type II
AUTHOR: USSD Platform Team
VERSION: 1.0.0
DATE: 2024-04-08
REVIEW CYCLE: Quarterly

DEPENDENCIES:
    - dataclasses: Python data class support
    - datetime: Timestamp generation
    - uuid: Unique identifier support
    - events.base: DomainEvent base class

SECURITY CLASSIFICATION: Internal/Confidential
================================================================================
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, Optional
from uuid import UUID, uuid4

from .base import DomainEvent


@dataclass(frozen=True)
class AccountEvent(DomainEvent):
    """Base account event."""
    
    account_id: UUID = field(default_factory=uuid4)
    
    def __post_init__(self):
        super().__post_init__()
        object.__setattr__(self, "aggregate_id", self.account_id)
    
    @classmethod
    def _from_dict_with_data(cls, data: Dict[str, Any], base_kwargs: Dict[str, Any]) -> "AccountEvent":
        """Deserialize account event from dictionary."""
        account_id = cls._parse_uuid(data.get("account_id"))
        if account_id is None:
            account_id = uuid4()
        return cls(account_id=account_id, **base_kwargs)


@dataclass(frozen=True)
class AccountCreated(AccountEvent):
    """Emitted when account is created."""
    
    account_type: str = ""
    application_id: UUID = field(default_factory=uuid4)
    msisdn: Optional[str] = None
    currency_code: str = "USD"
    
    def to_dict(self) -> Dict[str, Any]:
        base = super().to_dict()
        base.update({
            "account_id": str(self.account_id),
            "account_type": self.account_type,
            "application_id": str(self.application_id),
            "msisdn": self.msisdn,
            "currency_code": self.currency_code,
        })
        return base
    
    @classmethod
    def _from_dict_with_data(cls, data: Dict[str, Any], base_kwargs: Dict[str, Any]) -> "AccountCreated":
        """Deserialize AccountCreated from dictionary."""
        account_id = cls._parse_uuid(data.get("account_id"))
        if account_id is None:
            account_id = uuid4()
        application_id = cls._parse_uuid(data.get("application_id"))
        if application_id is None:
            application_id = uuid4()
        return cls(
            account_id=account_id,
            account_type=data.get("account_type", ""),
            application_id=application_id,
            msisdn=data.get("msisdn"),
            currency_code=data.get("currency_code", "USD"),
            **{k: v for k, v in base_kwargs.items() if k != "aggregate_id"},
        )


@dataclass(frozen=True)
class AccountActivated(AccountEvent):
    """Emitted when account is activated."""
    
    performed_by: Optional[UUID] = None
    
    def to_dict(self) -> Dict[str, Any]:
        base = super().to_dict()
        base.update({
            "account_id": str(self.account_id),
            "performed_by": str(self.performed_by) if self.performed_by else None,
        })
        return base
    
    @classmethod
    def _from_dict_with_data(cls, data: Dict[str, Any], base_kwargs: Dict[str, Any]) -> "AccountActivated":
        """Deserialize AccountActivated from dictionary."""
        account_id = cls._parse_uuid(data.get("account_id")) or uuid4()
        performed_by = cls._parse_uuid(data.get("performed_by"))
        return cls(
            account_id=account_id,
            performed_by=performed_by,
            **{k: v for k, v in base_kwargs.items() if k != "aggregate_id"},
        )


@dataclass(frozen=True)
class AccountFrozen(AccountEvent):
    """Emitted when account is frozen."""
    
    reason: str = ""
    performed_by: Optional[UUID] = None
    
    def to_dict(self) -> Dict[str, Any]:
        base = super().to_dict()
        base.update({
            "account_id": str(self.account_id),
            "reason": self.reason,
            "performed_by": str(self.performed_by) if self.performed_by else None,
        })
        return base
    
    @classmethod
    def _from_dict_with_data(cls, data: Dict[str, Any], base_kwargs: Dict[str, Any]) -> "AccountFrozen":
        """Deserialize AccountFrozen from dictionary."""
        account_id = cls._parse_uuid(data.get("account_id")) or uuid4()
        performed_by = cls._parse_uuid(data.get("performed_by"))
        return cls(
            account_id=account_id,
            reason=data.get("reason", ""),
            performed_by=performed_by,
            **{k: v for k, v in base_kwargs.items() if k != "aggregate_id"},
        )


@dataclass(frozen=True)
class AccountUnfrozen(AccountEvent):
    """Emitted when account is unfrozen."""
    
    performed_by: Optional[UUID] = None
    
    def to_dict(self) -> Dict[str, Any]:
        base = super().to_dict()
        base.update({
            "account_id": str(self.account_id),
            "performed_by": str(self.performed_by) if self.performed_by else None,
        })
        return base
    
    @classmethod
    def _from_dict_with_data(cls, data: Dict[str, Any], base_kwargs: Dict[str, Any]) -> "AccountUnfrozen":
        """Deserialize AccountUnfrozen from dictionary."""
        account_id = cls._parse_uuid(data.get("account_id")) or uuid4()
        performed_by = cls._parse_uuid(data.get("performed_by"))
        return cls(
            account_id=account_id,
            performed_by=performed_by,
            **{k: v for k, v in base_kwargs.items() if k != "aggregate_id"},
        )


@dataclass(frozen=True)
class AccountClosed(AccountEvent):
    """Emitted when account is closed."""
    
    reason: str = ""
    performed_by: Optional[UUID] = None
    final_balance: str = "0"
    
    def to_dict(self) -> Dict[str, Any]:
        base = super().to_dict()
        base.update({
            "account_id": str(self.account_id),
            "reason": self.reason,
            "performed_by": str(self.performed_by) if self.performed_by else None,
            "final_balance": self.final_balance,
        })
        return base
    
    @classmethod
    def _from_dict_with_data(cls, data: Dict[str, Any], base_kwargs: Dict[str, Any]) -> "AccountClosed":
        """Deserialize AccountClosed from dictionary."""
        account_id = cls._parse_uuid(data.get("account_id")) or uuid4()
        performed_by = cls._parse_uuid(data.get("performed_by"))
        return cls(
            account_id=account_id,
            reason=data.get("reason", ""),
            performed_by=performed_by,
            final_balance=data.get("final_balance", "0"),
            **{k: v for k, v in base_kwargs.items() if k != "aggregate_id"},
        )


@dataclass(frozen=True)
class KycVerified(AccountEvent):
    """Emitted when KYC is verified."""
    
    kyc_level: str = "basic"
    performed_by: Optional[UUID] = None
    
    def to_dict(self) -> Dict[str, Any]:
        base = super().to_dict()
        base.update({
            "account_id": str(self.account_id),
            "kyc_level": self.kyc_level,
            "performed_by": str(self.performed_by) if self.performed_by else None,
        })
        return base
    
    @classmethod
    def _from_dict_with_data(cls, data: Dict[str, Any], base_kwargs: Dict[str, Any]) -> "KycVerified":
        """Deserialize KycVerified from dictionary."""
        account_id = cls._parse_uuid(data.get("account_id")) or uuid4()
        performed_by = cls._parse_uuid(data.get("performed_by"))
        return cls(
            account_id=account_id,
            kyc_level=data.get("kyc_level", "basic"),
            performed_by=performed_by,
            **{k: v for k, v in base_kwargs.items() if k != "aggregate_id"},
        )


@dataclass(frozen=True)
class BalanceUpdated(AccountEvent):
    """Emitted when account balance is updated."""
    
    previous_balance: str = "0"
    new_balance: str = "0"
    currency_code: str = "USD"
    reason: str = ""
    
    def to_dict(self) -> Dict[str, Any]:
        base = super().to_dict()
        base.update({
            "account_id": str(self.account_id),
            "previous_balance": self.previous_balance,
            "new_balance": self.new_balance,
            "currency_code": self.currency_code,
            "reason": self.reason,
        })
        return base
    
    @classmethod
    def _from_dict_with_data(cls, data: Dict[str, Any], base_kwargs: Dict[str, Any]) -> "BalanceUpdated":
        """Deserialize BalanceUpdated from dictionary."""
        account_id = cls._parse_uuid(data.get("account_id")) or uuid4()
        return cls(
            account_id=account_id,
            previous_balance=data.get("previous_balance", "0"),
            new_balance=data.get("new_balance", "0"),
            currency_code=data.get("currency_code", "USD"),
            reason=data.get("reason", ""),
            **{k: v for k, v in base_kwargs.items() if k != "aggregate_id"},
        )
