"""
================================================================================
MODULE: events.ussd
PURPOSE: USSD domain events for the USSD ledger event-driven architecture.
         Provides events for session lifecycle, fraud detection, and security
         events following Event Sourcing patterns.
SCOPE: ISO 27001 (A.12.4, A.16.1), PCI DSS 4.0 (Req 10), SOC 2 Type II
AUTHOR: USSD Platform Team
VERSION: 1.0.0
DATE: 2024-04-08
REVIEW CYCLE: Quarterly

DEPENDENCIES:
    - dataclasses: Python data class support
    - datetime: Timezone-aware timestamp generation
    - uuid: Unique identifier support
    - events.base: DomainEvent base class
    - typing: Type hints for event data

SECURITY CLASSIFICATION: Internal/Confidential
================================================================================
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Optional
from uuid import UUID

from ussd_ledger.domain.events.base import DomainEvent


@dataclass(frozen=True)
class SessionEvent(DomainEvent):
    """Base class for USSD session events."""
    
    session_id: str = ""
    
    def __post_init__(self):
        super().__post_init__()
        if not self.event_type or self.event_type == self.__class__.__name__:
            object.__setattr__(self, "event_type", self.__class__.__name__)
    
    @classmethod
    def _from_dict_with_data(cls, data: Dict[str, Any], base_kwargs: Dict[str, Any]) -> "SessionEvent":
        """Deserialize session event from dictionary."""
        session_id = data.get("session_id", "")
        return cls(session_id=session_id, **base_kwargs)


@dataclass(frozen=True)
class SessionCreated(SessionEvent):
    """Emitted when a new USSD session is created."""
    
    # Override event_type after base class
    session_id: str = ""
    session_code: str = ""
    msisdn: str = ""  # Masked
    application_id: Optional[UUID] = None
    shortcode: Optional[str] = None
    operator_code: Optional[str] = None
    device_type: str = "feature_phone"
    language_code: str = "en"
    created_at: Optional[datetime] = None
    
    def __post_init__(self):
        super().__post_init__()
        # Ensure event_type is set correctly
        if not self.event_type or self.event_type == "SessionCreated":
            object.__setattr__(self, "event_type", "session_created")
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": str(self.event_id),
            "event_type": self.event_type,
            "version": self.version,
            "occurred_at": self.occurred_at.isoformat(),
            "session_id": self.session_id,
            "session_code": self.session_code,
            "msisdn": self.msisdn,
            "application_id": str(self.application_id) if self.application_id else None,
            "shortcode": self.shortcode,
            "operator_code": self.operator_code,
            "device_type": self.device_type,
            "language_code": self.language_code,
            "metadata": self.metadata,
        }
    
    @classmethod
    def _from_dict_with_data(cls, data: Dict[str, Any], base_kwargs: Dict[str, Any]) -> "SessionCreated":
        """Deserialize SessionCreated from dictionary."""
        created_at = cls._parse_datetime(data.get("created_at"))
        application_id = cls._parse_uuid(data.get("application_id"))
        return cls(
            session_id=data.get("session_id", ""),
            session_code=data.get("session_code", ""),
            msisdn=data.get("msisdn", ""),
            application_id=application_id,
            shortcode=data.get("shortcode"),
            operator_code=data.get("operator_code"),
            device_type=data.get("device_type", "feature_phone"),
            language_code=data.get("language_code", "en"),
            created_at=created_at,
            **base_kwargs,
        )


@dataclass(frozen=True)
class SessionInputReceived(SessionEvent):
    """Emitted when user input is received (masked - no PINs)."""
    
    event_type: str = "session_input_received"
    event_version: int = 1
    
    session_id: str = ""
    input_value: str = ""  # Masked for PINs
    current_state: str = ""
    created_at: datetime = None  # type: ignore
    
    def __post_init__(self):
        if self.created_at is None:
            object.__setattr__(self, "created_at", datetime.now(timezone.utc))
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": str(self.event_id),
            "event_type": self.event_type,
            "version": self.event_version,
            "occurred_at": self.occurred_at.isoformat(),
            "session_id": self.session_id,
            "input_value": self.input_value,
            "current_state": self.current_state,
            "metadata": self.metadata,
        }
    
    @classmethod
    def _from_dict_with_data(cls, data: Dict[str, Any], base_kwargs: Dict[str, Any]) -> "SessionInputReceived":
        """Deserialize SessionInputReceived from dictionary."""
        created_at = cls._parse_datetime(data.get("created_at")) or datetime.now(timezone.utc)
        return cls(
            session_id=data.get("session_id", ""),
            input_value=data.get("input_value", ""),
            current_state=data.get("current_state", ""),
            created_at=created_at,
            event_type=data.get("event_type", "session_input_received"),
            event_version=data.get("event_version", 1),
            **base_kwargs,
        )


@dataclass(frozen=True)
class SessionFinalized(SessionEvent):
    """Emitted when session is finalized (ready for completion)."""
    
    event_type: str = "session_finalized"
    event_version: int = 1
    
    session_id: str = ""
    final_state: str = ""
    finalized_at: datetime = None  # type: ignore
    
    def __post_init__(self):
        if self.finalized_at is None:
            object.__setattr__(self, "finalized_at", datetime.now(timezone.utc))
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": str(self.event_id),
            "event_type": self.event_type,
            "version": self.event_version,
            "occurred_at": self.occurred_at.isoformat(),
            "session_id": self.session_id,
            "final_state": self.final_state,
            "finalized_at": self.finalized_at.isoformat() if self.finalized_at else None,
            "metadata": self.metadata,
        }
    
    @classmethod
    def _from_dict_with_data(cls, data: Dict[str, Any], base_kwargs: Dict[str, Any]) -> "SessionFinalized":
        """Deserialize SessionFinalized from dictionary."""
        finalized_at = cls._parse_datetime(data.get("finalized_at")) or datetime.now(timezone.utc)
        return cls(
            session_id=data.get("session_id", ""),
            final_state=data.get("final_state", ""),
            finalized_at=finalized_at,
            event_type=data.get("event_type", "session_finalized"),
            event_version=data.get("event_version", 1),
            **base_kwargs,
        )


@dataclass(frozen=True)
class SessionCompleted(SessionEvent):
    """Emitted when session completes successfully."""
    
    event_type: str = "session_completed"
    event_version: int = 1
    
    session_id: str = ""
    duration_seconds: int = 0
    transaction_completed: bool = False
    transaction_id: Optional[UUID] = None
    final_state: str = ""
    completed_at: datetime = None  # type: ignore
    
    def __post_init__(self):
        if self.completed_at is None:
            object.__setattr__(self, "completed_at", datetime.now(timezone.utc))
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": str(self.event_id),
            "event_type": self.event_type,
            "version": self.event_version,
            "occurred_at": self.occurred_at.isoformat(),
            "session_id": self.session_id,
            "duration_seconds": self.duration_seconds,
            "transaction_completed": self.transaction_completed,
            "transaction_id": str(self.transaction_id) if self.transaction_id else None,
            "final_state": self.final_state,
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
            "metadata": self.metadata,
        }
    
    @classmethod
    def _from_dict_with_data(cls, data: Dict[str, Any], base_kwargs: Dict[str, Any]) -> "SessionCompleted":
        """Deserialize SessionCompleted from dictionary."""
        completed_at = cls._parse_datetime(data.get("completed_at")) or datetime.now(timezone.utc)
        transaction_id = cls._parse_uuid(data.get("transaction_id"))
        return cls(
            session_id=data.get("session_id", ""),
            duration_seconds=data.get("duration_seconds", 0),
            transaction_completed=data.get("transaction_completed", False),
            transaction_id=transaction_id,
            final_state=data.get("final_state", ""),
            completed_at=completed_at,
            event_type=data.get("event_type", "session_completed"),
            event_version=data.get("event_version", 1),
            **base_kwargs,
        )


@dataclass(frozen=True)
class SessionTerminated(SessionEvent):
    """Emitted when session is terminated (not completed)."""
    
    event_type: str = "session_terminated"
    event_version: int = 1
    
    session_id: str = ""
    reason: str = ""
    terminated_by: Optional[str] = None
    terminated_at: datetime = None  # type: ignore
    
    def __post_init__(self):
        if self.terminated_at is None:
            object.__setattr__(self, "terminated_at", datetime.now(timezone.utc))
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": str(self.event_id),
            "event_type": self.event_type,
            "version": self.event_version,
            "occurred_at": self.occurred_at.isoformat(),
            "session_id": self.session_id,
            "reason": self.reason,
            "terminated_by": self.terminated_by,
            "terminated_at": self.terminated_at.isoformat() if self.terminated_at else None,
            "metadata": self.metadata,
        }
    
    @classmethod
    def _from_dict_with_data(cls, data: Dict[str, Any], base_kwargs: Dict[str, Any]) -> "SessionTerminated":
        """Deserialize SessionTerminated from dictionary."""
        terminated_at = cls._parse_datetime(data.get("terminated_at")) or datetime.now(timezone.utc)
        return cls(
            session_id=data.get("session_id", ""),
            reason=data.get("reason", ""),
            terminated_by=data.get("terminated_by"),
            terminated_at=terminated_at,
            event_type=data.get("event_type", "session_terminated"),
            event_version=data.get("event_version", 1),
            **base_kwargs,
        )


@dataclass(frozen=True)
class SessionExpired(SessionEvent):
    """Emitted when session times out."""
    
    event_type: str = "session_expired"
    event_version: int = 1
    
    session_id: str = ""
    expired_at: datetime = None  # type: ignore
    last_activity_at: datetime = None  # type: ignore
    
    def __post_init__(self):
        if self.expired_at is None:
            object.__setattr__(self, "expired_at", datetime.now(timezone.utc))
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": str(self.event_id),
            "event_type": self.event_type,
            "version": self.event_version,
            "occurred_at": self.occurred_at.isoformat(),
            "session_id": self.session_id,
            "expired_at": self.expired_at.isoformat() if self.expired_at else None,
            "last_activity_at": self.last_activity_at.isoformat() if self.last_activity_at else None,
            "metadata": self.metadata,
        }
    
    @classmethod
    def _from_dict_with_data(cls, data: Dict[str, Any], base_kwargs: Dict[str, Any]) -> "SessionExpired":
        """Deserialize SessionExpired from dictionary."""
        expired_at = cls._parse_datetime(data.get("expired_at")) or datetime.now(timezone.utc)
        last_activity_at = cls._parse_datetime(data.get("last_activity_at"))
        return cls(
            session_id=data.get("session_id", ""),
            expired_at=expired_at,
            last_activity_at=last_activity_at,
            event_type=data.get("event_type", "session_expired"),
            event_version=data.get("event_version", 1),
            **base_kwargs,
        )


@dataclass(frozen=True)
class SessionFraudDetected(SessionEvent):
    """Emitted when suspicious activity is detected."""
    
    event_type: str = "session_fraud_detected"
    event_version: int = 1
    severity: str = "warning"
    
    session_id: str = ""
    reason: str = ""
    fraud_score: int = 0
    detected_at: datetime = None  # type: ignore
    
    def __post_init__(self):
        if self.detected_at is None:
            object.__setattr__(self, "detected_at", datetime.now(timezone.utc))
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": str(self.event_id),
            "event_type": self.event_type,
            "version": self.event_version,
            "occurred_at": self.occurred_at.isoformat(),
            "severity": self.severity,
            "session_id": self.session_id,
            "reason": self.reason,
            "fraud_score": self.fraud_score,
            "detected_at": self.detected_at.isoformat() if self.detected_at else None,
            "metadata": self.metadata,
        }
    
    @classmethod
    def _from_dict_with_data(cls, data: Dict[str, Any], base_kwargs: Dict[str, Any]) -> "SessionFraudDetected":
        """Deserialize SessionFraudDetected from dictionary."""
        detected_at = cls._parse_datetime(data.get("detected_at")) or datetime.now(timezone.utc)
        return cls(
            session_id=data.get("session_id", ""),
            reason=data.get("reason", ""),
            fraud_score=data.get("fraud_score", 0),
            detected_at=detected_at,
            event_type=data.get("event_type", "session_fraud_detected"),
            event_version=data.get("event_version", 1),
            severity=data.get("severity", "warning"),
            **base_kwargs,
        )


@dataclass(frozen=True)
class SimSwapDetected(DomainEvent):
    """Emitted when SIM swap is detected during session."""
    
    event_type: str = "sim_swap_detected"
    event_version: int = 1
    severity: str = "critical"
    
    session_id: str = ""
    previous_imsi: Optional[str] = None  # Truncated hash
    current_imsi: Optional[str] = None  # Truncated hash
    detected_at: datetime = None  # type: ignore
    
    def __post_init__(self):
        if self.detected_at is None:
            object.__setattr__(self, "detected_at", datetime.now(timezone.utc))
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": str(self.event_id),
            "event_type": self.event_type,
            "version": self.event_version,
            "occurred_at": self.occurred_at.isoformat(),
            "severity": self.severity,
            "session_id": self.session_id,
            "previous_imsi": self.previous_imsi,
            "current_imsi": self.current_imsi,
            "detected_at": self.detected_at.isoformat() if self.detected_at else None,
            "metadata": self.metadata,
        }
    
    @classmethod
    def _from_dict_with_data(cls, data: Dict[str, Any], base_kwargs: Dict[str, Any]) -> "SimSwapDetected":
        """Deserialize SimSwapDetected from dictionary."""
        detected_at = cls._parse_datetime(data.get("detected_at")) or datetime.now(timezone.utc)
        return cls(
            session_id=data.get("session_id", ""),
            previous_imsi=data.get("previous_imsi"),
            current_imsi=data.get("current_imsi"),
            detected_at=detected_at,
            event_type=data.get("event_type", "sim_swap_detected"),
            event_version=data.get("event_version", 1),
            severity=data.get("severity", "critical"),
            **base_kwargs,
        )


@dataclass(frozen=True)
class PinVerificationFailed(DomainEvent):
    """Emitted when PIN verification fails."""
    
    event_type: str = "pin_verification_failed"
    event_version: int = 1
    severity: str = "warning"
    
    session_id: str = ""
    attempts_remaining: int = 0
    
    def __post_init__(self):
        super().__post_init__()
        if not self.event_type:
            object.__setattr__(self, "event_type", "pin_verification_failed")
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": str(self.event_id),
            "event_type": self.event_type,
            "version": self.event_version,
            "occurred_at": self.occurred_at.isoformat(),
            "severity": self.severity,
            "session_id": self.session_id,
            "attempts_remaining": self.attempts_remaining,
            "metadata": self.metadata,
        }
    
    @classmethod
    def _from_dict_with_data(cls, data: Dict[str, Any], base_kwargs: Dict[str, Any]) -> "PinVerificationFailed":
        """Deserialize PinVerificationFailed from dictionary."""
        return cls(
            session_id=data.get("session_id", ""),
            attempts_remaining=data.get("attempts_remaining", 0),
            event_type=data.get("event_type", "pin_verification_failed"),
            event_version=data.get("event_version", 1),
            severity=data.get("severity", "warning"),
            **base_kwargs,
        )


@dataclass(frozen=True)
class PinLocked(DomainEvent):
    """Emitted when PIN is locked due to max attempts."""
    
    event_type: str = "pin_locked"
    event_version: int = 1
    severity: str = "error"
    
    session_id: str = ""
    lock_duration_minutes: int = 30
    
    def __post_init__(self):
        super().__post_init__()
        if not self.event_type:
            object.__setattr__(self, "event_type", "pin_locked")
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": str(self.event_id),
            "event_type": self.event_type,
            "version": self.event_version,
            "occurred_at": self.occurred_at.isoformat(),
            "severity": self.severity,
            "session_id": self.session_id,
            "lock_duration_minutes": self.lock_duration_minutes,
            "metadata": self.metadata,
        }
    
    @classmethod
    def _from_dict_with_data(cls, data: Dict[str, Any], base_kwargs: Dict[str, Any]) -> "PinLocked":
        """Deserialize PinLocked from dictionary."""
        return cls(
            session_id=data.get("session_id", ""),
            lock_duration_minutes=data.get("lock_duration_minutes", 30),
            event_type=data.get("event_type", "pin_locked"),
            event_version=data.get("event_version", 1),
            severity=data.get("severity", "error"),
            **base_kwargs,
        )


@dataclass(frozen=True)
class SessionNavigated(SessionEvent):
    """Emitted when user navigates between menus."""
    
    event_type: str = "session_navigated"
    event_version: int = 1
    
    session_id: str = ""
    from_menu: str = ""
    to_menu: str = ""
    navigation_action: str = ""  # NEXT, BACK, HOME, END
    user_input: Optional[str] = None
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": str(self.event_id),
            "event_type": self.event_type,
            "version": self.event_version,
            "occurred_at": self.occurred_at.isoformat(),
            "session_id": self.session_id,
            "from_menu": self.from_menu,
            "to_menu": self.to_menu,
            "navigation_action": self.navigation_action,
            "user_input": self.user_input,
            "metadata": self.metadata,
        }
    
    @classmethod
    def _from_dict_with_data(cls, data: Dict[str, Any], base_kwargs: Dict[str, Any]) -> "SessionNavigated":
        """Deserialize SessionNavigated from dictionary."""
        return cls(
            session_id=data.get("session_id", ""),
            from_menu=data.get("from_menu", ""),
            to_menu=data.get("to_menu", ""),
            navigation_action=data.get("navigation_action", ""),
            user_input=data.get("user_input"),
            event_type=data.get("event_type", "session_navigated"),
            event_version=data.get("event_version", 1),
            **base_kwargs,
        )
