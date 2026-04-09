"""USSD Session domain entity - aligned with PostgreSQL immutable ledger.

This module implements the USSD Session aggregate root aligned with the
enterprise-grade PostgreSQL schema defined in V053__ussd_session_state.sql
and V054__app_agent_sessions.sql.

Compliance:
- ISO/IEC 27001:2022 (A.8.1, A.8.5, A.9.4, A.12.1)
- GDPR Article 5(1)(e) - Storage limitation
- PCI DSS 4.0 - Session security
"""

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

from ussd_ledger.domain.ussd.enums import (
    EventSeverity,
    EventType,
    InteractionType,
    SessionStatus,
    SessionTerminationReason,
)


@dataclass
class SessionContext:
    """USSD session context data - aligned with ussd.ussd_sessions.context_data."""
    
    device_type: str = "feature_phone"
    language_code: str = "en"
    location: Optional[str] = None
    network_operator: Optional[str] = None
    country_code: Optional[str] = None
    cell_tower_id: Optional[str] = None
    
    # Menu navigation
    menu_state: str = "START"
    previous_menu: Optional[str] = None
    menu_stack: List[str] = field(default_factory=list)
    
    # Transaction data being built
    pending_action: Optional[str] = None
    recipient_msisdn: Optional[str] = None
    amount: Optional[str] = None
    transaction_type: Optional[str] = None
    
    # Security
    pin_attempts: int = 0
    pin_verified: bool = False
    mfa_verified: bool = False
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert context to dictionary for JSONB storage."""
        return {
            "device_type": self.device_type,
            "language_code": self.language_code,
            "location": self.location,
            "network_operator": self.network_operator,
            "country_code": self.country_code,
            "cell_tower_id": self.cell_tower_id,
            "menu_state": self.menu_state,
            "previous_menu": self.previous_menu,
            "menu_stack": self.menu_stack,
            "pending_action": self.pending_action,
            "recipient_msisdn": self.recipient_msisdn,
            "amount": self.amount,
            "transaction_type": self.transaction_type,
            "pin_verified": self.pin_verified,
            "mfa_verified": self.mfa_verified,
        }
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SessionContext":
        """Create context from dictionary."""
        return cls(
            device_type=data.get("device_type", "feature_phone"),
            language_code=data.get("language_code", "en"),
            location=data.get("location"),
            network_operator=data.get("network_operator"),
            country_code=data.get("country_code"),
            cell_tower_id=data.get("cell_tower_id"),
            menu_state=data.get("menu_state", "START"),
            previous_menu=data.get("previous_menu"),
            menu_stack=data.get("menu_stack", []),
            pending_action=data.get("pending_action"),
            recipient_msisdn=data.get("recipient_msisdn"),
            amount=data.get("amount"),
            transaction_type=data.get("transaction_type"),
            pin_attempts=data.get("pin_attempts", 0),
            pin_verified=data.get("pin_verified", False),
            mfa_verified=data.get("mfa_verified", False),
        )


@dataclass
class VelocityFlags:
    """Velocity limit tracking for fraud detection."""
    
    rapid_session_creation: bool = False
    max_sessions_exceeded: bool = False
    geolocation_anomaly: bool = False
    device_mismatch: bool = False
    sim_change_detected: bool = False
    
    def to_dict(self) -> Dict[str, bool]:
        return {
            "rapid_session_creation": self.rapid_session_creation,
            "max_sessions_exceeded": self.max_sessions_exceeded,
            "geolocation_anomaly": self.geolocation_anomaly,
            "device_mismatch": self.device_mismatch,
            "sim_change_detected": self.sim_change_detected,
        }


@dataclass
class SessionResponse:
    """USSD session response to user."""
    
    text: str
    session_status: SessionStatus
    current_state: str
    input_type: str = "text"  # text, numeric, pin, select
    expected_format: Optional[str] = None
    options: Optional[List[Dict[str, str]]] = None
    terminate_session: bool = False


@dataclass
class UssdSession:
    """
    USSD Session Aggregate - aligned with ussd.ussd_sessions table.
    
    This entity represents a USSD session with enterprise-grade security
    features including PII encryption, hash chain integrity, fraud detection,
    and comprehensive audit trails.
    
    Database Mapping:
        - ussd.ussd_sessions: Primary session storage
        - ussd.session_data: Key-value context storage
        - ussd.session_history: Interaction audit trail
        - ussd.session_events: Security event log
    
    Invariants:
        - MSISDN must be encrypted at rest
        - Session hash is immutable after creation
        - Multi-layer timeout enforcement
        - Fraud score auto-calculated
        - PIN attempts tracked (max 3)
    """
    
    # Identity - aligned with ussd.ussd_sessions
    session_id: UUID = field(default_factory=uuid4)
    session_code: str = field(default="")
    
    # User identification with PII protection
    msisdn: str = ""  # Transient - cleared after encryption
    msisdn_hash: Optional[str] = None  # SHA-256 for lookups
    msisdn_encrypted: Optional[bytes] = None  # AES-256-GCM
    account_id: Optional[UUID] = None
    
    # Application context
    application_id: Optional[UUID] = None
    current_role_id: Optional[UUID] = None
    shortcode: Optional[str] = None
    operator_code: Optional[str] = None
    
    # Session state machine
    status: SessionStatus = SessionStatus.ACTIVE
    menu_state: str = "START"
    is_finalized: bool = False
    is_completed: bool = False
    completion_status: Optional[str] = None
    
    # Context
    context: SessionContext = field(default_factory=SessionContext)
    input_history: List[str] = field(default_factory=list)
    
    # Transaction correlation
    pending_transaction_id: Optional[UUID] = None
    completed_transaction_ids: List[UUID] = field(default_factory=list)
    
    # Multi-layer timeout management (ISO 27001 A.8.11)
    started_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    last_activity_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    network_timeout_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc) + timedelta(minutes=2))
    application_timeout_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc) + timedelta(minutes=5))
    absolute_timeout_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc) + timedelta(minutes=15))
    finalized_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    ended_at: Optional[datetime] = None
    
    # Security - device fingerprinting and SIM detection
    device_fingerprint: Optional[str] = None
    device_fingerprint_id: Optional[UUID] = None
    imsi_hash: Optional[str] = None
    imei_hash: Optional[str] = None
    sim_serial_hash: Optional[str] = None
    sim_first_seen_at: Optional[datetime] = None
    source_ip: Optional[str] = None
    
    # Fraud detection
    fraud_score: int = 0  # 0-100
    velocity_flags: VelocityFlags = field(default_factory=VelocityFlags)
    is_suspicious: bool = False
    suspicion_reason: Optional[str] = None
    
    # Hash chain for integrity
    session_hash: Optional[str] = None
    previous_session_hash: Optional[str] = None
    
    # Termination
    termination_reason: Optional[SessionTerminationReason] = None
    
    # Audit
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    created_by: Optional[UUID] = None
    
    # Events (not persisted)
    _events: List[Any] = field(default_factory=list, repr=False)
    
    def __post_init__(self):
        """Initialize session with defaults."""
        if not self.session_code:
            self.session_code = f"USSD-{self.session_id.hex[:8].upper()}"
    
    @classmethod
    def create(
        cls,
        msisdn: str,
        shortcode: str,
        application_id: UUID,
        operator_code: Optional[str] = None,
        device_type: str = "feature_phone",
        language_code: str = "en",
        network_operator: Optional[str] = None,
        country_code: Optional[str] = None,
        device_fingerprint: Optional[str] = None,
        imsi_hash: Optional[str] = None,
        imei_hash: Optional[str] = None,
        sim_serial_hash: Optional[str] = None,
        source_ip: Optional[str] = None,
        previous_session_hash: Optional[str] = None,
        network_timeout_minutes: int = 2,
        application_timeout_minutes: int = 5,
        absolute_timeout_minutes: int = 15,
        created_by: Optional[UUID] = None,
    ) -> "UssdSession":
        """
        Factory method to create a new USSD session.
        
        Args:
            msisdn: Phone number in E.164 format (+XXXXXXXXXXX)
            shortcode: USSD shortcode dialed (e.g., *123#)
            application_id: Application context for RLS
            operator_code: Mobile network operator code
            device_type: Type of device (feature_phone, smartphone)
            language_code: ISO language code (e.g., 'en', 'fr')
            network_operator: Network operator name
            country_code: ISO country code (e.g., 'ZW', 'ZA')
            device_fingerprint: Hashed device fingerprint
            imsi_hash: Hashed IMSI for SIM swap detection
            imei_hash: Hashed IMEI for device tracking
            sim_serial_hash: Hashed SIM serial number
            source_ip: Source IP address
            previous_session_hash: Hash chain link
            network_timeout_minutes: Network layer timeout (default 2)
            application_timeout_minutes: Application timeout (default 5)
            absolute_timeout_minutes: Absolute max session (default 15)
            created_by: User/system that created the session
        
        Returns:
            New UssdSession instance
        """
        now = datetime.now(timezone.utc)
        session_id = uuid4()
        session_code = f"USSD-{session_id.hex[:8].upper()}"
        
        session = cls(
            session_id=session_id,
            session_code=session_code,
            msisdn=msisdn,
            application_id=application_id,
            shortcode=shortcode,
            operator_code=operator_code,
            device_fingerprint=device_fingerprint,
            imsi_hash=imsi_hash,
            imei_hash=imei_hash,
            sim_serial_hash=sim_serial_hash,
            source_ip=source_ip,
            previous_session_hash=previous_session_hash,
            created_by=created_by,
        )
        
        # Set timeouts
        session.started_at = now
        session.last_activity_at = now
        session.network_timeout_at = now + timedelta(minutes=network_timeout_minutes)
        session.application_timeout_at = now + timedelta(minutes=application_timeout_minutes)
        session.absolute_timeout_at = now + timedelta(minutes=absolute_timeout_minutes)
        
        # Set context
        session.context.device_type = device_type
        session.context.language_code = language_code
        session.context.network_operator = network_operator
        session.context.country_code = country_code
        session.context.menu_state = "START"
        
        # Emit creation event
        from ussd_ledger.domain.events.ussd import SessionCreated
        session._add_event(SessionCreated(
            session_id=str(session.session_id),
            session_code=session_code,
            msisdn=session._mask_msisdn(msisdn),
            application_id=application_id,
            shortcode=shortcode,
            operator_code=operator_code,
            device_type=device_type,
            language_code=language_code,
            created_at=now,
        ))
        
        return session
    
    def process_input(
        self,
        input_value: str,
        processing_time_ms: Optional[int] = None,
    ) -> SessionResponse:
        """
        Process user input and transition state.
        
        Args:
            input_value: User's input
            processing_time_ms: Processing time for metrics
        
        Returns:
            Session response
        
        Raises:
            SessionExpiredException: If session has timed out
            PinVerificationFailed: If PIN verification fails
            PinLocked: If max PIN attempts exceeded
        """
        # Check timeouts
        if self.is_expired():
            self._expire()
            from ussd_ledger.domain.exceptions.ussd import SessionExpiredException
            raise SessionExpiredException(str(self.session_id))
        
        # Mask sensitive input
        masked_input = self._mask_input(input_value)
        
        # Record input in history (never store PINs)
        if self.context.menu_state not in ("PIN_INPUT", "PIN_CONFIRM"):
            self.input_history.append(masked_input)
        
        # Extend timeouts
        self._extend_timeouts()
        
        # Emit event
        from ussd_ledger.domain.events.ussd import SessionInputReceived
        self._add_event(SessionInputReceived(
            session_id=str(self.session_id),
            input_value=masked_input,
            current_state=self.context.menu_state,
            created_at=datetime.now(timezone.utc),
        ))
        
        return SessionResponse(
            text=f"Processed: {masked_input}",
            session_status=self.status,
            current_state=self.context.menu_state,
        )
    
    def verify_pin(self, pin: str, correct_pin_hash: str) -> bool:
        """
        Verify PIN with attempt tracking.
        
        Args:
            pin: PIN entered by user
            correct_pin_hash: Expected PIN hash
        
        Returns:
            True if PIN is correct
        
        Raises:
            PinVerificationFailed: If PIN is incorrect
            PinLocked: If max attempts exceeded
        """
        import hashlib
        import hmac
        
        # Hash provided PIN using SHA-256
        pin_hash = hashlib.sha256(pin.encode()).hexdigest()
        
        # Use constant-time comparison to prevent timing attacks
        # hmac.compare_digest() compares strings in constant time
        if hmac.compare_digest(pin_hash, correct_pin_hash):
            self.context.pin_verified = True
            self.context.pin_attempts = 0
            return True
        else:
            self.context.pin_attempts += 1
            remaining = 3 - self.context.pin_attempts
            
            if remaining <= 0:
                from ussd_ledger.domain.exceptions.ussd import PinLocked
                self.terminate(SessionTerminationReason.MAX_PIN_ATTEMPTS)
                raise PinLocked(30)
            
            from ussd_ledger.domain.exceptions.ussd import PinVerificationFailed
            raise PinVerificationFailed(remaining)
    
    def navigate_to(self, new_menu: str, navigation_action: str = "NEXT") -> None:
        """
        Navigate to new menu state.
        
        Args:
            new_menu: Target menu identifier
            navigation_action: Type of navigation (NEXT, BACK, HOME, END)
        """
        # Update menu stack
        if navigation_action == "NEXT":
            self.context.menu_stack.append(new_menu)
        elif navigation_action == "BACK" and self.context.menu_stack:
            self.context.menu_stack.pop()
        elif navigation_action == "HOME":
            self.context.menu_stack.clear()
            self.context.menu_stack.append("START")
        
        self.context.previous_menu = self.context.menu_state
        self.context.menu_state = new_menu
        self.last_activity_at = datetime.now(timezone.utc)
    
    def link_account(self, account_id: UUID) -> None:
        """Link session to account."""
        self.account_id = account_id
    
    def link_transaction(self, transaction_id: UUID) -> None:
        """Link pending transaction to session."""
        self.pending_transaction_id = transaction_id
    
    def complete_transaction(self, transaction_id: UUID) -> None:
        """Mark transaction as completed."""
        self.completed_transaction_ids.append(transaction_id)
        self.pending_transaction_id = None
    
    def finalize(self, final_state: str = "COMPLETED") -> None:
        """
        Finalize the session (prepare for completion).
        
        Args:
            final_state: Final menu state
        """
        if self.is_finalized:
            return
        
        self.is_finalized = True
        self.finalized_at = datetime.now(timezone.utc)
        self.context.menu_state = final_state
        
        # Emit event
        from ussd_ledger.domain.events.ussd import SessionFinalized
        self._add_event(SessionFinalized(
            session_id=str(self.session_id),
            final_state=final_state,
            finalized_at=self.finalized_at,
        ))
    
    def complete(self, completion_status: str = "SUCCESS") -> None:
        """
        Complete the session successfully.
        
        Args:
            completion_status: Status of completion (SUCCESS, FAILED, etc.)
        """
        if not self.is_finalized:
            self.finalize()
        
        if self.is_completed:
            return
        
        now = datetime.now(timezone.utc)
        duration_seconds = int((now - self.started_at).total_seconds())
        
        self.is_completed = True
        self.completion_status = completion_status
        self.completed_at = now
        self.status = SessionStatus.ENDED
        self.ended_at = now
        self.termination_reason = SessionTerminationReason.USER_ENDED
        
        # Emit event
        from ussd_ledger.domain.events.ussd import SessionCompleted
        self._add_event(SessionCompleted(
            session_id=str(self.session_id),
            duration_seconds=duration_seconds,
            transaction_completed=len(self.completed_transaction_ids) > 0,
            transaction_id=self.completed_transaction_ids[-1] if self.completed_transaction_ids else None,
            final_state=self.context.menu_state,
            completed_at=now,
        ))
    
    def terminate(
        self,
        reason: SessionTerminationReason,
        terminated_by: Optional[str] = None,
    ) -> None:
        """
        Terminate the session.
        
        Args:
            reason: Reason for termination
            terminated_by: Entity that terminated the session
        """
        if self.status != SessionStatus.ACTIVE:
            return
        
        now = datetime.now(timezone.utc)
        
        # Determine status based on reason
        if reason == SessionTerminationReason.AUTO_TIMEOUT:
            self.status = SessionStatus.TIMEOUT
        elif reason == SessionTerminationReason.ERROR_OCCURRED:
            self.status = SessionStatus.ERROR
        elif reason == SessionTerminationReason.FRAUD_DETECTED:
            self.status = SessionStatus.SUSPENDED
        else:
            self.status = SessionStatus.ENDED
        
        self.termination_reason = reason
        self.ended_at = now
        
        # Emit event
        from ussd_ledger.domain.events.ussd import SessionTerminated
        self._add_event(SessionTerminated(
            session_id=str(self.session_id),
            reason=reason.value,
            terminated_by=terminated_by,
            terminated_at=now,
        ))
    
    def flag_suspicious(self, reason: str, fraud_score: int = 50) -> None:
        """
        Flag session as suspicious for fraud detection.
        
        Args:
            reason: Why session is suspicious
            fraud_score: Risk score 0-100
        """
        self.is_suspicious = True
        self.suspicion_reason = reason
        self.fraud_score = max(self.fraud_score, fraud_score)
        
        # Emit event
        from ussd_ledger.domain.events.ussd import SessionFraudDetected
        self._add_event(SessionFraudDetected(
            session_id=str(self.session_id),
            reason=reason,
            fraud_score=fraud_score,
            detected_at=datetime.now(timezone.utc),
        ))
    
    def detect_sim_swap(
        self,
        previous_imsi_hash: Optional[str],
        previous_imei_hash: Optional[str],
    ) -> bool:
        """
        Detect SIM/device swap during session.
        
        Args:
            previous_imsi_hash: Previous IMSI hash
            previous_imei_hash: Previous IMEI hash
        
        Returns:
            True if SIM swap detected
        """
        sim_swap = False
        
        if previous_imsi_hash and self.imsi_hash != previous_imsi_hash:
            sim_swap = True
            self.velocity_flags.sim_change_detected = True
        
        if sim_swap:
            self.flag_suspicious("SIM swap detected", fraud_score=80)
            
            # Emit event
            from ussd_ledger.domain.events.ussd import SimSwapDetected
            self._add_event(SimSwapDetected(
                session_id=str(self.session_id),
                previous_imsi=previous_imsi_hash[:16] + "..." if previous_imsi_hash else None,
                current_imsi=self.imsi_hash[:16] + "..." if self.imsi_hash else None,
                detected_at=datetime.now(timezone.utc),
            ))
        
        return sim_swap
    
    def is_expired(self) -> bool:
        """Check if session has expired (any timeout layer)."""
        now = datetime.now(timezone.utc)
        return (
            now > self.network_timeout_at or
            now > self.application_timeout_at or
            now > self.absolute_timeout_at
        )
    
    def get_effective_timeout(self) -> datetime:
        """Get the most restrictive (earliest) timeout."""
        return min(self.network_timeout_at, self.application_timeout_at, self.absolute_timeout_at)
    
    def is_active(self) -> bool:
        """Check if session is active."""
        return self.status == SessionStatus.ACTIVE and not self.is_expired()
    
    def can_accept_input(self) -> bool:
        """Check if session can accept user input."""
        return self.is_active() and not self.is_suspicious
    
    def _extend_timeouts(self) -> None:
        """Extend network and application timeouts on activity."""
        now = datetime.now(timezone.utc)
        self.last_activity_at = now
        self.network_timeout_at = now + timedelta(minutes=2)
        self.application_timeout_at = now + timedelta(minutes=5)
        # Note: absolute_timeout_at is NOT extended
    
    def _expire(self) -> None:
        """Mark session as expired."""
        if self.status == SessionStatus.ACTIVE:
            self.status = SessionStatus.TIMEOUT
            self.ended_at = datetime.now(timezone.utc)
            self.termination_reason = SessionTerminationReason.AUTO_TIMEOUT
    
    def _mask_input(self, input_value: str) -> str:
        """Mask sensitive input (PINs)."""
        if self.context.menu_state in ("PIN_INPUT", "PIN_CONFIRM"):
            return "*" * len(input_value)
        return input_value
    
    def _mask_msisdn(self, msisdn: str) -> str:
        """Mask MSISDN for logging (e.g., +263712345678 -> +26371****678)."""
        if len(msisdn) > 8:
            return msisdn[:5] + "****" + msisdn[-3:]
        return "****"
    
    def _add_event(self, event: Any) -> None:
        """Add domain event."""
        self._events.append(event)
    
    def clear_events(self) -> List[Any]:
        """Get and clear pending events."""
        events = self._events[:]
        self._events.clear()
        return events
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary (for API responses - no sensitive data)."""
        return {
            "session_id": str(self.session_id),
            "session_code": self.session_code,
            "msisdn": self._mask_msisdn(self.msisdn) if self.msisdn else None,
            "account_id": str(self.account_id) if self.account_id else None,
            "application_id": str(self.application_id) if self.application_id else None,
            "status": self.status.value,
            "menu_state": self.context.menu_state,
            "is_finalized": self.is_finalized,
            "is_completed": self.is_completed,
            "language_code": self.context.language_code,
            "started_at": self.started_at.isoformat(),
            "expires_at": self.get_effective_timeout().isoformat(),
            "last_activity_at": self.last_activity_at.isoformat(),
            "fraud_score": self.fraud_score,
            "is_suspicious": self.is_suspicious,
            "device_type": self.context.device_type,
            "network_operator": self.context.network_operator,
            "country_code": self.context.country_code,
            "session_hash": self.session_hash,
        }
