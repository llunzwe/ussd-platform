"""Device fingerprint domain entity - aligned with V058__ussd_device_fingerprints.sql.

This module implements device fingerprinting for USSD sessions, including:
- Device hashing (IMSI, IMEI, SIM serial)
- Trust scoring
- Velocity tracking
- SIM swap detection
- Blacklist/whitelist management

Compliance:
- ISO/IEC 27001:2022 - Device identification
- GDPR - Pseudonymization of device identifiers
"""

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4


class TrustLevel(str, Enum):
    """Device trust levels based on history."""
    
    UNKNOWN = "unknown"
    UNTRUSTED = "untrusted"
    NEUTRAL = "neutral"
    TRUSTED = "trusted"
    HIGHLY_TRUSTED = "highly_trusted"
    BLACKLISTED = "blacklisted"


class RiskProfile(str, Enum):
    """Device risk profiles."""
    
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class VelocityMetrics:
    """Session velocity metrics for fraud detection."""
    
    sessions_last_hour: int = 0
    sessions_last_day: int = 0
    sessions_last_week: int = 0
    failed_pins_last_hour: int = 0
    failed_pins_last_day: int = 0
    unique_msisdns_last_day: int = 0
    avg_session_duration_seconds: float = 0.0
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "sessions_last_hour": self.sessions_last_hour,
            "sessions_last_day": self.sessions_last_day,
            "sessions_last_week": self.sessions_last_week,
            "failed_pins_last_hour": self.failed_pins_last_hour,
            "failed_pins_last_day": self.failed_pins_last_day,
            "unique_msisdns_last_day": self.unique_msisdns_last_day,
            "avg_session_duration_seconds": self.avg_session_duration_seconds,
        }


@dataclass
class DeviceFingerprint:
    """
    Device fingerprint aggregate - aligned with device_fingerprints table.
    
    Stores hashed device identifiers for SIM swap detection, device tracking,
    and fraud prevention. All identifiers are hashed (SHA-256) for privacy.
    
    Database Mapping:
        - ussd.device_fingerprints: Primary storage
        - ussd.device_velocity: Velocity tracking
        - ussd.device_events: Security events
    
    Invariants:
        - IMSI/IMEI/SIM must be hashed, never stored plaintext
        - Trust score calculated from history
        - Velocity limits enforced per device
    """
    
    # Identity
    fingerprint_id: UUID = field(default_factory=uuid4)
    
    # Hashed device identifiers (PII protection)
    imsi_hash: Optional[str] = None  # SHA-256 of IMSI
    imei_hash: Optional[str] = None  # SHA-256 of IMEI
    sim_serial_hash: Optional[str] = None  # SHA-256 of SIM serial
    
    # Composite fingerprint (hash of all available identifiers)
    device_hash: Optional[str] = None
    
    # Device characteristics (non-identifying)
    device_type: str = "unknown"  # feature_phone, smartphone, etc.
    device_model: Optional[str] = None
    os_version: Optional[str] = None
    screen_resolution: Optional[str] = None
    
    # Trust and risk
    trust_level: TrustLevel = TrustLevel.UNKNOWN
    trust_score: int = 50  # 0-100
    risk_profile: RiskProfile = RiskProfile.MEDIUM
    
    # Velocity tracking
    velocity_metrics: VelocityMetrics = field(default_factory=VelocityMetrics)
    velocity_flags: List[str] = field(default_factory=list)
    
    # Limits
    max_sessions_per_hour: int = 10
    max_sessions_per_day: int = 50
    max_failed_pins_per_hour: int = 3
    
    # SIM tracking for swap detection
    first_seen_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    last_seen_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    sim_first_seen_at: Optional[datetime] = None
    sim_change_count: int = 0
    last_sim_change_at: Optional[datetime] = None
    
    # Session history
    total_sessions: int = 0
    successful_sessions: int = 0
    failed_sessions: int = 0
    total_session_duration_seconds: int = 0
    
    # Lists
    associated_msisdns: List[str] = field(default_factory=list)  # Hashed
    blacklist_reason: Optional[str] = None
    whitelisted_at: Optional[datetime] = None
    
    # Security
    is_blacklisted: bool = False
    is_whitelisted: bool = False
    requires_additional_auth: bool = False
    
    # Audit
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    
    # Events
    _events: List[Any] = field(default_factory=list, repr=False)
    
    @classmethod
    def create(
        cls,
        imsi: Optional[str] = None,
        imei: Optional[str] = None,
        sim_serial: Optional[str] = None,
        device_type: str = "unknown",
        msisdn: Optional[str] = None,
    ) -> "DeviceFingerprint":
        """
        Factory method to create a new device fingerprint.
        
        Args:
            imsi: International Mobile Subscriber Identity (will be hashed)
            imei: International Mobile Equipment Identity (will be hashed)
            sim_serial: SIM card serial number (will be hashed)
            device_type: Type of device
            msisdn: Phone number (will be hashed for association)
        
        Returns:
            New DeviceFingerprint instance
        """
        import hashlib
        
        # Hash identifiers
        imsi_hash = hashlib.sha256(imsi.encode()).hexdigest() if imsi else None
        imei_hash = hashlib.sha256(imei.encode()).hexdigest() if imei else None
        sim_serial_hash = hashlib.sha256(sim_serial.encode()).hexdigest() if sim_serial else None
        
        # Create composite device hash
        hash_inputs = []
        if imsi_hash:
            hash_inputs.append(imsi_hash)
        if imei_hash:
            hash_inputs.append(imei_hash)
        if sim_serial_hash:
            hash_inputs.append(sim_serial_hash)
        
        device_hash = hashlib.sha256("|".join(hash_inputs).encode()).hexdigest() if hash_inputs else None
        
        # Hash MSISDN for association
        associated_msisdns = []
        if msisdn:
            associated_msisdns.append(hashlib.sha256(msisdn.encode()).hexdigest())
        
        fingerprint = cls(
            imsi_hash=imsi_hash,
            imei_hash=imei_hash,
            sim_serial_hash=sim_serial_hash,
            device_hash=device_hash,
            device_type=device_type,
            associated_msisdns=associated_msisdns,
        )
        
        if sim_serial:
            fingerprint.sim_first_seen_at = datetime.now(timezone.utc)
        
        return fingerprint
    
    def record_session(
        self,
        success: bool,
        duration_seconds: int,
        msisdn: Optional[str] = None,
        failed_pin: bool = False,
    ) -> None:
        """
        Record session metrics for this device.
        
        Args:
            success: Whether session completed successfully
            duration_seconds: Session duration
            msisdn: Associated phone number (hashed)
            failed_pin: Whether PIN verification failed
        """
        self.total_sessions += 1
        self.last_seen_at = datetime.now(timezone.utc)
        
        if success:
            self.successful_sessions += 1
        else:
            self.failed_sessions += 1
        
        self.total_session_duration_seconds += duration_seconds
        
        # Track MSISDN
        if msisdn:
            import hashlib
            msisdn_hash = hashlib.sha256(msisdn.encode()).hexdigest()
            if msisdn_hash not in self.associated_msisdns:
                self.associated_msisdns.append(msisdn_hash)
        
        # Update trust score based on history
        self._update_trust_score()
        self.updated_at = datetime.now(timezone.utc)
    
    def detect_sim_swap(
        self,
        current_imsi: Optional[str] = None,
        current_imei: Optional[str] = None,
        current_sim_serial: Optional[str] = None,
    ) -> bool:
        """
        Detect if SIM or device has changed.
        
        Args:
            current_imsi: Current IMSI (will be hashed)
            current_imei: Current IMEI (will be hashed)
            current_sim_serial: Current SIM serial (will be hashed)
        
        Returns:
            True if SIM swap detected
        """
        import hashlib
        
        current_imsi_hash = hashlib.sha256(current_imsi.encode()).hexdigest() if current_imsi else None
        current_imei_hash = hashlib.sha256(current_imei.encode()).hexdigest() if current_imei else None
        current_sim_hash = hashlib.sha256(current_sim_serial.encode()).hexdigest() if current_sim_serial else None
        
        sim_changed = False
        
        # Check IMSI change
        if self.imsi_hash and current_imsi_hash and self.imsi_hash != current_imsi_hash:
            sim_changed = True
        
        # Check SIM serial change
        if self.sim_serial_hash and current_sim_hash and self.sim_serial_hash != current_sim_hash:
            sim_changed = True
        
        if sim_changed:
            self.sim_change_count += 1
            self.last_sim_change_at = datetime.now(timezone.utc)
            self.velocity_flags.append("sim_swap")
            
            # Update stored hashes
            if current_imsi_hash:
                self.imsi_hash = current_imsi_hash
            if current_sim_hash:
                self.sim_serial_hash = current_sim_hash
            if current_imei_hash:
                self.imei_hash = current_imei_hash
            
            # Lower trust score
            self.trust_score = max(0, self.trust_score - 30)
            self._update_trust_level()
            
            return True
        
        # Check IMEI change (device change, less critical)
        if self.imei_hash and current_imei_hash and self.imei_hash != current_imei_hash:
            self.velocity_flags.append("device_change")
            self.imei_hash = current_imei_hash
            self.trust_score = max(0, self.trust_score - 10)
            self._update_trust_level()
        
        return False
    
    def check_velocity_limits(self) -> Dict[str, Any]:
        """
        Check if device exceeds velocity limits.
        
        Returns:
            Dict with limit violations
        """
        violations = []
        
        if self.velocity_metrics.sessions_last_hour > self.max_sessions_per_hour:
            violations.append("max_sessions_per_hour")
        
        if self.velocity_metrics.sessions_last_day > self.max_sessions_per_day:
            violations.append("max_sessions_per_day")
        
        if self.velocity_metrics.failed_pins_last_hour > self.max_failed_pins_per_hour:
            violations.append("max_failed_pins_per_hour")
        
        return {
            "exceeds_limits": len(violations) > 0,
            "violations": violations,
            "risk_increased": len(violations) > 0,
        }
    
    def blacklist(self, reason: str) -> None:
        """Blacklist this device."""
        self.is_blacklisted = True
        self.blacklist_reason = reason
        self.trust_level = TrustLevel.BLACKLISTED
        self.trust_score = 0
        self.updated_at = datetime.now(timezone.utc)
    
    def whitelist(self) -> None:
        """Whitelist this device."""
        self.is_whitelisted = True
        self.whitelisted_at = datetime.now(timezone.utc)
        self.trust_level = TrustLevel.HIGHLY_TRUSTED
        self.trust_score = 100
        self.updated_at = datetime.now(timezone.utc)
    
    def _update_trust_score(self) -> None:
        """Calculate trust score based on history."""
        if self.total_sessions == 0:
            return
        
        # Base score on success rate
        success_rate = self.successful_sessions / self.total_sessions
        base_score = int(success_rate * 100)
        
        # Adjust for session count (more sessions = more trust)
        session_factor = min(self.total_sessions / 10, 1.0)  # Max at 10 sessions
        
        # Adjust for SIM changes
        sim_penalty = self.sim_change_count * 10
        
        # Adjust for blacklist status
        if self.is_blacklisted:
            self.trust_score = 0
        else:
            calculated_score = int(base_score * session_factor) - sim_penalty
            # Minimum score of 20 if there are sessions (not UNKNOWN)
            # Only go to 0 if explicitly blacklisted
            min_score = 20 if self.total_sessions > 0 else 0
            self.trust_score = max(min_score, min(100, calculated_score))
        
        self._update_trust_level()
    
    def _update_trust_level(self) -> None:
        """Update trust level based on score."""
        if self.is_blacklisted:
            self.trust_level = TrustLevel.BLACKLISTED
        elif self.trust_score >= 90:
            self.trust_level = TrustLevel.HIGHLY_TRUSTED
        elif self.trust_score >= 70:
            self.trust_level = TrustLevel.TRUSTED
        elif self.trust_score >= 40:
            self.trust_level = TrustLevel.NEUTRAL
        elif self.trust_score >= 20:
            self.trust_level = TrustLevel.UNTRUSTED
        else:
            self.trust_level = TrustLevel.UNKNOWN
        
        # Update risk profile
        if self.trust_score < 20 or self.is_blacklisted:
            self.risk_profile = RiskProfile.CRITICAL
        elif self.trust_score < 40:
            self.risk_profile = RiskProfile.HIGH
        elif self.trust_score < 70:
            self.risk_profile = RiskProfile.MEDIUM
        else:
            self.risk_profile = RiskProfile.LOW
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary (for API responses)."""
        return {
            "fingerprint_id": str(self.fingerprint_id),
            "device_hash": self.device_hash[:16] + "..." if self.device_hash else None,
            "device_type": self.device_type,
            "trust_level": self.trust_level.value,
            "trust_score": self.trust_score,
            "risk_profile": self.risk_profile.value,
            "total_sessions": self.total_sessions,
            "successful_sessions": self.successful_sessions,
            "failed_sessions": self.failed_sessions,
            "sim_change_count": self.sim_change_count,
            "is_blacklisted": self.is_blacklisted,
            "is_whitelisted": self.is_whitelisted,
            "first_seen_at": self.first_seen_at.isoformat(),
            "last_seen_at": self.last_seen_at.isoformat(),
        }


@dataclass
class SessionHistoryEntry:
    """
    Session history entry - aligned with ussd.session_history.
    
    Tracks user interactions for audit and debugging.
    NEVER stores PINs or passwords.
    """
    
    history_id: UUID = field(default_factory=uuid4)
    session_id: UUID = None  # type: ignore
    
    interaction_type: str = ""  # MENU_DISPLAY, INPUT, ERROR, NAVIGATE, ACTION
    menu_id: Optional[str] = None
    menu_item_id: Optional[UUID] = None
    user_input: Optional[str] = None  # NEVER PINs
    input_type: Optional[str] = None  # TEXT, NUMBER, SELECT, PIN (masked)
    system_response: Optional[str] = None
    response_code: Optional[str] = None  # SUCCESS, ERROR, TIMEOUT
    
    from_menu: Optional[str] = None
    to_menu: Optional[str] = None
    navigation_action: Optional[str] = None  # NEXT, BACK, HOME, END
    
    processing_time_ms: Optional[int] = None
    network_latency_ms: Optional[int] = None
    
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    device_fingerprint: Optional[str] = None


@dataclass
class SessionEvent:
    """
    Session security event - aligned with ussd.session_events.
    
    Security and lifecycle events with hash chain for tamper detection.
    """
    
    event_id: UUID = field(default_factory=uuid4)
    session_id: UUID = None  # type: ignore
    
    event_type: str = ""  # CREATED, TIMEOUT, ENDED, SUSPICIOUS, FRAUD_ALERT
    event_severity: str = "INFO"  # DEBUG, INFO, WARNING, ERROR, CRITICAL
    event_description: Optional[str] = None
    
    event_hash: Optional[str] = None  # SHA-256 of event data
    previous_event_hash: Optional[str] = None  # Hash chain link
    
    event_data: Dict[str, Any] = field(default_factory=dict)
    triggered_by: Optional[str] = None
    
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    
    def compute_hash(self) -> str:
        """Compute SHA-256 hash of event data."""
        import hashlib
        import json
        
        data = {
            "event_id": str(self.event_id),
            "session_id": str(self.session_id),
            "event_type": self.event_type,
            "event_severity": self.event_severity,
            "event_description": self.event_description,
            "previous_event_hash": self.previous_event_hash,
            "event_data": self.event_data,
            "triggered_by": self.triggered_by,
            "created_at": self.created_at.isoformat(),
        }
        
        return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()
