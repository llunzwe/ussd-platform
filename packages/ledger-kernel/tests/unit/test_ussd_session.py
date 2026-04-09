"""
================================================================================
MODULE: test_ussd_session.py
PURPOSE: Unit Tests for USSD Session Domain Entity and State Management
SCOPE: ISO 27001, PCI DSS 4.0, GDPR, SOC 2 Type II
AUTHOR: USSD Platform Team
VERSION: 1.0.0
DATE: 2026-04-08
REVIEW CYCLE: Quarterly

TEST COVERAGE:
    - SessionContext value object (creation, serialization, deserialization)
    - USSD Session creation with all parameter combinations
    - Triple timeout layer configuration (network, application, absolute)
    - Input processing with timeout extension
    - PIN verification with attempt tracking and lockout
    - Menu navigation (NEXT, BACK, HOME actions)
    - Session completion, finalization, and termination
    - Fraud detection (suspicious flagging, SIM swap detection)
    - Session query methods (is_expired, is_active, can_accept_input)
    - Velocity flags tracking

SECURITY CONSIDERATIONS:
    - PIN input masking in events (never logged in plaintext)
    - Session hash computation for audit trail
    - MSISDN masking in serialization
    - Three-strike PIN lockout policy

DEPENDENCIES:
    - pytest
    - hashlib (for PIN verification testing)
    - ussd_ledger.domain.ussd.session
    - ussd_ledger.domain.ussd.enums

SECURITY CLASSIFICATION: Internal/Confidential
================================================================================
"""

import hashlib
from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

import pytest

from ussd_ledger.domain.ussd.enums import SessionStatus, SessionTerminationReason
from ussd_ledger.domain.ussd.session import SessionContext, SessionResponse, UssdSession, VelocityFlags
from ussd_ledger.domain.exceptions import (
    MaxSessionsExceeded,
    PinLocked,
    PinVerificationFailed,
    SessionExpiredException,
)


class TestSessionContext:
    """Test session context value object."""
    
    def test_default_values(self):
        """Test context has correct defaults."""
        ctx = SessionContext()
        assert ctx.device_type == "feature_phone"
        assert ctx.language_code == "en"
        assert ctx.menu_state == "START"
        assert ctx.pin_attempts == 0
        assert ctx.pin_verified is False
    
    def test_to_dict(self):
        """Test context serialization."""
        ctx = SessionContext(
            device_type="smartphone",
            language_code="fr",
            menu_state="MAIN_MENU",
            pin_verified=True,
        )
        data = ctx.to_dict()
        assert data["device_type"] == "smartphone"
        assert data["language_code"] == "fr"
        assert data["menu_state"] == "MAIN_MENU"
        assert data["pin_verified"] is True
    
    def test_from_dict(self):
        """Test context deserialization."""
        data = {
            "device_type": "smartphone",
            "language_code": "fr",
            "menu_state": "MAIN_MENU",
            "pin_attempts": 2,
            "pin_verified": True,
        }
        ctx = SessionContext.from_dict(data)
        assert ctx.device_type == "smartphone"
        assert ctx.language_code == "fr"
        assert ctx.menu_state == "MAIN_MENU"
        assert ctx.pin_attempts == 2
        assert ctx.pin_verified is True


class TestUssdSessionCreation:
    """Test USSD session creation."""
    
    def test_create_basic_session(self):
        """Test basic session creation."""
        session = UssdSession.create(
            msisdn="+263712345678",
            shortcode="*123#",
            application_id=uuid4(),
        )
        
        assert isinstance(session.session_id, UUID)
        assert session.session_code.startswith("USSD-")
        assert session.msisdn == "+263712345678"
        assert session.status == SessionStatus.ACTIVE
        assert session.context.menu_state == "START"
    
    def test_create_with_all_params(self):
        """Test session creation with all parameters."""
        app_id = uuid4()
        session = UssdSession.create(
            msisdn="+263712345678",
            shortcode="*123#",
            application_id=app_id,
            operator_code="MTN",
            network_operator="MTN Zimbabwe",
            device_type="smartphone",
            language_code="sn",
            country_code="ZW",
            source_ip="192.168.1.1",
            imsi_hash="abc123",
            imei_hash="def456",
            network_timeout_minutes=3,
            application_timeout_minutes=10,
        )
        
        assert session.application_id == app_id
        assert session.operator_code == "MTN"
        assert session.context.device_type == "smartphone"
        assert session.context.language_code == "sn"
        assert session.context.country_code == "ZW"
        assert session.source_ip == "192.168.1.1"
        assert session.imsi_hash == "abc123"
    
    def test_session_timeouts_set_correctly(self):
        """Test that all three timeout layers are set."""
        session = UssdSession.create(
            msisdn="+263712345678",
            shortcode="*123#",
            application_id=uuid4(),
            network_timeout_minutes=2,
            application_timeout_minutes=5,
            absolute_timeout_minutes=15,
        )
        
        # Network timeout: 2 minutes
        network_diff = session.network_timeout_at - session.started_at
        assert network_diff == timedelta(minutes=2)
        
        # Application timeout: 5 minutes
        app_diff = session.application_timeout_at - session.started_at
        assert app_diff == timedelta(minutes=5)
        
        # Absolute timeout: 15 minutes
        abs_diff = session.absolute_timeout_at - session.started_at
        assert abs_diff == timedelta(minutes=15)
    
    def test_session_events_created(self):
        """Test that session creation emits events."""
        session = UssdSession.create(
            msisdn="+263712345678",
            shortcode="*123#",
            application_id=uuid4(),
        )
        
        events = session.clear_events()
        assert len(events) == 1
        assert events[0].event_type == "session_created"


class TestUssdSessionInputProcessing:
    """Test USSD input processing."""
    
    def test_process_valid_input(self):
        """Test processing valid input."""
        session = UssdSession.create(
            msisdn="+263712345678",
            shortcode="*123#",
            application_id=uuid4(),
        )
        session.clear_events()  # Clear creation event
        
        response = session.process_input("1")
        
        assert isinstance(response, SessionResponse)
        assert response.session_status == SessionStatus.ACTIVE
        assert "Processed" in response.text
        
        # Should emit input received event
        events = session.clear_events()
        assert len(events) == 1
        assert events[0].event_type == "session_input_received"
    
    def test_process_input_extends_timeouts(self):
        """Test that input processing extends timeouts."""
        session = UssdSession.create(
            msisdn="+263712345678",
            shortcode="*123#",
            application_id=uuid4(),
        )
        
        original_network_timeout = session.network_timeout_at
        original_app_timeout = session.application_timeout_at
        
        # Wait a tiny bit (simulated by manual adjustment)
        session.network_timeout_at = datetime.now(timezone.utc) + timedelta(minutes=1)
        session.application_timeout_at = datetime.now(timezone.utc) + timedelta(minutes=4)
        
        response = session.process_input("1")
        
        # Timeouts should be extended
        assert session.network_timeout_at > original_network_timeout
        assert session.application_timeout_at > original_app_timeout
    
    def test_process_input_masks_pin(self):
        """Test that PIN input is masked in events."""
        session = UssdSession.create(
            msisdn="+263712345678",
            shortcode="*123#",
            application_id=uuid4(),
        )
        session.context.menu_state = "PIN_INPUT"
        session.clear_events()
        
        response = session.process_input("1234")
        
        events = session.clear_events()
        assert len(events) == 1
        # PIN should be masked
        assert events[0].input_value == "****"
    
    def test_process_input_expired_session_raises(self):
        """Test that processing input on expired session raises."""
        session = UssdSession.create(
            msisdn="+263712345678",
            shortcode="*123#",
            application_id=uuid4(),
        )
        
        # Expire the session
        session.network_timeout_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        session.application_timeout_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        session.absolute_timeout_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        
        with pytest.raises(SessionExpiredException):
            session.process_input("1")


class TestUssdSessionPinVerification:
    """Test PIN verification."""
    
    def test_verify_correct_pin(self):
        """Test verifying correct PIN."""
        session = UssdSession.create(
            msisdn="+263712345678",
            shortcode="*123#",
            application_id=uuid4(),
        )
        
        correct_pin = "1234"
        correct_hash = hashlib.sha256(correct_pin.encode()).hexdigest()
        
        result = session.verify_pin(correct_pin, correct_hash)
        
        assert result is True
        assert session.context.pin_verified is True
        assert session.context.pin_attempts == 0
    
    def test_verify_incorrect_pin_tracks_attempts(self):
        """Test that incorrect PIN tracks attempts."""
        session = UssdSession.create(
            msisdn="+263712345678",
            shortcode="*123#",
            application_id=uuid4(),
        )
        
        correct_hash = hashlib.sha256("1234".encode()).hexdigest()
        
        with pytest.raises(PinVerificationFailed) as exc_info:
            session.verify_pin("0000", correct_hash)
        
        assert exc_info.value.attempts_remaining == 2
        assert session.context.pin_attempts == 1
        assert session.context.pin_verified is False
    
    def test_three_failed_attempts_locks_pin(self):
        """Test that three failed attempts locks PIN."""
        session = UssdSession.create(
            msisdn="+263712345678",
            shortcode="*123#",
            application_id=uuid4(),
        )
        
        correct_hash = hashlib.sha256("1234".encode()).hexdigest()
        
        # First two failures
        try:
            session.verify_pin("0000", correct_hash)
        except PinVerificationFailed:
            pass
        
        try:
            session.verify_pin("0000", correct_hash)
        except PinVerificationFailed:
            pass
        
        # Third failure should lock
        with pytest.raises(PinLocked) as exc_info:
            session.verify_pin("0000", correct_hash)
        
        assert exc_info.value.lock_duration_minutes == 30
        assert session.status == SessionStatus.ENDED


class TestUssdSessionNavigation:
    """Test menu navigation."""
    
    def test_navigate_to_next_menu(self):
        """Test navigating to next menu."""
        session = UssdSession.create(
            msisdn="+263712345678",
            shortcode="*123#",
            application_id=uuid4(),
        )
        
        session.navigate_to("MAIN_MENU", "NEXT")
        
        assert session.context.menu_state == "MAIN_MENU"
        assert session.context.previous_menu == "START"
        assert "MAIN_MENU" in session.context.menu_stack
    
    def test_navigate_back(self):
        """Test navigating back."""
        session = UssdSession.create(
            msisdn="+263712345678",
            shortcode="*123#",
            application_id=uuid4(),
        )
        
        session.navigate_to("MAIN_MENU", "NEXT")
        session.navigate_to("SUB_MENU", "NEXT")
        session.navigate_to("", "BACK")
        
        assert session.context.menu_state == ""
        assert session.context.previous_menu == "SUB_MENU"
    
    def test_navigate_home(self):
        """Test navigating to home."""
        session = UssdSession.create(
            msisdn="+263712345678",
            shortcode="*123#",
            application_id=uuid4(),
        )
        
        session.navigate_to("MAIN_MENU", "NEXT")
        session.navigate_to("SUB_MENU", "NEXT")
        session.navigate_to("START", "HOME")
        
        assert session.context.menu_state == "START"
        assert session.context.menu_stack == ["START"]


class TestUssdSessionCompletion:
    """Test session completion."""
    
    def test_complete_session(self):
        """Test completing a session."""
        session = UssdSession.create(
            msisdn="+263712345678",
            shortcode="*123#",
            application_id=uuid4(),
        )
        session.clear_events()
        
        session.complete("SUCCESS")
        
        assert session.is_completed is True
        assert session.completion_status == "SUCCESS"
        assert session.status == SessionStatus.ENDED
        assert session.ended_at is not None
        
        # Should emit finalized and completed events
        events = session.clear_events()
        assert len(events) == 2
        assert events[0].event_type == "session_finalized"
        assert events[1].event_type == "session_completed"
    
    def test_finalize_before_complete(self):
        """Test finalizing before completing."""
        session = UssdSession.create(
            msisdn="+263712345678",
            shortcode="*123#",
            application_id=uuid4(),
        )
        session.clear_events()
        
        session.finalize("PENDING_CONFIRMATION")
        
        assert session.is_finalized is True
        assert session.finalized_at is not None
        assert session.context.menu_state == "PENDING_CONFIRMATION"
    
    def test_terminate_session(self):
        """Test terminating a session."""
        session = UssdSession.create(
            msisdn="+263712345678",
            shortcode="*123#",
            application_id=uuid4(),
        )
        session.clear_events()
        
        session.terminate(SessionTerminationReason.USER_ENDED, "user")
        
        assert session.status == SessionStatus.ENDED
        assert session.termination_reason == SessionTerminationReason.USER_ENDED
        assert session.ended_at is not None
        
        # Should emit terminated event
        events = session.clear_events()
        assert len(events) == 1
        assert events[0].event_type == "session_terminated"
    
    def test_timeout_termination(self):
        """Test timeout termination."""
        session = UssdSession.create(
            msisdn="+263712345678",
            shortcode="*123#",
            application_id=uuid4(),
        )
        
        session.terminate(SessionTerminationReason.AUTO_TIMEOUT)
        
        assert session.status == SessionStatus.TIMEOUT


class TestUssdSessionFraudDetection:
    """Test fraud detection features."""
    
    def test_flag_suspicious(self):
        """Test flagging session as suspicious."""
        session = UssdSession.create(
            msisdn="+263712345678",
            shortcode="*123#",
            application_id=uuid4(),
        )
        session.clear_events()
        
        session.flag_suspicious("Rapid transaction attempts", fraud_score=75)
        
        assert session.is_suspicious is True
        assert session.suspicion_reason == "Rapid transaction attempts"
        assert session.fraud_score == 75
        
        # Should emit fraud event
        events = session.clear_events()
        assert len(events) == 1
        assert events[0].event_type == "session_fraud_detected"
    
    def test_detect_sim_swap(self):
        """Test SIM swap detection."""
        import hashlib
        
        old_imsi_hash = hashlib.sha256("old_imsi".encode()).hexdigest()
        
        session = UssdSession.create(
            msisdn="+263712345678",
            shortcode="*123#",
            application_id=uuid4(),
            imsi_hash=old_imsi_hash,
        )
        session.clear_events()
        
        detected = session.detect_sim_swap(
            previous_imsi_hash=old_imsi_hash,
            previous_imei_hash=None,
        )
        
        assert detected is False  # Same IMSI
        
        # Different IMSI should detect swap
        different_imsi_hash = hashlib.sha256("different_imsi".encode()).hexdigest()
        detected = session.detect_sim_swap(
            previous_imsi_hash=different_imsi_hash,
            previous_imei_hash=None,
        )
        
        assert detected is True
        assert session.velocity_flags.sim_change_detected is True
        assert session.fraud_score > 0


class TestUssdSessionQueryMethods:
    """Test session query methods."""
    
    def test_is_expired(self):
        """Test is_expired check."""
        session = UssdSession.create(
            msisdn="+263712345678",
            shortcode="*123#",
            application_id=uuid4(),
        )
        
        assert session.is_expired() is False
        
        # Expire the session
        session.network_timeout_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        assert session.is_expired() is True
    
    def test_get_effective_timeout(self):
        """Test getting effective timeout."""
        session = UssdSession.create(
            msisdn="+263712345678",
            shortcode="*123#",
            application_id=uuid4(),
        )
        
        effective = session.get_effective_timeout()
        # Should be the earliest timeout (network: 2 minutes)
        assert effective == session.network_timeout_at
    
    def test_is_active(self):
        """Test is_active check."""
        session = UssdSession.create(
            msisdn="+263712345678",
            shortcode="*123#",
            application_id=uuid4(),
        )
        
        assert session.is_active() is True
        
        session.terminate(SessionTerminationReason.USER_ENDED)
        assert session.is_active() is False
    
    def test_can_accept_input(self):
        """Test can_accept_input check."""
        session = UssdSession.create(
            msisdn="+263712345678",
            shortcode="*123#",
            application_id=uuid4(),
        )
        
        assert session.can_accept_input() is True
        
        session.flag_suspicious("Test", fraud_score=50)
        assert session.can_accept_input() is False
    
    def test_to_dict(self):
        """Test session serialization."""
        session = UssdSession.create(
            msisdn="+263712345678",
            shortcode="*123#",
            application_id=uuid4(),
        )
        
        data = session.to_dict()
        
        assert "session_id" in data
        assert "msisdn" in data
        assert data["status"] == "active"
        assert "fraud_score" in data
        assert "session_hash" in data
        # MSISDN should be masked
        assert "****" in data["msisdn"] or data["msisdn"] is None


class TestVelocityFlags:
    """Test velocity flags."""
    
    def test_default_flags(self):
        """Test default velocity flags."""
        flags = VelocityFlags()
        assert flags.rapid_session_creation is False
        assert flags.max_sessions_exceeded is False
        assert flags.geolocation_anomaly is False
    
    def test_to_dict(self):
        """Test velocity flags serialization."""
        flags = VelocityFlags(
            rapid_session_creation=True,
            sim_change_detected=True,
        )
        data = flags.to_dict()
        assert data["rapid_session_creation"] is True
        assert data["sim_change_detected"] is True
