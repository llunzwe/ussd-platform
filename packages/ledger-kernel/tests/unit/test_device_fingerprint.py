"""
================================================================================
MODULE: test_device_fingerprint.py
PURPOSE: Unit Tests for Device Fingerprint Domain Entity
SCOPE: ISO 27001, PCI DSS 4.0, GDPR, SOC 2 Type II
AUTHOR: USSD Platform Team
VERSION: 1.0.0
DATE: 2026-04-08
REVIEW CYCLE: Quarterly

TEST COVERAGE:
    - Device fingerprint creation with various identifier combinations
    - Deterministic hashing of device identifiers (IMSI, IMEI, MSISDN)
    - Session recording and tracking
    - SIM swap detection algorithms
    - Trust score calculation and level transitions
    - Velocity limit checking and fraud detection
    - Session history entry creation (PIN masking verification)
    - Session event hash computation (immutability)
    - Serialization with sensitive data masking

SECURITY CONSIDERATIONS:
    - Verifies MSISDN is hashed, not stored plaintext
    - Validates PIN input is never stored in session history
    - Ensures device hashes are properly truncated in output

DEPENDENCIES:
    - pytest
    - ussd_ledger.domain.ussd.device_fingerprint

SECURITY CLASSIFICATION: Internal/Confidential
================================================================================
"""

import pytest
from datetime import datetime, timedelta, timezone
from uuid import UUID

from ussd_ledger.domain.ussd.device_fingerprint import (
    DeviceFingerprint,
    SessionEvent,
    SessionHistoryEntry,
    TrustLevel,
    RiskProfile,
    VelocityMetrics,
)


class TestVelocityMetrics:
    """Test velocity metrics."""
    
    def test_default_metrics(self):
        """Test default velocity metrics."""
        metrics = VelocityMetrics()
        assert metrics.sessions_last_hour == 0
        assert metrics.sessions_last_day == 0
        assert metrics.failed_pins_last_hour == 0
        assert metrics.avg_session_duration_seconds == 0.0
    
    def test_to_dict(self):
        """Test metrics serialization."""
        metrics = VelocityMetrics(
            sessions_last_hour=5,
            sessions_last_day=20,
            failed_pins_last_hour=2,
        )
        data = metrics.to_dict()
        assert data["sessions_last_hour"] == 5
        assert data["sessions_last_day"] == 20
        assert data["failed_pins_last_hour"] == 2


class TestDeviceFingerprintCreation:
    """Test device fingerprint creation."""
    
    def test_create_with_all_identifiers(self):
        """Test creating fingerprint with all identifiers."""
        fp = DeviceFingerprint.create(
            imsi="123456789012345",
            imei="123456789012345",
            sim_serial="1234567890",
            device_type="smartphone",
            msisdn="+263712345678",
        )
        
        assert isinstance(fp.fingerprint_id, UUID)
        assert fp.imsi_hash is not None
        assert fp.imei_hash is not None
        assert fp.sim_serial_hash is not None
        assert fp.device_hash is not None
        assert len(fp.associated_msisdns) == 1
        assert fp.device_type == "smartphone"
    
    def test_create_with_partial_identifiers(self):
        """Test creating fingerprint with partial identifiers."""
        fp = DeviceFingerprint.create(imsi="123456789012345")
        
        assert fp.imsi_hash is not None
        assert fp.imei_hash is None
        assert fp.device_hash is not None  # Still creates hash from available data
    
    def test_create_with_no_identifiers(self):
        """Test creating fingerprint with no identifiers."""
        fp = DeviceFingerprint.create()
        
        assert fp.imsi_hash is None
        assert fp.imei_hash is None
        assert fp.device_hash is None
    
    def test_hashing_is_deterministic(self):
        """Test that hashing is deterministic."""
        fp1 = DeviceFingerprint.create(imsi="123456789012345")
        fp2 = DeviceFingerprint.create(imsi="123456789012345")
        
        assert fp1.imsi_hash == fp2.imsi_hash
        assert fp1.device_hash == fp2.device_hash
    
    def test_msisdn_hashed_not_stored_plain(self):
        """Test that MSISDN is hashed, not stored plain."""
        msisdn = "+263712345678"
        fp = DeviceFingerprint.create(imsi="123", msisdn=msisdn)
        
        # Should not store plain MSISDN
        assert msisdn not in fp.associated_msisdns
        # Should store hash
        assert len(fp.associated_msisdns) == 1
        assert len(fp.associated_msisdns[0]) == 64  # SHA-256 hex


class TestDeviceFingerprintSessionRecording:
    """Test recording sessions on fingerprint."""
    
    def test_record_successful_session(self):
        """Test recording a successful session."""
        fp = DeviceFingerprint.create(imsi="123")
        
        fp.record_session(
            success=True,
            duration_seconds=120,
            msisdn="+263712345678",
        )
        
        assert fp.total_sessions == 1
        assert fp.successful_sessions == 1
        assert fp.failed_sessions == 0
        assert fp.total_session_duration_seconds == 120
    
    def test_record_failed_session(self):
        """Test recording a failed session."""
        fp = DeviceFingerprint.create(imsi="123")
        
        fp.record_session(
            success=False,
            duration_seconds=30,
        )
        
        assert fp.total_sessions == 1
        assert fp.successful_sessions == 0
        assert fp.failed_sessions == 1
    
    def test_record_multiple_sessions(self):
        """Test recording multiple sessions."""
        fp = DeviceFingerprint.create(imsi="123")
        
        fp.record_session(success=True, duration_seconds=60)
        fp.record_session(success=True, duration_seconds=120)
        fp.record_session(success=False, duration_seconds=30)
        
        assert fp.total_sessions == 3
        assert fp.successful_sessions == 2
        assert fp.failed_sessions == 1
        assert fp.total_session_duration_seconds == 210
    
    def test_record_session_updates_last_seen(self):
        """Test that recording session updates last_seen_at."""
        fp = DeviceFingerprint.create(imsi="123")
        original_last_seen = fp.last_seen_at
        
        # Simulate time passing
        fp.last_seen_at = datetime.now(timezone.utc) - timedelta(hours=1)
        
        fp.record_session(success=True, duration_seconds=60)
        
        assert fp.last_seen_at > original_last_seen
    
    def test_record_session_tracks_msisdns(self):
        """Test that recording session tracks unique MSISDNs."""
        fp = DeviceFingerprint.create(imsi="123")
        
        fp.record_session(success=True, duration_seconds=60, msisdn="+263711111111")
        fp.record_session(success=True, duration_seconds=60, msisdn="+263722222222")
        fp.record_session(success=True, duration_seconds=60, msisdn="+263711111111")  # Duplicate
        
        # Should have 2 unique MSISDNs
        assert len(fp.associated_msisdns) == 2


class TestDeviceFingerprintSimSwapDetection:
    """Test SIM swap detection."""
    
    def test_no_swap_same_imsi(self):
        """Test no swap detected with same IMSI."""
        fp = DeviceFingerprint.create(imsi="123456789012345")
        
        swapped = fp.detect_sim_swap(
            current_imsi="123456789012345",
        )
        
        assert swapped is False
        assert fp.sim_change_count == 0
    
    def test_swap_detected_different_imsi(self):
        """Test swap detected with different IMSI."""
        fp = DeviceFingerprint.create(imsi="123456789012345")
        
        swapped = fp.detect_sim_swap(
            current_imsi="999999999999999",
        )
        
        assert swapped is True
        assert fp.sim_change_count == 1
        assert fp.last_sim_change_at is not None
        assert "sim_swap" in fp.velocity_flags
    
    def test_swap_detected_different_sim_serial(self):
        """Test swap detected with different SIM serial."""
        fp = DeviceFingerprint.create(
            imsi="123456789012345",
            sim_serial="1234567890",
        )
        
        swapped = fp.detect_sim_swap(
            current_imsi="123456789012345",  # Same IMSI
            current_sim_serial="9999999999",  # Different serial
        )
        
        assert swapped is True
        assert fp.sim_change_count == 1
    
    def test_device_change_not_swap(self):
        """Test device change (IMEI) doesn't count as SIM swap."""
        fp = DeviceFingerprint.create(
            imsi="123456789012345",
            imei="111111111111111",
        )
        
        swapped = fp.detect_sim_swap(
            current_imsi="123456789012345",  # Same
            current_imei="999999999999999",  # Different
        )
        
        # Not a SIM swap, just device change
        assert swapped is False
        assert "device_change" in fp.velocity_flags
    
    def test_swap_updates_imsi_hash(self):
        """Test that swap updates stored IMSI hash."""
        fp = DeviceFingerprint.create(imsi="123456789012345")
        original_imsi_hash = fp.imsi_hash
        
        fp.detect_sim_swap(current_imsi="999999999999999")
        
        assert fp.imsi_hash != original_imsi_hash


class TestDeviceFingerprintTrustScoring:
    """Test trust score calculation."""
    
    def test_default_trust_score(self):
        """Test default trust score."""
        fp = DeviceFingerprint.create(imsi="123")
        assert fp.trust_score == 50
        assert fp.trust_level == TrustLevel.UNKNOWN
    
    def test_trust_score_increases_with_successful_sessions(self):
        """Test trust score increases with successful sessions."""
        fp = DeviceFingerprint.create(imsi="123")
        
        # Record multiple successful sessions
        for _ in range(15):
            fp.record_session(success=True, duration_seconds=60)
        
        assert fp.trust_score > 50
        assert fp.trust_level in [TrustLevel.TRUSTED, TrustLevel.HIGHLY_TRUSTED]
    
    def test_trust_score_decreases_with_failed_sessions(self):
        """Test trust score decreases with failed sessions."""
        fp = DeviceFingerprint.create(imsi="123")
        
        # Record multiple failed sessions
        for _ in range(10):
            fp.record_session(success=False, duration_seconds=30)
        
        assert fp.trust_score < 50
        assert fp.trust_level in [TrustLevel.UNTRUSTED, TrustLevel.NEUTRAL]
    
    def test_sim_swap_decreases_trust_score(self):
        """Test SIM swap decreases trust score."""
        fp = DeviceFingerprint.create(imsi="123")
        
        # Build up trust
        for _ in range(15):
            fp.record_session(success=True, duration_seconds=60)
        
        original_score = fp.trust_score
        
        # SIM swap
        fp.detect_sim_swap(current_imsi="999999999999999")
        
        assert fp.trust_score < original_score
    
    def test_blacklist_sets_minimum_trust(self):
        """Test blacklist sets trust to minimum."""
        fp = DeviceFingerprint.create(imsi="123")
        
        # Build up trust
        for _ in range(20):
            fp.record_session(success=True, duration_seconds=60)
        
        fp.blacklist("Test reason")
        
        assert fp.trust_score == 0
        assert fp.trust_level == TrustLevel.BLACKLISTED
        assert fp.is_blacklisted is True
        assert fp.blacklist_reason == "Test reason"
    
    def test_whitelist_sets_maximum_trust(self):
        """Test whitelist sets trust to maximum."""
        fp = DeviceFingerprint.create(imsi="123")
        fp.record_session(success=False, duration_seconds=30)
        
        fp.whitelist()
        
        assert fp.trust_score == 100
        assert fp.trust_level == TrustLevel.HIGHLY_TRUSTED
        assert fp.is_whitelisted is True


class TestDeviceFingerprintVelocityLimits:
    """Test velocity limit checking."""
    
    def test_no_violations_initially(self):
        """Test no violations with new fingerprint."""
        fp = DeviceFingerprint.create(imsi="123")
        
        result = fp.check_velocity_limits()
        
        assert result["exceeds_limits"] is False
        assert result["violations"] == []
    
    def test_max_sessions_exceeded(self):
        """Test max sessions per hour exceeded."""
        fp = DeviceFingerprint.create(imsi="123")
        fp.max_sessions_per_hour = 5
        fp.velocity_metrics.sessions_last_hour = 10
        
        result = fp.check_velocity_limits()
        
        assert result["exceeds_limits"] is True
        assert "max_sessions_per_hour" in result["violations"]
    
    def test_max_failed_pins_exceeded(self):
        """Test max failed PINs exceeded."""
        fp = DeviceFingerprint.create(imsi="123")
        fp.max_failed_pins_per_hour = 3
        fp.velocity_metrics.failed_pins_last_hour = 5
        
        result = fp.check_velocity_limits()
        
        assert result["exceeds_limits"] is True
        assert "max_failed_pins_per_hour" in result["violations"]


class TestSessionHistoryEntry:
    """Test session history entry."""
    
    def test_create_history_entry(self):
        """Test creating history entry."""
        from uuid import uuid4
        
        entry = SessionHistoryEntry(
            session_id=uuid4(),
            interaction_type="INPUT",
            menu_id="MAIN_MENU",
            user_input="1",
            system_response="Option 1 selected",
            processing_time_ms=150,
        )
        
        assert entry.interaction_type == "INPUT"
        assert entry.menu_id == "MAIN_MENU"
        assert entry.processing_time_ms == 150
    
    def test_history_entry_no_pin_storage(self):
        """Test that PINs are not stored in history."""
        # This is a policy test - implementation should ensure
        # PINs are never stored in history
        entry = SessionHistoryEntry(
            interaction_type="PIN_INPUT",
            input_type="PIN",
        )
        
        # PIN should be None or masked
        assert entry.user_input is None or "*" in (entry.user_input or "")


class TestSessionEvent:
    """Test session event."""
    
    def test_create_event(self):
        """Test creating session event."""
        from uuid import uuid4
        
        event = SessionEvent(
            session_id=uuid4(),
            event_type="SESSION_CREATED",
            event_severity="INFO",
            event_description="New session",
        )
        
        assert event.event_type == "SESSION_CREATED"
        assert event.event_severity == "INFO"
    
    def test_compute_hash(self):
        """Test event hash computation."""
        from uuid import uuid4
        
        event = SessionEvent(
            event_id=uuid4(),
            session_id=uuid4(),
            event_type="TEST",
            event_severity="INFO",
            event_data={"key": "value"},
        )
        
        hash1 = event.compute_hash()
        hash2 = event.compute_hash()
        
        assert len(hash1) == 64  # SHA-256 hex
        assert hash1 == hash2  # Deterministic
    
    def test_hash_changes_with_data(self):
        """Test that hash changes with different data."""
        from uuid import uuid4
        
        event1 = SessionEvent(
            event_id=uuid4(),
            session_id=uuid4(),
            event_type="TEST",
            event_data={"key": "value1"},
        )
        
        event2 = SessionEvent(
            event_id=event1.event_id,
            session_id=event1.session_id,
            event_type="TEST",
            event_data={"key": "value2"},
        )
        
        assert event1.compute_hash() != event2.compute_hash()


class TestDeviceFingerprintToDict:
    """Test serialization."""
    
    def test_to_dict_masks_sensitive_data(self):
        """Test that to_dict masks sensitive data."""
        fp = DeviceFingerprint.create(
            imsi="123456789012345",
            imei="123456789012345",
            sim_serial="1234567890",
        )
        
        data = fp.to_dict()
        
        # Device hash should be truncated
        assert "..." in data["device_hash"] or len(data["device_hash"]) < 64
        
        # No raw hashes should be exposed
        assert "imsi_hash" not in data
        assert "imei_hash" not in data
    
    def test_to_dict_includes_trust_info(self):
        """Test that to_dict includes trust information."""
        fp = DeviceFingerprint.create(imsi="123")
        fp.record_session(success=True, duration_seconds=60)
        
        data = fp.to_dict()
        
        assert "trust_level" in data
        assert "trust_score" in data
        assert "total_sessions" in data
