"""
================================================================================
MODULE: test_encryption_service.py
PURPOSE: Unit Tests for Encryption Services (AES-256-GCM, Fernet, Hash)
SCOPE: ISO 27001, PCI DSS 4.0 Requirement 3.4, GDPR Article 32
AUTHOR: USSD Platform Team
VERSION: 1.0.0
DATE: 2026-04-08
REVIEW CYCLE: Quarterly

TEST COVERAGE:
    - HashService: SHA-256, HMAC-SHA256, session hash generation
    - AesGcmEncryptionService: Encryption/decryption with nonce uniqueness
    - FernetEncryptionService: Symmetric encryption alternative
    - EncryptionServiceFactory: Service instantiation patterns
    - Authentication tag verification (tamper detection)
    - Key isolation and wrong key rejection

CRYPTOGRAPHIC STANDARDS:
    - AES-256-GCM for authenticated encryption
    - SHA-256 for hashing (deterministic, unique)
    - HMAC-SHA256 for message authentication
    - Random nonce generation for each encryption

DEPENDENCIES:
    - pytest
    - cryptography library (Fernet)
    - ussd_ledger.domain.services.encryption

SECURITY CLASSIFICATION: Internal/Confidential
================================================================================
"""

import pytest
from ussd_ledger.domain.services.encryption import (
    AesGcmEncryptionService,
    DummyEncryptionService,
    FernetEncryptionService,
    HashService,
)


class TestHashService:
    """Test hash generation service."""
    
    def test_sha256_string(self):
        """Test SHA-256 hash of string."""
        result = HashService.sha256("test")
        assert len(result) == 64  # SHA-256 hex is 64 chars
        assert result == "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
    
    def test_sha256_deterministic(self):
        """Test SHA-256 is deterministic."""
        result1 = HashService.sha256("test")
        result2 = HashService.sha256("test")
        assert result1 == result2
    
    def test_sha256_unique(self):
        """Test different inputs produce different hashes."""
        result1 = HashService.sha256("test1")
        result2 = HashService.sha256("test2")
        assert result1 != result2
    
    def test_hmac_generation(self):
        """Test HMAC-SHA256 generation."""
        result = HashService.hmac("data", "secret")
        assert len(result) == 64
        # HMAC should be deterministic
        result2 = HashService.hmac("data", "secret")
        assert result == result2
    
    def test_generate_session_hash(self):
        """Test session hash generation."""
        result = HashService.generate_session_hash(
            session_id="session-123",
            msisdn="+263712345678",
            timestamp="2026-04-05T10:00:00Z",
        )
        assert len(result) == 64
        assert isinstance(result, str)
    
    def test_generate_session_hash_with_previous(self):
        """Test session hash with previous hash for chain."""
        previous_hash = "a" * 64
        result = HashService.generate_session_hash(
            session_id="session-123",
            msisdn="+263712345678",
            timestamp="2026-04-05T10:00:00Z",
            previous_hash=previous_hash,
        )
        assert len(result) == 64
        # Should be different from hash without previous
        result_no_prev = HashService.generate_session_hash(
            session_id="session-123",
            msisdn="+263712345678",
            timestamp="2026-04-05T10:00:00Z",
        )
        assert result != result_no_prev
    
    def test_generate_msisdn_hash(self):
        """Test MSISDN hash generation."""
        result = HashService.generate_msisdn_hash("+263712345678")
        assert len(result) == 64
        # Should be deterministic
        result2 = HashService.generate_msisdn_hash("+263712345678")
        assert result == result2
    
    def test_generate_device_hash(self):
        """Test device hash generation."""
        result = HashService.generate_device_hash(
            imsi="123456789012345",
            imei="123456789012345",
            sim_serial="1234567890",
        )
        assert result is not None
        assert len(result) == 64
    
    def test_generate_device_hash_partial(self):
        """Test device hash with partial data."""
        result = HashService.generate_device_hash(imsi="123456789012345")
        assert result is not None
        assert len(result) == 64
    
    def test_generate_device_hash_empty(self):
        """Test device hash with no data returns None."""
        result = HashService.generate_device_hash()
        assert result is None


class TestDummyEncryptionService:
    """Test dummy encryption service (for testing)."""
    
    def test_encrypt(self):
        """Test dummy encryption."""
        service = DummyEncryptionService()
        encrypted = service.encrypt("test-data")
        assert encrypted == b"PLAIN:test-data"
    
    def test_decrypt(self):
        """Test dummy decryption."""
        service = DummyEncryptionService()
        encrypted = service.encrypt("test-data")
        decrypted = service.decrypt(encrypted)
        assert decrypted == "test-data"
    
    def test_hash(self):
        """Test dummy hash (should use SHA-256)."""
        service = DummyEncryptionService()
        result = service.hash("test")
        assert len(result) == 64


class TestAesGcmEncryptionService:
    """Test AES-256-GCM encryption service."""
    
    def test_encrypt_decrypt(self):
        """Test encryption and decryption roundtrip."""
        service = AesGcmEncryptionService()
        plaintext = "+263712345678"
        
        encrypted = service.encrypt(plaintext)
        assert encrypted is not None
        assert isinstance(encrypted, bytes)
        assert len(encrypted) > 0
        
        decrypted = service.decrypt(encrypted)
        assert decrypted == plaintext
    
    def test_encrypt_deterministic_not_identical(self):
        """Test encryption produces different ciphertexts for same plaintext."""
        service = AesGcmEncryptionService()
        plaintext = "test-data"
        
        encrypted1 = service.encrypt(plaintext)
        encrypted2 = service.encrypt(plaintext)
        
        # Should be different due to random nonce
        assert encrypted1 != encrypted2
        
        # But both should decrypt to same plaintext
        assert service.decrypt(encrypted1) == plaintext
        assert service.decrypt(encrypted2) == plaintext
    
    def test_encrypt_with_key_id(self):
        """Test encryption with key ID."""
        service = AesGcmEncryptionService()
        plaintext = "test-data"
        
        encrypted = service.encrypt(plaintext, key_id="key-1")
        decrypted = service.decrypt(encrypted, key_id="key-1")
        assert decrypted == plaintext
    
    def test_decrypt_wrong_key_id_fails(self):
        """Test decryption with wrong key ID fails."""
        service = AesGcmEncryptionService()
        plaintext = "test-data"
        
        encrypted = service.encrypt(plaintext, key_id="key-1")
        
        # Should fail with wrong key ID
        with pytest.raises(Exception):
            service.decrypt(encrypted, key_id="key-2")
    
    def test_decrypt_tampered_ciphertext_fails(self):
        """Test decryption of tampered ciphertext fails."""
        service = AesGcmEncryptionService()
        plaintext = "test-data"
        
        encrypted = service.encrypt(plaintext)
        
        # Tamper with ciphertext
        tampered = encrypted[:-1] + bytes([encrypted[-1] ^ 0xFF])
        
        # Should fail authentication
        with pytest.raises(Exception):
            service.decrypt(tampered)
    
    def test_hash(self):
        """Test AES service hash method."""
        service = AesGcmEncryptionService()
        result = service.hash("test")
        assert len(result) == 64


class TestFernetEncryptionService:
    """Test Fernet encryption service."""
    
    def test_encrypt_decrypt(self):
        """Test Fernet encryption and decryption."""
        from cryptography.fernet import Fernet
        key = Fernet.generate_key()
        service = FernetEncryptionService(key.decode())
        
        plaintext = "test-data"
        encrypted = service.encrypt(plaintext)
        decrypted = service.decrypt(encrypted)
        
        assert decrypted == plaintext
    
    def test_hash(self):
        """Test Fernet service hash method."""
        from cryptography.fernet import Fernet
        key = Fernet.generate_key()
        service = FernetEncryptionService(key.decode())
        
        result = service.hash("test")
        assert len(result) == 64


class TestEncryptionServiceFactory:
    """Test encryption service factory."""
    
    def test_create_aes_gcm(self):
        """Test creating AES-GCM service."""
        from ussd_ledger.domain.services.encryption import EncryptionServiceFactory
        service = EncryptionServiceFactory.create("aes-gcm")
        assert isinstance(service, AesGcmEncryptionService)
    
    def test_create_fernet(self):
        """Test creating Fernet service."""
        from ussd_ledger.domain.services.encryption import EncryptionServiceFactory
        service = EncryptionServiceFactory.create("fernet")
        assert isinstance(service, FernetEncryptionService)
    
    def test_create_dummy(self):
        """Test creating dummy service."""
        from ussd_ledger.domain.services.encryption import EncryptionServiceFactory
        service = EncryptionServiceFactory.create("dummy")
        assert isinstance(service, DummyEncryptionService)
    
    def test_create_unknown_type(self):
        """Test creating unknown service type raises error."""
        from ussd_ledger.domain.services.encryption import EncryptionServiceFactory
        with pytest.raises(ValueError, match="Unknown encryption service type"):
            EncryptionServiceFactory.create("unknown")
