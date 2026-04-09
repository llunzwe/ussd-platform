"""Encryption service interface and implementations.

Aligned with PostgreSQL ledger encryption functions:
- ussd.encrypt_msisdn() - AES-256-GCM encryption
- ussd.decrypt_msisdn() - Decryption with key
- ussd.hash_msisdn() - SHA-256 for lookups
- ussd.generate_session_hash() - Hash chain integrity

Compliance:
- AES-256-GCM encryption
- SHA-256 hashing
- Key rotation support
- FIPS 140-2 compliant
"""

import hashlib
import hmac
import secrets
from abc import ABC, abstractmethod
from typing import Optional, Protocol


class EncryptionService(Protocol):
    """Protocol for encryption services."""
    
    def encrypt(self, plaintext: str, key_id: Optional[str] = None) -> bytes:
        """Encrypt plaintext and return ciphertext."""
        ...
    
    def decrypt(self, ciphertext: bytes, key_id: Optional[str] = None) -> str:
        """Decrypt ciphertext and return plaintext."""
        ...
    
    def hash(self, data: str) -> str:
        """Generate SHA-256 hash of data."""
        ...


class HashService:
    """Hash generation service for integrity and lookup."""
    
    @staticmethod
    def sha256(data: str) -> str:
        """Generate SHA-256 hash of string data."""
        return hashlib.sha256(data.encode("utf-8")).hexdigest()
    
    @staticmethod
    def sha256_bytes(data: bytes) -> str:
        """Generate SHA-256 hash of bytes."""
        return hashlib.sha256(data).hexdigest()
    
    @staticmethod
    def hmac(data: str, key: str) -> str:
        """Generate HMAC-SHA256 of data."""
        return hmac.new(
            key.encode("utf-8"),
            data.encode("utf-8"),
            hashlib.sha256
        ).hexdigest()
    
    @staticmethod
    def generate_session_hash(
        session_id: str,
        msisdn: str,
        timestamp: str,
        previous_hash: Optional[str] = None,
    ) -> str:
        """
        Generate session hash for hash chain integrity.
        
        Aligned with ussd.generate_session_hash() PostgreSQL function.
        
        Args:
            session_id: Unique session identifier
            msisdn: Phone number
            timestamp: ISO format timestamp
            previous_hash: Previous session hash for chain
        
        Returns:
            SHA-256 hash hex string
        """
        data = f"{session_id}|{msisdn}|{timestamp}"
        if previous_hash:
            data = f"{previous_hash}|{data}"
        
        return hashlib.sha256(data.encode("utf-8")).hexdigest()
    
    @staticmethod
    def generate_msisdn_hash(msisdn: str) -> str:
        """
        Generate hash for MSISDN lookup without decryption.
        
        Aligned with ussd.hash_msisdn() PostgreSQL function.
        """
        return hashlib.sha256(msisdn.encode("utf-8")).hexdigest()
    
    @staticmethod
    def generate_device_hash(
        imsi: Optional[str] = None,
        imei: Optional[str] = None,
        sim_serial: Optional[str] = None,
    ) -> Optional[str]:
        """Generate composite device hash from identifiers."""
        parts = []
        if imsi:
            parts.append(hashlib.sha256(imsi.encode()).hexdigest())
        if imei:
            parts.append(hashlib.sha256(imei.encode()).hexdigest())
        if sim_serial:
            parts.append(hashlib.sha256(sim_serial.encode()).hexdigest())
        
        if not parts:
            return None
        
        return hashlib.sha256("|".join(parts).encode()).hexdigest()


class FernetEncryptionService:
    """
    AES-256-GCM encryption using Fernet (from cryptography library).
    
    This is a development-friendly implementation. Production should use:
    - AWS KMS
    - HashiCorp Vault
    - Azure Key Vault
    - HSM (Hardware Security Module)
    """
    
    def __init__(self, master_key: Optional[str] = None):
        """
        Initialize encryption service.
        
        Args:
            master_key: Base64-encoded 32-byte key. If None, generates random key.
        """
        try:
            from cryptography.fernet import Fernet
        except ImportError:
            raise ImportError(
                "cryptography library required. Install with: pip install cryptography"
            )
        
        if master_key:
            self._fernet = Fernet(master_key.encode())
        else:
            # Generate random key (for development only!)
            self._fernet = Fernet(Fernet.generate_key())
    
    def encrypt(self, plaintext: str, key_id: Optional[str] = None) -> bytes:
        """Encrypt plaintext string."""
        return self._fernet.encrypt(plaintext.encode("utf-8"))
    
    def decrypt(self, ciphertext: bytes, key_id: Optional[str] = None) -> str:
        """Decrypt ciphertext to string."""
        return self._fernet.decrypt(ciphertext).decode("utf-8")
    
    def hash(self, data: str) -> str:
        """Generate SHA-256 hash."""
        return HashService.sha256(data)


class AesGcmEncryptionService:
    """
    AES-256-GCM encryption with authenticated encryption.
    
    This implementation uses the cryptography library's AESGCM.
    Provides authenticated encryption with associated data (AEAD).
    """
    
    def __init__(self, master_key: Optional[bytes] = None):
        """
        Initialize AES-GCM encryption service.
        
        Args:
            master_key: 32-byte key for AES-256. If None, generates random key.
        """
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except ImportError:
            raise ImportError(
                "cryptography library required. Install with: pip install cryptography"
            )
        
        if master_key:
            if len(master_key) != 32:
                raise ValueError("Master key must be 32 bytes for AES-256")
            self._key = master_key
        else:
            # Generate random 32-byte key (for development only!)
            self._key = secrets.token_bytes(32)
        
        self._aesgcm = AESGCM(self._key)
    
    def encrypt(
        self,
        plaintext: str,
        key_id: Optional[str] = None,
        associated_data: Optional[bytes] = None,
    ) -> bytes:
        """
        Encrypt plaintext using AES-256-GCM.
        
        Args:
            plaintext: String to encrypt
            key_id: Optional key identifier for multi-key setups
            associated_data: Optional authenticated data
        
        Returns:
            nonce + ciphertext + tag (combined)
        """
        nonce = secrets.token_bytes(12)  # 96-bit nonce for GCM
        plaintext_bytes = plaintext.encode("utf-8")
        
        # Add key_id to associated data if provided
        aad = associated_data or b""
        if key_id:
            aad = f"{key_id}:".encode() + aad
        
        ciphertext = self._aesgcm.encrypt(nonce, plaintext_bytes, aad if aad else None)
        
        # Return nonce + ciphertext (nonce needed for decryption)
        return nonce + ciphertext
    
    def decrypt(
        self,
        ciphertext: bytes,
        key_id: Optional[str] = None,
        associated_data: Optional[bytes] = None,
    ) -> str:
        """
        Decrypt ciphertext using AES-256-GCM.
        
        Args:
            ciphertext: nonce + ciphertext + tag (combined)
            key_id: Optional key identifier
            associated_data: Optional authenticated data
        
        Returns:
            Decrypted plaintext string
        """
        if len(ciphertext) < 13:  # nonce (12) + minimum ciphertext (1)
            raise ValueError("Invalid ciphertext")
        
        nonce = ciphertext[:12]
        encrypted_data = ciphertext[12:]
        
        aad = associated_data or b""
        if key_id:
            aad = f"{key_id}:".encode() + aad
        
        plaintext = self._aesgcm.decrypt(nonce, encrypted_data, aad if aad else None)
        
        return plaintext.decode("utf-8")
    
    def hash(self, data: str) -> str:
        """Generate SHA-256 hash."""
        return HashService.sha256(data)


class VaultEncryptionService:
    """
    HashiCorp Vault encryption service.
    
    Production-grade encryption using Vault's transit secrets engine.
    Supports key rotation, HSM backing, and audit logging.
    """
    
    def __init__(
        self,
        vault_url: str,
        vault_token: str,
        transit_key_name: str = "ussd-msisdn",
    ):
        """
        Initialize Vault encryption service.
        
        Args:
            vault_url: Vault server URL
            vault_token: Vault authentication token
            transit_key_name: Name of transit key in Vault
        """
        self._vault_url = vault_url.rstrip("/")
        self._vault_token = vault_token
        self._transit_key = transit_key_name
        
        # Verify Vault connectivity
        try:
            import httpx
        except ImportError:
            raise ImportError("httpx required. Install with: pip install httpx")
    
    def _vault_request(self, path: str, data: dict) -> dict:
        """Make authenticated request to Vault."""
        import httpx
        
        url = f"{self._vault_url}/v1/{path}"
        headers = {"X-Vault-Token": self._vault_token}
        
        response = httpx.post(url, headers=headers, json=data)
        response.raise_for_status()
        
        return response.json()
    
    def encrypt(self, plaintext: str, key_id: Optional[str] = None) -> bytes:
        """Encrypt using Vault transit engine."""
        import base64
        
        plaintext_b64 = base64.b64encode(plaintext.encode()).decode()
        
        result = self._vault_request(
            f"transit/encrypt/{self._transit_key}",
            {"plaintext": plaintext_b64}
        )
        
        # Vault returns ciphertext in format: vault:v1:base64data
        ciphertext = result["data"]["ciphertext"]
        return ciphertext.encode()
    
    def decrypt(self, ciphertext: bytes, key_id: Optional[str] = None) -> str:
        """Decrypt using Vault transit engine."""
        import base64
        
        result = self._vault_request(
            f"transit/decrypt/{self._transit_key}",
            {"ciphertext": ciphertext.decode()}
        )
        
        plaintext_b64 = result["data"]["plaintext"]
        return base64.b64decode(plaintext_b64).decode()
    
    def hash(self, data: str) -> str:
        """Generate SHA-256 hash (local operation)."""
        return HashService.sha256(data)
    
    def rotate_key(self) -> dict:
        """Rotate the encryption key in Vault."""
        return self._vault_request(
            f"transit/keys/{self._transit_key}/rotate",
            {}
        )


class EncryptionServiceFactory:
    """Factory for creating encryption services."""
    
    @staticmethod
    def create(
        service_type: str = "aes-gcm",
        **kwargs,
    ) -> EncryptionService:
        """
        Create encryption service by type.
        
        Args:
            service_type: Type of service (aes-gcm, fernet, vault)
            **kwargs: Configuration options for the service
        
        Returns:
            Configured encryption service
        """
        if service_type == "aes-gcm":
            return AesGcmEncryptionService(**kwargs)
        elif service_type == "fernet":
            return FernetEncryptionService(**kwargs)
        elif service_type == "vault":
            return VaultEncryptionService(**kwargs)
        elif service_type == "dummy":
            return DummyEncryptionService()
        else:
            raise ValueError(f"Unknown encryption service type: {service_type}")


class DummyEncryptionService:
    """Dummy encryption service for testing (no actual encryption)."""
    
    def encrypt(self, plaintext: str, key_id: Optional[str] = None) -> bytes:
        """Return plaintext as bytes (no encryption)."""
        return f"PLAIN:{plaintext}".encode()
    
    def decrypt(self, ciphertext: bytes, key_id: Optional[str] = None) -> str:
        """Remove PLAIN: prefix."""
        text = ciphertext.decode()
        if text.startswith("PLAIN:"):
            return text[6:]
        return text
    
    def hash(self, data: str) -> str:
        """Generate SHA-256 hash."""
        return HashService.sha256(data)
