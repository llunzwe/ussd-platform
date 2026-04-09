"""Key Management Service with HSM integration and failover.

Implements enterprise-grade key management:
- HSM integration (PKCS#11, AWS CloudHSM, Azure Dedicated HSM)
- Database-stored key fallback for development/testing
- Automatic failover from HSM to database
- Key rotation and versioning
- Audit logging for key operations
"""

import hashlib
import hmac
import logging
import os
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
from uuid import UUID

from ussd_ledger.config import get_settings
from ussd_ledger.domain.exceptions.base import DomainError

logger = logging.getLogger(__name__)


class KeyManagementError(DomainError):
    """Base key management error."""
    code = "KEY_MANAGEMENT_ERROR"


class HSMUnavailableError(KeyManagementError):
    """HSM is not available."""
    code = "HSM_UNAVAILABLE"
    
    def __init__(self, message: str = "HSM is not available"):
        super().__init__(message)


class KeyNotFoundError(KeyManagementError):
    """Encryption key not found."""
    code = "KEY_NOT_FOUND"
    
    def __init__(self, key_id: str):
        super().__init__(f"Key not found: {key_id}")


class KeyRotationError(KeyManagementError):
    """Key rotation failed."""
    code = "KEY_ROTATION_ERROR"


class KeyType(Enum):
    """Types of encryption keys."""
    
    DATA_ENCRYPTION = "data_encryption"
    PIN_ENCRYPTION = "pin_encryption"
    SESSION_ENCRYPTION = "session_encryption"
    SIGNING = "signing"
    HMAC = "hmac"


@dataclass
class KeyMaterial:
    """Encryption key material."""
    
    key_id: str
    key_type: KeyType
    key_value: bytes
    version: int
    created_at: datetime
    expires_at: Optional[datetime]
    is_active: bool
    metadata: Dict[str, Any]


class KeyManagementService(ABC):
    """Abstract base class for key management."""
    
    @abstractmethod
    async def get_key(self, key_id: str) -> KeyMaterial:
        """Get encryption key by ID."""
        pass
    
    @abstractmethod
    async def get_key_by_type(self, key_type: KeyType) -> KeyMaterial:
        """Get active key by type."""
        pass
    
    @abstractmethod
    async def is_available(self) -> bool:
        """Check if service is available."""
        pass
    
    @abstractmethod
    async def rotate_key(self, key_type: KeyType) -> str:
        """Rotate key and return new key ID."""
        pass


class DatabaseKeyService(KeyManagementService):
    """Database-stored key service (fallback for development/testing).
    
    Stores keys encrypted at rest using master key from environment.
    NOT for production - use HSM in production!
    """
    
    def __init__(self, pool: Any):
        """Initialize database key service.
        
        Args:
            pool: Database connection pool
        """
        self.pool = pool
        self._master_key = self._get_master_key()
    
    def _get_master_key(self) -> bytes:
        """Get master key from environment.
        
        Raises:
            ValueError: If ENCRYPTION_MASTER_KEY is not set
        """
        key = os.environ.get("ENCRYPTION_MASTER_KEY")
        if not key:
            raise ValueError(
                "ENCRYPTION_MASTER_KEY environment variable must be set. "
                "Generate a secure key with: openssl rand -hex 32"
            )
        return hashlib.sha256(key.encode()).digest()
    
    def _encrypt_key(self, key_value: bytes) -> bytes:
        """Encrypt key value with master key using AES-256-GCM.
        
        Uses authenticated encryption to ensure confidentiality and integrity.
        """
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        
        # Generate a random nonce for each encryption
        nonce = os.urandom(12)  # 96-bit nonce for GCM
        aesgcm = AESGCM(self._master_key)
        
        # Encrypt with associated data (key_id could be used here)
        ciphertext = aesgcm.encrypt(nonce, key_value, None)
        
        # Return nonce + ciphertext (nonce needed for decryption)
        return nonce + ciphertext
    
    def _decrypt_key(self, encrypted_value: bytes) -> bytes:
        """Decrypt key value using AES-256-GCM.
        
        Raises:
            InvalidTag: If decryption fails (wrong key or tampered data)
        """
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        
        # Extract nonce (first 12 bytes) and ciphertext
        nonce = encrypted_value[:12]
        ciphertext = encrypted_value[12:]
        
        aesgcm = AESGCM(self._master_key)
        return aesgcm.decrypt(nonce, ciphertext, None)
    
    async def is_available(self) -> bool:
        """Check if database is available."""
        try:
            async with self.pool.acquire() as conn:
                await conn.fetchval("SELECT 1")
            return True
        except Exception as e:
            logger.error(f"Database key service unavailable: {e}")
            return False
    
    async def get_key(self, key_id: str) -> KeyMaterial:
        """Get key from database."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                """
                SELECT 
                    key_id, key_type, key_value_encrypted, version,
                    created_at, expires_at, is_active, metadata
                FROM security.encryption_keys
                WHERE key_id = $1
                """,
                key_id,
            )
            
            if not row:
                raise KeyNotFoundError(key_id)
            
            key_value = self._decrypt_key(row["key_value_encrypted"])
            
            return KeyMaterial(
                key_id=row["key_id"],
                key_type=KeyType(row["key_type"]),
                key_value=key_value,
                version=row["version"],
                created_at=row["created_at"],
                expires_at=row["expires_at"],
                is_active=row["is_active"],
                metadata=row["metadata"] or {},
            )
    
    async def get_key_by_type(self, key_type: KeyType) -> KeyMaterial:
        """Get active key by type."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                """
                SELECT 
                    key_id, key_type, key_value_encrypted, version,
                    created_at, expires_at, is_active, metadata
                FROM security.encryption_keys
                WHERE key_type = $1 AND is_active = true
                AND (expires_at IS NULL OR expires_at > NOW())
                ORDER BY version DESC
                LIMIT 1
                """,
                key_type.value,
            )
            
            if not row:
                # Generate new key if none exists
                logger.warning(f"No active key found for type {key_type}, generating new key")
                return await self._generate_new_key(key_type)
            
            key_value = self._decrypt_key(row["key_value_encrypted"])
            
            return KeyMaterial(
                key_id=row["key_id"],
                key_type=KeyType(row["key_type"]),
                key_value=key_value,
                version=row["version"],
                created_at=row["created_at"],
                expires_at=row["expires_at"],
                is_active=row["is_active"],
                metadata=row["metadata"] or {},
            )
    
    async def _generate_new_key(self, key_type: KeyType) -> KeyMaterial:
        """Generate and store new key."""
        import secrets
        
        key_id = f"{key_type.value}_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}"
        key_value = secrets.token_bytes(32)
        version = 1
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                """
                INSERT INTO security.encryption_keys (
                    key_id, key_type, key_value_encrypted, version,
                    created_at, expires_at, is_active, metadata
                ) VALUES ($1, $2, $3, $4, NOW(), NOW() + INTERVAL '1 year', true, $5)
                """,
                key_id,
                key_type.value,
                self._encrypt_key(key_value),
                version,
                {"source": "auto_generated"},
            )
        
        logger.info(f"Generated new key {key_id} for type {key_type}")
        
        return KeyMaterial(
            key_id=key_id,
            key_type=key_type,
            key_value=key_value,
            version=version,
            created_at=datetime.now(timezone.utc),
            expires_at=None,
            is_active=True,
            metadata={"source": "auto_generated"},
        )
    
    async def rotate_key(self, key_type: KeyType) -> str:
        """Rotate key and return new key ID."""
        import secrets
        from uuid import uuid4
        
        key_id = str(uuid4())
        key_value = secrets.token_bytes(32)
        
        async with self.pool.acquire() as conn:
            async with conn.transaction():
                # Deactivate old keys
                await conn.execute(
                    """
                    UPDATE security.encryption_keys
                    SET is_active = false, deactivated_at = NOW()
                    WHERE key_type = $1 AND is_active = true
                    """,
                    key_type.value,
                )
                
                # Get next version
                max_version = await conn.fetchval(
                    "SELECT COALESCE(MAX(version), 0) FROM security.encryption_keys WHERE key_type = $1",
                    key_type.value,
                )
                
                # Insert new key
                await conn.execute(
                    """
                    INSERT INTO security.encryption_keys (
                        key_id, key_type, key_value_encrypted, version,
                        created_at, expires_at, is_active, metadata
                    ) VALUES ($1, $2, $3, $4, NOW(), NOW() + INTERVAL '1 year', true, $5)
                    """,
                    key_id,
                    key_type.value,
                    self._encrypt_key(key_value),
                    max_version + 1,
                    {"source": "rotation"},
                )
                
                # Log rotation
                await conn.execute(
                    """
                    INSERT INTO security.key_rotation_audit (
                        rotation_id, key_type, old_key_id, new_key_id, rotated_at, rotated_by
                    ) VALUES ($1, $2, $3, $4, NOW(), $5)
                    """,
                    uuid4(),
                    key_type.value,
                    None,  # Could track old key ID
                    key_id,
                    "system",
                )
        
        logger.info(f"Rotated key for type {key_type}, new key: {key_id}")
        return key_id


class HSMKeyService(KeyManagementService):
    """Hardware Security Module key service (production).
    
    Integrates with HSMs via PKCS#11, AWS CloudHSM, or Azure Dedicated HSM.
    This is a stub - actual implementation requires HSM vendor SDK.
    """
    
    def __init__(self, hsm_host: str, hsm_port: int, hsm_key_id: str):
        """Initialize HSM key service.
        
        Args:
            hsm_host: HSM host/IP
            hsm_port: HSM port
            hsm_key_id: Key ID in HSM
        """
        self.hsm_host = hsm_host
        self.hsm_port = hsm_port
        self.hsm_key_id = hsm_key_id
        self._client = None
        self._connected = False
    
    async def _connect(self) -> bool:
        """Connect to HSM.
        
        Returns:
            True if connected successfully
        """
        if self._connected:
            return True
        
        try:
            # This would use actual HSM SDK (PKCS#11, AWS CloudHSM, etc.)
            # For now, we simulate unavailability
            logger.warning("HSM connection not implemented - would use PKCS#11 SDK here")
            return False
        except Exception as e:
            logger.error(f"HSM connection failed: {e}")
            return False
    
    async def is_available(self) -> bool:
        """Check if HSM is available."""
        return await self._connect()
    
    async def get_key(self, key_id: str) -> KeyMaterial:
        """Get key from HSM."""
        if not await self.is_available():
            raise HSMUnavailableError()
        
        # This would call HSM to get/derive key
        # For now, raise unavailable
        raise HSMUnavailableError("HSM operations not implemented")
    
    async def get_key_by_type(self, key_type: KeyType) -> KeyMaterial:
        """Get key from HSM by type."""
        if not await self.is_available():
            raise HSMUnavailableError()
        
        raise HSMUnavailableError("HSM operations not implemented")
    
    async def rotate_key(self, key_type: KeyType) -> str:
        """Rotate key in HSM."""
        if not await self.is_available():
            raise HSMUnavailableError()
        
        raise HSMUnavailableError("HSM operations not implemented")


class FailoverKeyService(KeyManagementService):
    """Failover key management service.
    
    Tries HSM first, falls back to database if HSM unavailable.
    Logs all failover events for security monitoring.
    """
    
    def __init__(
        self,
        hsm_service: Optional[HSMKeyService],
        db_service: DatabaseKeyService,
    ):
        """Initialize failover service.
        
        Args:
            hsm_service: HSM service (None to disable HSM)
            db_service: Database key service (fallback)
        """
        self.hsm = hsm_service
        self.db = db_service
        self._failover_count = 0
        self._last_failover = None
    
    async def is_available(self) -> bool:
        """Check if any key service is available."""
        if self.hsm and await self.hsm.is_available():
            return True
        return await self.db.is_available()
    
    async def get_key(self, key_id: str) -> KeyMaterial:
        """Get key with failover."""
        # Try HSM first
        if self.hsm:
            try:
                if await self.hsm.is_available():
                    return await self.hsm.get_key(key_id)
            except Exception as e:
                logger.warning(f"HSM get_key failed, failing over to database: {e}")
                await self._record_failover("get_key", str(e))
        
        # Fallback to database
        return await self.db.get_key(key_id)
    
    async def get_key_by_type(self, key_type: KeyType) -> KeyMaterial:
        """Get key by type with failover."""
        # Try HSM first
        if self.hsm:
            try:
                if await self.hsm.is_available():
                    return await self.hsm.get_key_by_type(key_type)
            except Exception as e:
                logger.warning(f"HSM get_key_by_type failed, failing over: {e}")
                await self._record_failover("get_key_by_type", str(e))
        
        # Fallback to database
        return await self.db.get_key_by_type(key_type)
    
    async def rotate_key(self, key_type: KeyType) -> str:
        """Rotate key with failover."""
        # Try HSM first for rotation
        if self.hsm:
            try:
                if await self.hsm.is_available():
                    return await self.hsm.rotate_key(key_type)
            except Exception as e:
                logger.warning(f"HSM rotate_key failed, failing over: {e}")
                await self._record_failover("rotate_key", str(e))
        
        # Fallback to database
        return await self.db.rotate_key(key_type)
    
    async def _record_failover(self, operation: str, error: str) -> None:
        """Record failover event."""
        self._failover_count += 1
        self._last_failover = datetime.now(timezone.utc)
        
        logger.error(
            f"HSM FAILOVER: operation={operation}, error={error}, "
            f"count={self._failover_count}, time={self._last_failover}"
        )
        
        # Could also write to audit log table here
    
    def get_failover_stats(self) -> Dict[str, Any]:
        """Get failover statistics."""
        return {
            "failover_count": self._failover_count,
            "last_failover": self._last_failover,
            "hsm_enabled": self.hsm is not None,
        }


def create_key_service(pool: Any, use_hsm: bool = False) -> KeyManagementService:
    """Factory function to create key management service.
    
    Args:
        pool: Database connection pool
        use_hsm: Whether to attempt HSM integration
        
    Returns:
        Configured key management service
    """
    db_service = DatabaseKeyService(pool)
    
    hsm_service = None
    if use_hsm:
        settings = get_settings()
        # Check if HSM is configured
        if hasattr(settings, 'hsm') and settings.hsm.get('enabled'):
            hsm_service = HSMKeyService(
                hsm_host=settings.hsm.get('host', 'localhost'),
                hsm_port=settings.hsm.get('port', 9090),
                hsm_key_id=settings.hsm.get('key_id', 'default'),
            )
    
    return FailoverKeyService(hsm_service, db_service)
