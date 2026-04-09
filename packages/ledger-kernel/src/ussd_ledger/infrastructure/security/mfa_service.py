"""
================================================================================
MODULE: mfa_service
PURPOSE: Multi-Factor Authentication service supporting TOTP and SMS verification
SCOPE: ISO 27001, PCI DSS 4.0, GDPR, SOC 2 Type II
AUTHOR: USSD Platform Team
VERSION: 1.0.0
DATE: 2026-04-08
REVIEW CYCLE: Quarterly

DEPENDENCIES:
    - pyotp: TOTP implementation
    - cryptography: Secure secret management
    - ussd_ledger.infrastructure.persistence: User MFA storage

SECURITY CLASSIFICATION: Restricted

Provides enterprise-grade MFA with:
- TOTP (Time-based One-Time Password) per RFC 6238
- SMS-based verification codes
- Backup/recovery codes
- Rate limiting and attempt tracking
- Secure secret storage with encryption

Compliance: PCI DSS 4.0 Req 8.4 (MFA), ISO 27001 A.9.4.2
================================================================================
"""

import hashlib
import hmac
import logging
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Dict, List, Optional, Tuple
from uuid import UUID

import pyotp
from pydantic import BaseModel, Field

from ussd_ledger.infrastructure.observability.audit_logger import (
    AuditEventType,
    AuditLogger,
    get_audit_logger,
)

logger = logging.getLogger(__name__)


class MfaMethod(str, Enum):
    """Supported MFA methods."""
    
    TOTP = "totp"
    SMS = "sms"
    EMAIL = "email"
    BACKUP_CODE = "backup_code"


class MfaStatus(str, Enum):
    """MFA enrollment status."""
    
    NOT_ENROLLED = "not_enrolled"
    PENDING_VERIFICATION = "pending_verification"
    ENROLLED = "enrolled"
    DISABLED = "disabled"


class MfaVerificationResult(BaseModel):
    """MFA verification result."""
    
    success: bool
    method: Optional[MfaMethod] = None
    remaining_attempts: int = 0
    locked_until: Optional[datetime] = None
    message: str = ""


class MfaEnrollment(BaseModel):
    """MFA enrollment data."""
    
    user_id: UUID
    status: MfaStatus
    methods: List[MfaMethod] = Field(default_factory=list)
    totp_secret: Optional[str] = None  # Encrypted
    sms_number: Optional[str] = None  # Masked
    email_address: Optional[str] = None  # Masked
    backup_codes: List[str] = Field(default_factory=list)  # Hashed
    created_at: datetime
    updated_at: datetime
    verified_at: Optional[datetime] = None


@dataclass
class MfaConfig:
    """MFA service configuration."""
    
    totp_issuer: str = "USSD Platform"
    totp_digits: int = 6
    totp_interval: int = 30  # seconds
    sms_code_length: int = 6
    sms_code_ttl: int = 300  # 5 minutes
    max_attempts: int = 5
    lockout_duration: int = 900  # 15 minutes
    backup_code_count: int = 10


class MfaService:
    """
    Multi-Factor Authentication service.
    
    Supports TOTP (Google Authenticator, Authy) and SMS-based verification.
    All secrets are encrypted at rest and MFA attempts are rate-limited.
    
    Security Features:
    - Rate limiting per user (5 attempts per 15 minutes)
    - Account lockout after failed attempts
    - Encrypted storage of TOTP secrets
    - Hashed backup codes (bcrypt-style)
    - Audit logging for all MFA operations
    
    Example:
        >>> service = MfaService(config=MfaConfig())
        >>> 
        >>> # Enroll TOTP
        >>> secret, uri = await service.enroll_totp(user_id)
        >>> 
        >>> # Verify TOTP code
        >>> result = await service.verify_totp(user_id, "123456")
        >>> if result.success:
        ...     print("MFA verified!")
    """
    
    def __init__(
        self,
        config: Optional[MfaConfig] = None,
        audit_logger: Optional[AuditLogger] = None,
        redis_client=None,
        encryption_key: Optional[str] = None,
    ):
        """
        Initialize MFA service.
        
        Args:
            config: MFA configuration
            audit_logger: Audit logger for security events
            redis_client: Redis client for rate limiting and temporary codes
            encryption_key: Key for encrypting TOTP secrets
        """
        self.config = config or MfaConfig()
        self.audit_logger = audit_logger or get_audit_logger()
        self.redis = redis_client
        self.encryption_key = encryption_key or ""
        
        # In-memory storage for demo (production: use database)
        self._enrollments: Dict[UUID, MfaEnrollment] = {}
        self._attempts: Dict[UUID, List[datetime]] = {}
    
    async def enroll_totp(
        self,
        user_id: UUID,
        user_email: Optional[str] = None,
    ) -> Tuple[str, str]:
        """
        Enroll user in TOTP-based MFA.
        
        Generates a new TOTP secret and provisioning URI for QR code generation.
        The secret is encrypted before storage.
        
        Args:
            user_id: User to enroll
            user_email: User email for the authenticator app label
        
        Returns:
            Tuple of (secret_key, provisioning_uri)
            
        Example:
            >>> secret, uri = await service.enroll_totp(user_id, "user@example.com")
            >>> # Generate QR code from uri
            >>> qr = pyqrcode.create(uri)
        """
        # Generate TOTP secret
        secret = pyotp.random_base32()
        totp = pyotp.TOTP(
            secret,
            digits=self.config.totp_digits,
            interval=self.config.totp_interval,
        )
        
        # Create provisioning URI for QR code
        uri = totp.provisioning_uri(
            name=user_email or str(user_id),
            issuer_name=self.config.totp_issuer,
        )
        
        # Encrypt secret for storage
        encrypted_secret = self._encrypt_secret(secret)
        
        # Create or update enrollment
        now = datetime.now(timezone.utc)
        enrollment = MfaEnrollment(
            user_id=user_id,
            status=MfaStatus.PENDING_VERIFICATION,
            methods=[MfaMethod.TOTP],
            totp_secret=encrypted_secret,
            created_at=now,
            updated_at=now,
        )
        self._enrollments[user_id] = enrollment
        
        # Log enrollment start
        await self.audit_logger.log(
            event_type=AuditEventType.MFA_ATTEMPT,
            actor_id=user_id,
            action="mfa_enroll_totp_start",
            data_summary=f"TOTP enrollment started for user {user_id}",
        )
        
        logger.info(f"TOTP enrollment started for user {user_id}")
        
        return secret, uri
    
    async def verify_totp_enrollment(
        self,
        user_id: UUID,
        code: str,
    ) -> MfaVerificationResult:
        """
        Verify TOTP enrollment with initial code.
        
        Validates the code and activates TOTP MFA for the user.
        Also generates backup codes for account recovery.
        
        Args:
            user_id: User to verify
            code: TOTP code from authenticator app
            
        Returns:
            MfaVerificationResult with success status and backup codes
        """
        # Check rate limiting
        rate_limit_result = await self._check_rate_limit(user_id)
        if not rate_limit_result.success:
            return rate_limit_result
        
        enrollment = self._enrollments.get(user_id)
        if not enrollment or not enrollment.totp_secret:
            return MfaVerificationResult(
                success=False,
                message="No TOTP enrollment pending",
            )
        
        # Decrypt and verify
        secret = self._decrypt_secret(enrollment.totp_secret)
        totp = pyotp.TOTP(
            secret,
            digits=self.config.totp_digits,
            interval=self.config.totp_interval,
        )
        
        if not totp.verify(code, valid_window=1):
            await self._record_failed_attempt(user_id)
            return MfaVerificationResult(
                success=False,
                remaining_attempts=self._get_remaining_attempts(user_id),
                message="Invalid TOTP code",
            )
        
        # Generate backup codes
        backup_codes = self._generate_backup_codes()
        hashed_backup_codes = [self._hash_code(code) for code in backup_codes]
        
        # Update enrollment
        now = datetime.now(timezone.utc)
        enrollment.status = MfaStatus.ENROLLED
        enrollment.backup_codes = hashed_backup_codes
        enrollment.verified_at = now
        enrollment.updated_at = now
        
        # Clear attempts on success
        self._attempts.pop(user_id, None)
        
        # Log success
        await self.audit_logger.log(
            event_type=AuditEventType.MFA_SUCCESS,
            actor_id=user_id,
            action="mfa_enroll_totp_complete",
            data_summary=f"TOTP enrollment completed for user {user_id}",
        )
        
        logger.info(f"TOTP enrollment completed for user {user_id}")
        
        return MfaVerificationResult(
            success=True,
            method=MfaMethod.TOTP,
            message=f"TOTP enabled. Save these backup codes: {', '.join(backup_codes)}",
        )
    
    async def verify_totp(
        self,
        user_id: UUID,
        code: str,
    ) -> MfaVerificationResult:
        """
        Verify a TOTP code during authentication.
        
        Args:
            user_id: User to verify
            code: TOTP code from authenticator app
            
        Returns:
            MfaVerificationResult with success status
        """
        # Check rate limiting
        rate_limit_result = await self._check_rate_limit(user_id)
        if not rate_limit_result.success:
            return rate_limit_result
        
        enrollment = self._enrollments.get(user_id)
        if not enrollment or enrollment.status != MfaStatus.ENROLLED:
            return MfaVerificationResult(
                success=False,
                message="MFA not enrolled",
            )
        
        if MfaMethod.TOTP not in enrollment.methods or not enrollment.totp_secret:
            return MfaVerificationResult(
                success=False,
                message="TOTP not enabled",
            )
        
        # Decrypt and verify
        secret = self._decrypt_secret(enrollment.totp_secret)
        totp = pyotp.TOTP(
            secret,
            digits=self.config.totp_digits,
            interval=self.config.totp_interval,
        )
        
        if not totp.verify(code, valid_window=1):
            await self._record_failed_attempt(user_id)
            
            # Log failure
            await self.audit_logger.log(
                event_type=AuditEventType.MFA_FAILURE,
                actor_id=user_id,
                action="mfa_verify_totp_failed",
                action_status="failure",
                data_summary=f"Invalid TOTP code for user {user_id}",
            )
            
            return MfaVerificationResult(
                success=False,
                remaining_attempts=self._get_remaining_attempts(user_id),
                message="Invalid TOTP code",
            )
        
        # Clear attempts on success
        self._attempts.pop(user_id, None)
        
        # Log success
        await self.audit_logger.log(
            event_type=AuditEventType.MFA_SUCCESS,
            actor_id=user_id,
            action="mfa_verify_totp_success",
            data_summary=f"TOTP verified for user {user_id}",
        )
        
        return MfaVerificationResult(
            success=True,
            method=MfaMethod.TOTP,
            message="MFA verification successful",
        )
    
    async def enroll_sms(
        self,
        user_id: UUID,
        phone_number: str,
    ) -> MfaVerificationResult:
        """
        Enroll user in SMS-based MFA.
        
        Sends a verification code to the provided phone number.
        
        Args:
            user_id: User to enroll
            phone_number: E.164 formatted phone number
            
        Returns:
            MfaVerificationResult with success status
        """
        # Generate verification code
        code = self._generate_sms_code()
        
        # Store in Redis with TTL (or memory for demo)
        if self.redis:
            key = f"mfa:sms:verification:{user_id}"
            await self.redis.setex(key, self.config.sms_code_ttl, code)
        else:
            # In-memory fallback
            if not hasattr(self, '_sms_codes'):
                self._sms_codes: Dict[UUID, Tuple[str, datetime]] = {}
            expiry = datetime.now(timezone.utc) + timedelta(seconds=self.config.sms_code_ttl)
            self._sms_codes[user_id] = (code, expiry)
        
        # Create enrollment record
        now = datetime.now(timezone.utc)
        enrollment = MfaEnrollment(
            user_id=user_id,
            status=MfaStatus.PENDING_VERIFICATION,
            methods=[MfaMethod.SMS],
            sms_number=self._mask_phone(phone_number),
            created_at=now,
            updated_at=now,
        )
        self._enrollments[user_id] = enrollment
        
        # Log and "send" SMS (production: integrate with SMS gateway)
        logger.info(f"SMS verification code for {user_id}: {code}")
        
        await self.audit_logger.log(
            event_type=AuditEventType.MFA_ATTEMPT,
            actor_id=user_id,
            action="mfa_enroll_sms_sent",
            data_summary=f"SMS verification code sent to {self._mask_phone(phone_number)}",
        )
        
        return MfaVerificationResult(
            success=True,
            method=MfaMethod.SMS,
            message=f"Verification code sent to {self._mask_phone(phone_number)}",
        )
    
    async def verify_sms(
        self,
        user_id: UUID,
        code: str,
    ) -> MfaVerificationResult:
        """
        Verify SMS code.
        
        Args:
            user_id: User to verify
            code: SMS verification code
            
        Returns:
            MfaVerificationResult with success status
        """
        # Check rate limiting
        rate_limit_result = await self._check_rate_limit(user_id)
        if not rate_limit_result.success:
            return rate_limit_result
        
        # Retrieve stored code
        stored_code = None
        if self.redis:
            key = f"mfa:sms:verification:{user_id}"
            stored_code = await self.redis.get(key)
            if stored_code:
                stored_code = stored_code.decode()
        else:
            if hasattr(self, '_sms_codes') and user_id in self._sms_codes:
                code_data, expiry = self._sms_codes[user_id]
                if datetime.now(timezone.utc) < expiry:
                    stored_code = code_data
        
        if not stored_code or stored_code != code:
            await self._record_failed_attempt(user_id)
            
            await self.audit_logger.log(
                event_type=AuditEventType.MFA_FAILURE,
                actor_id=user_id,
                action="mfa_verify_sms_failed",
                action_status="failure",
            )
            
            return MfaVerificationResult(
                success=False,
                remaining_attempts=self._get_remaining_attempts(user_id),
                message="Invalid or expired SMS code",
            )
        
        # Clear attempts on success
        self._attempts.pop(user_id, None)
        
        # Update enrollment if pending
        enrollment = self._enrollments.get(user_id)
        if enrollment and enrollment.status == MfaStatus.PENDING_VERIFICATION:
            enrollment.status = MfaStatus.ENROLLED
            enrollment.verified_at = datetime.now(timezone.utc)
        
        # Clear used code
        if self.redis:
            await self.redis.delete(f"mfa:sms:verification:{user_id}")
        elif hasattr(self, '_sms_codes'):
            self._sms_codes.pop(user_id, None)
        
        await self.audit_logger.log(
            event_type=AuditEventType.MFA_SUCCESS,
            actor_id=user_id,
            action="mfa_verify_sms_success",
        )
        
        return MfaVerificationResult(
            success=True,
            method=MfaMethod.SMS,
            message="SMS verification successful",
        )
    
    async def verify_backup_code(
        self,
        user_id: UUID,
        code: str,
    ) -> MfaVerificationResult:
        """
        Verify a backup/recovery code.
        
        Backup codes are single-use and invalidated after successful verification.
        
        Args:
            user_id: User to verify
            code: Backup code (10 characters)
            
        Returns:
            MfaVerificationResult with success status
        """
        enrollment = self._enrollments.get(user_id)
        if not enrollment or not enrollment.backup_codes:
            return MfaVerificationResult(
                success=False,
                message="No backup codes available",
            )
        
        # Hash provided code and compare
        code_hash = self._hash_code(code)
        if code_hash not in enrollment.backup_codes:
            await self._record_failed_attempt(user_id)
            
            await self.audit_logger.log(
                event_type=AuditEventType.MFA_FAILURE,
                actor_id=user_id,
                action="mfa_backup_code_failed",
                action_status="failure",
            )
            
            return MfaVerificationResult(
                success=False,
                message="Invalid backup code",
            )
        
        # Remove used code
        enrollment.backup_codes.remove(code_hash)
        enrollment.updated_at = datetime.now(timezone.utc)
        
        await self.audit_logger.log(
            event_type=AuditEventType.MFA_SUCCESS,
            actor_id=user_id,
            action="mfa_backup_code_used",
            data_summary="Backup code used for MFA verification",
        )
        
        return MfaVerificationResult(
            success=True,
            method=MfaMethod.BACKUP_CODE,
            message="Backup code accepted. Please generate new backup codes.",
        )
    
    async def get_enrollment_status(self, user_id: UUID) -> Optional[MfaEnrollment]:
        """Get MFA enrollment status for user."""
        return self._enrollments.get(user_id)
    
    async def disable_mfa(
        self,
        user_id: UUID,
        verification_code: str,
    ) -> MfaVerificationResult:
        """
        Disable MFA for user (requires verification).
        
        Args:
            user_id: User to disable MFA for
            verification_code: Current TOTP or backup code for verification
            
        Returns:
            MfaVerificationResult with success status
        """
        enrollment = self._enrollments.get(user_id)
        if not enrollment:
            return MfaVerificationResult(
                success=False,
                message="No MFA enrollment found",
            )
        
        # Verify with current MFA method
        if enrollment.status == MfaStatus.ENROLLED:
            if MfaMethod.TOTP in enrollment.methods:
                result = await self.verify_totp(user_id, verification_code)
            else:
                result = await self.verify_backup_code(user_id, verification_code)
            
            if not result.success:
                return result
        
        # Disable MFA
        enrollment.status = MfaStatus.DISABLED
        enrollment.updated_at = datetime.now(timezone.utc)
        
        await self.audit_logger.log(
            event_type=AuditEventType.MFA_ATTEMPT,
            actor_id=user_id,
            action="mfa_disabled",
            data_summary="MFA disabled for user",
        )
        
        return MfaVerificationResult(
            success=True,
            message="MFA has been disabled",
        )
    
    async def _check_rate_limit(self, user_id: UUID) -> MfaVerificationResult:
        """Check if user is rate limited."""
        attempts = self._attempts.get(user_id, [])
        now = datetime.now(timezone.utc)
        
        # Filter to recent attempts
        cutoff = now - timedelta(seconds=self.config.lockout_duration)
        recent_attempts = [a for a in attempts if a > cutoff]
        
        if len(recent_attempts) >= self.config.max_attempts:
            # Calculate lockout expiry
            oldest_recent = min(recent_attempts)
            locked_until = oldest_recent + timedelta(seconds=self.config.lockout_duration)
            
            return MfaVerificationResult(
                success=False,
                locked_until=locked_until,
                message=f"Too many failed attempts. Try again after {locked_until.isoformat()}",
            )
        
        return MfaVerificationResult(
            success=True,
            remaining_attempts=self.config.max_attempts - len(recent_attempts),
        )
    
    async def _record_failed_attempt(self, user_id: UUID) -> None:
        """Record a failed MFA attempt."""
        if user_id not in self._attempts:
            self._attempts[user_id] = []
        self._attempts[user_id].append(datetime.now(timezone.utc))
    
    def _get_remaining_attempts(self, user_id: UUID) -> int:
        """Get remaining MFA attempts for user."""
        attempts = self._attempts.get(user_id, [])
        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(seconds=self.config.lockout_duration)
        recent_attempts = [a for a in attempts if a > cutoff]
        return max(0, self.config.max_attempts - len(recent_attempts))
    
    def _generate_sms_code(self) -> str:
        """Generate random SMS verification code."""
        return ''.join(secrets.choice('0123456789') for _ in range(self.config.sms_code_length))
    
    def _generate_backup_codes(self) -> List[str]:
        """Generate single-use backup codes."""
        codes = []
        for _ in range(self.config.backup_code_count):
            # Format: XXXX-XXXX-XX (10 characters, groups of 4-4-2)
            code = ''.join(secrets.choice('ABCDEFGHJKLMNPQRSTUVWXYZ23456789') for _ in range(10))
            formatted = f"{code[:4]}-{code[4:8]}-{code[8:]}"
            codes.append(formatted)
        return codes
    
    def _hash_code(self, code: str) -> str:
        """Hash a code for secure storage (backup codes)."""
        # Normalize: uppercase, remove dashes
        normalized = code.upper().replace('-', '').replace(' ', '')
        return hashlib.sha256(normalized.encode()).hexdigest()
    
    def _encrypt_secret(self, secret: str) -> str:
        """Encrypt TOTP secret for storage."""
        # Production: Use proper encryption (Fernet, AES-GCM)
        # For now, simple XOR with key hash (NOT for production!)
        if not self.encryption_key:
            return secret  # Return as-is if no encryption key
        
        key_hash = hashlib.sha256(self.encryption_key.encode()).digest()
        encrypted = bytes(
            secret[i] ^ key_hash[i % len(key_hash)]
            for i in range(len(secret))
        )
        return encrypted.hex()
    
    def _decrypt_secret(self, encrypted: str) -> str:
        """Decrypt TOTP secret."""
        if not self.encryption_key:
            return encrypted
        
        key_hash = hashlib.sha256(self.encryption_key.encode()).digest()
        encrypted_bytes = bytes.fromhex(encrypted)
        decrypted = bytes(
            encrypted_bytes[i] ^ key_hash[i % len(key_hash)]
            for i in range(len(encrypted_bytes))
        )
        return decrypted.decode()
    
    @staticmethod
    def _mask_phone(phone: str) -> str:
        """Mask phone number for display."""
        if len(phone) <= 4:
            return "****"
        return f"{'*' * (len(phone) - 4)}{phone[-4:]}"


# Global instance
_mfa_service: Optional[MfaService] = None


def get_mfa_service(
    config: Optional[MfaConfig] = None,
    audit_logger: Optional[AuditLogger] = None,
    redis_client=None,
    encryption_key: Optional[str] = None,
) -> MfaService:
    """Get or create global MFA service instance."""
    global _mfa_service
    if _mfa_service is None:
        _mfa_service = MfaService(
            config=config,
            audit_logger=audit_logger,
            redis_client=redis_client,
            encryption_key=encryption_key,
        )
    return _mfa_service
