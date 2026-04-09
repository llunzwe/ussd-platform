"""PostgreSQL extended security repositories.

Implements extended security tables:
- hsm.master_keys, hsm.data_encryption_keys
- vault_integration.config, vault_integration.secret_leases
- cert_mgmt.certificates, cert_mgmt.cert_usage_log
- tls_config.cipher_suites, tls_config.settings
"""

import json
import logging
from datetime import datetime, timezone
from decimal import Decimal
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

import asyncpg

from ussd_ledger.domain.ports.repositories import PaginatedResult, Pagination

logger = logging.getLogger(__name__)


class PostgresqlHsmMasterKeyRepository:
    """Repository for hsm.master_keys - HSM key management."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "hsm"
    
    async def create_key(
        self,
        key_label: str,
        key_algorithm: str,  # AES-256, RSA-2048, RSA-4096, EC-P256
        key_purpose: str,  # encryption, signing, wrapping
        key_handle: str,
        hsm_slot: int,
        created_by: UUID,
        allowed_operations: List[str] = None,
    ) -> UUID:
        """Create HSM master key reference."""
        key_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.master_keys (
                    key_id, key_label, key_algorithm, key_purpose, key_handle,
                    hsm_slot, created_by, allowed_operations, status, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'active', NOW())
                ON CONFLICT (key_label) DO UPDATE
                SET key_handle = EXCLUDED.key_handle,
                    status = EXCLUDED.status,
                    updated_at = NOW()
                """,
                key_id, key_label, key_algorithm, key_purpose, key_handle,
                hsm_slot, created_by, allowed_operations or ["encrypt", "decrypt"],
            )
        
        logger.info(f"HSM master key created: {key_label}")
        return key_id
    
    async def get_key(self, key_id: UUID) -> Optional[Dict[str, Any]]:
        """Get HSM key."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.master_keys WHERE key_id = $1",
                key_id,
            )
            return dict(row) if row else None
    
    async def get_key_by_label(self, key_label: str) -> Optional[Dict[str, Any]]:
        """Get HSM key by label."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.master_keys
                WHERE key_label = $1
                AND status = 'active'
                ORDER BY created_at DESC
                LIMIT 1
                """,
                key_label,
            )
            return dict(row) if row else None
    
    async def rotate_key(
        self,
        key_id: UUID,
        new_key_handle: str,
        rotated_by: UUID,
    ) -> bool:
        """Mark key as rotated."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.master_keys
                SET status = 'rotated', rotated_to = $2,
                    rotated_by = $3, rotated_at = NOW(), updated_at = NOW()
                WHERE key_id = $1
                """,
                key_id, new_key_handle, rotated_by,
            )
            return "UPDATE 1" in result
    
    async def revoke_key(
        self,
        key_id: UUID,
        revoked_by: UUID,
        revocation_reason: str,
    ) -> bool:
        """Revoke HSM key."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.master_keys
                SET status = 'revoked', revoked_by = $2,
                    revocation_reason = $3, revoked_at = NOW(), updated_at = NOW()
                WHERE key_id = $1
                """,
                key_id, revoked_by, revocation_reason,
            )
            logger.critical(f"HSM key revoked: {key_id} - {revocation_reason}")
            return "UPDATE 1" in result
    
    async def record_key_usage(
        self,
        key_id: UUID,
        operation: str,  # encrypt, decrypt, sign, verify, wrap, unwrap
        success: bool,
        error_message: Optional[str] = None,
    ) -> UUID:
        """Record HSM key usage."""
        usage_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.key_usage_audit (
                    usage_id, key_id, operation, success, error_message, used_at
                ) VALUES ($1, $2, $3, $4, $5, NOW())
                """,
                usage_id, key_id, operation, success, error_message,
            )
            
            # Update key usage count
            await conn.execute(
                f"""
                UPDATE {self.schema}.master_keys
                SET usage_count = usage_count + 1,
                    last_used_at = NOW()
                WHERE key_id = $1
                """,
                key_id,
            )
        
        return usage_id
    
    async def get_active_keys(self) -> List[Dict[str, Any]]:
        """Get active HSM keys."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT mk.*, u.full_name as creator_name
                FROM {self.schema}.master_keys mk
                JOIN {self.schema}.users u ON mk.created_by = u.user_id
                WHERE mk.status = 'active'
                ORDER BY mk.key_purpose, mk.key_label
                """
            )
            return [dict(row) for row in rows]


class PostgresqlDataEncryptionKeyRepository:
    """Repository for hsm.data_encryption_keys - DEK management."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "hsm"
    
    async def create_dek(
        self,
        master_key_id: UUID,
        encrypted_key_data: str,
        key_version: int,
        entity_type: str,  # account, transaction, customer
        entity_id: Optional[UUID] = None,
    ) -> UUID:
        """Create data encryption key."""
        dek_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.data_encryption_keys (
                    dek_id, master_key_id, encrypted_key_data, key_version,
                    entity_type, entity_id, status, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, 'active', NOW())
                """,
                dek_id, master_key_id, encrypted_key_data, key_version,
                entity_type, entity_id,
            )
        
        return dek_id
    
    async def get_dek_for_entity(
        self,
        entity_type: str,
        entity_id: UUID,
    ) -> Optional[Dict[str, Any]]:
        """Get DEK for entity."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT dek.*, mk.key_handle as master_key_handle
                FROM {self.schema}.data_encryption_keys dek
                JOIN {self.schema}.master_keys mk ON dek.master_key_id = mk.key_id
                WHERE dek.entity_type = $1
                AND dek.entity_id = $2
                AND dek.status = 'active'
                ORDER BY dek.key_version DESC
                LIMIT 1
                """,
                entity_type, entity_id,
            )
            return dict(row) if row else None
    
    async def rotate_dek(
        self,
        dek_id: UUID,
        new_encrypted_key_data: str,
        new_version: int,
    ) -> bool:
        """Rotate DEK."""
        async with self.pool.acquire() as conn:
            # Mark old version as rotated
            await conn.execute(
                f"""
                UPDATE {self.schema}.data_encryption_keys
                SET status = 'rotated', rotated_at = NOW()
                WHERE dek_id = $1
                """,
                dek_id,
            )
            return True


class PostgresqlVaultConfigRepository:
    """Repository for vault_integration.config - HashiCorp Vault."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "vault_integration"
    
    async def configure_vault(
        self,
        vault_url: str,
        mount_path: str,
        auth_method: str,  # token, kubernetes, approle
        role_name: Optional[str] = None,
        namespace: Optional[str] = None,
        is_active: bool = True,
    ) -> UUID:
        """Configure Vault integration."""
        config_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.config (
                    config_id, vault_url, mount_path, auth_method,
                    role_name, namespace, is_active, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
                ON CONFLICT (vault_url, mount_path) DO UPDATE
                SET auth_method = EXCLUDED.auth_method,
                    role_name = EXCLUDED.role_name,
                    updated_at = NOW()
                """,
                config_id, vault_url, mount_path, auth_method,
                role_name, namespace, is_active,
            )
        
        return config_id
    
    async def get_config(self, config_id: UUID) -> Optional[Dict[str, Any]]:
        """Get Vault config."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.config WHERE config_id = $1",
                config_id,
            )
            return dict(row) if row else None


class PostgresqlSecretLeaseRepository:
    """Repository for vault_integration.secret_leases - Dynamic secrets."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "vault_integration"
    
    async def create_lease(
        self,
        config_id: UUID,
        secret_path: str,
        lease_id: str,
        lease_duration: int,
        renewable: bool = True,
        created_by: Optional[UUID] = None,
    ) -> UUID:
        """Create secret lease record."""
        lease_record_id = uuid4()
        expires_at = datetime.now(timezone.utc) + __import__('datetime').timedelta(
            seconds=lease_duration
        )
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.secret_leases (
                    lease_record_id, config_id, secret_path, lease_id,
                    lease_duration, renewable, expires_at, created_by, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())
                """,
                lease_record_id, config_id, secret_path, lease_id,
                lease_duration, renewable, expires_at, created_by,
            )
        
        return lease_record_id
    
    async def renew_lease(
        self,
        lease_record_id: UUID,
        new_duration: int,
    ) -> bool:
        """Renew secret lease."""
        new_expires_at = datetime.now(timezone.utc) + __import__('datetime').timedelta(
            seconds=new_duration
        )
        
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.secret_leases
                SET lease_duration = $2, expires_at = $3,
                    renewal_count = renewal_count + 1, updated_at = NOW()
                WHERE lease_record_id = $1
                AND status = 'active'
                AND renewable = true
                """,
                lease_record_id, new_duration, new_expires_at,
            )
            return "UPDATE 1" in result
    
    async def revoke_lease(self, lease_record_id: UUID) -> bool:
        """Revoke secret lease."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.secret_leases
                SET status = 'revoked', revoked_at = NOW(), updated_at = NOW()
                WHERE lease_record_id = $1
                """,
                lease_record_id,
            )
            return "UPDATE 1" in result
    
    async def get_expiring_leases(
        self,
        minutes: int = 60,
    ) -> List[Dict[str, Any]]:
        """Get leases expiring soon."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.secret_leases
                WHERE status = 'active'
                AND expires_at <= NOW() + ($1 * INTERVAL '1 minute')
                AND renewable = true
                ORDER BY expires_at ASC
                """,
                minutes,
            )
            return [dict(row) for row in rows]


class PostgresqlCertificateRepository:
    """Repository for cert_mgmt.certificates - TLS certificates."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "cert_mgmt"
    
    async def import_certificate(
        self,
        certificate_name: str,
        certificate_pem: str,
        private_key_encrypted: str,
        issuer: str,
        subject: str,
        serial_number: str,
        valid_from: datetime,
        valid_until: datetime,
        key_algorithm: str,
        key_size: int,
        thumbprint: str,
    ) -> UUID:
        """Import certificate."""
        cert_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.certificates (
                    cert_id, certificate_name, certificate_pem, private_key_encrypted,
                    issuer, subject, serial_number, valid_from, valid_until,
                    key_algorithm, key_size, thumbprint, status, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, 'active', NOW())
                ON CONFLICT (thumbprint) DO UPDATE
                SET certificate_name = EXCLUDED.certificate_name,
                    status = EXCLUDED.status,
                    updated_at = NOW()
                """,
                cert_id, certificate_name, certificate_pem, private_key_encrypted,
                issuer, subject, serial_number, valid_from, valid_until,
                key_algorithm, key_size, thumbprint,
            )
        
        return cert_id
    
    async def get_certificate(self, cert_id: UUID) -> Optional[Dict[str, Any]]:
        """Get certificate."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.certificates WHERE cert_id = $1",
                cert_id,
            )
            return dict(row) if row else None
    
    async def get_certificate_by_name(
        self,
        certificate_name: str,
    ) -> Optional[Dict[str, Any]]:
        """Get certificate by name."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.certificates
                WHERE certificate_name = $1
                AND status = 'active'
                ORDER BY created_at DESC
                LIMIT 1
                """,
                certificate_name,
            )
            return dict(row) if row else None
    
    async def revoke_certificate(
        self,
        cert_id: UUID,
        revoked_by: UUID,
        revocation_reason: str,
    ) -> bool:
        """Revoke certificate."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.certificates
                SET status = 'revoked', revoked_by = $2,
                    revocation_reason = $3, revoked_at = NOW(), updated_at = NOW()
                WHERE cert_id = $1
                """,
                cert_id, revoked_by, revocation_reason,
            )
            logger.critical(f"Certificate revoked: {cert_id}")
            return "UPDATE 1" in result
    
    async def get_expiring_certificates(
        self,
        days: int = 30,
    ) -> List[Dict[str, Any]]:
        """Get certificates expiring soon."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.certificates
                WHERE status = 'active'
                AND valid_until <= NOW() + ($1 * INTERVAL '1 day')
                AND valid_until > NOW()
                ORDER BY valid_until ASC
                """,
                days,
            )
            return [dict(row) for row in rows]
    
    async def record_usage(
        self,
        cert_id: UUID,
        usage_type: str,  # tls, signing, verification
        service_name: str,
        success: bool,
        error_message: Optional[str] = None,
    ) -> UUID:
        """Record certificate usage."""
        usage_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.cert_usage_log (
                    usage_id, cert_id, usage_type, service_name, success,
                    error_message, used_at
                ) VALUES ($1, $2, $3, $4, $5, $6, NOW())
                """,
                usage_id, cert_id, usage_type, service_name, success, error_message,
            )
        
        return usage_id


class PostgresqlTlsConfigRepository:
    """Repository for tls_config.settings - TLS configuration."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "tls_config"
    
    async def configure_tls(
        self,
        config_name: str,
        min_tls_version: str = "1.2",  # 1.0, 1.1, 1.2, 1.3
        max_tls_version: str = "1.3",
        cipher_suites: List[str] = None,
        prefer_server_ciphers: bool = True,
        client_cert_required: bool = False,
        cert_id: Optional[UUID] = None,
        is_active: bool = True,
    ) -> UUID:
        """Configure TLS settings."""
        config_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.settings (
                    config_id, config_name, min_tls_version, max_tls_version,
                    cipher_suites, prefer_server_ciphers, client_cert_required,
                    cert_id, is_active, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NOW())
                ON CONFLICT (config_name) DO UPDATE
                SET min_tls_version = EXCLUDED.min_tls_version,
                    max_tls_version = EXCLUDED.max_tls_version,
                    cipher_suites = EXCLUDED.cipher_suites,
                    updated_at = NOW()
                """,
                config_id, config_name, min_tls_version, max_tls_version,
                cipher_suites or ["TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"],
                prefer_server_ciphers, client_cert_required, cert_id, is_active,
            )
        
        return config_id
    
    async def get_config(self, config_name: str) -> Optional[Dict[str, Any]]:
        """Get TLS config."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT s.*, c.certificate_name, c.thumbprint
                FROM {self.schema}.settings s
                LEFT JOIN cert_mgmt.certificates c ON s.cert_id = c.cert_id
                WHERE s.config_name = $1
                AND s.is_active = true
                """,
                config_name,
            )
            return dict(row) if row else None
    
    async def validate_cipher_suite(
        self,
        cipher_suite: str,
    ) -> bool:
        """Validate cipher suite is allowed."""
        # List of secure cipher suites
        allowed_ciphers = [
            "TLS_AES_256_GCM_SHA384",
            "TLS_CHACHA20_POLY1305_SHA256",
            "TLS_AES_128_GCM_SHA256",
            "ECDHE-RSA-AES256-GCM-SHA384",
            "ECDHE-RSA-AES128-GCM-SHA256",
        ]
        return cipher_suite in allowed_ciphers


class PostgresqlSoxExtendedRepository:
    """Repository for SOX extended compliance tables."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "sox"
    
    async def create_access_certification(
        self,
        certification_name: str,
        certification_period: str,  # YYYY-Q1, YYYY-Q2, etc.
        reviewer_id: UUID,
        user_id: UUID,
        current_roles: List[str],
        due_date: datetime,
    ) -> UUID:
        """Create access certification review."""
        cert_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.access_certifications (
                    cert_id, certification_name, certification_period, reviewer_id,
                    user_id, current_roles, due_date, status, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, 'pending', NOW())
                """,
                cert_id, certification_name, certification_period, reviewer_id,
                user_id, current_roles, due_date,
            )
        
        return cert_id
    
    async def complete_certification(
        self,
        cert_id: UUID,
        decision: str,  # certify, revoke, modify
        comments: Optional[str] = None,
    ) -> bool:
        """Complete access certification."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.access_certifications
                SET decision = $2, comments = $3, status = 'completed',
                    completed_at = NOW(), updated_at = NOW()
                WHERE cert_id = $1
                """,
                cert_id, decision, comments,
            )
            return "UPDATE 1" in result
    
    async def create_sod_rule(
        self,
        rule_name: str,
        conflicting_role_1: str,
        conflicting_role_2: str,
        severity: str = "high",  # low, medium, high
        description: Optional[str] = None,
    ) -> UUID:
        """Create Segregation of Duties rule."""
        rule_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.sod_rules (
                    rule_id, rule_name, conflicting_role_1, conflicting_role_2,
                    severity, description, is_active, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, true, NOW())
                ON CONFLICT (conflicting_role_1, conflicting_role_2) DO UPDATE
                SET rule_name = EXCLUDED.rule_name,
                    severity = EXCLUDED.severity,
                    updated_at = NOW()
                """,
                rule_id, rule_name, conflicting_role_1, conflicting_role_2,
                severity, description,
            )
        
        return rule_id
    
    async def check_sod_violation(
        self,
        user_id: UUID,
        role_1: str,
        role_2: str,
    ) -> Optional[Dict[str, Any]]:
        """Check if role assignment violates SOD."""
        async with self.pool.acquire() as conn:
            return await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.sod_rules
                WHERE (
                    (conflicting_role_1 = $2 AND conflicting_role_2 = $3)
                    OR (conflicting_role_1 = $3 AND conflicting_role_2 = $2)
                )
                AND is_active = true
                """,
                user_id, role_1, role_2,
            )
    
    async def record_sod_violation(
        self,
        user_id: UUID,
        rule_id: UUID,
        assigned_roles: List[str],
        detected_by: UUID,
    ) -> UUID:
        """Record SOD violation."""
        violation_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.sod_violations (
                    violation_id, user_id, rule_id, assigned_roles,
                    detected_by, status, created_at
                ) VALUES ($1, $2, $3, $4, $5, 'open', NOW())
                """,
                violation_id, user_id, rule_id, assigned_roles, detected_by,
            )
        
        logger.error(f"SOD violation detected for user {user_id}")
        return violation_id


__all__ = [
    "PostgresqlHsmMasterKeyRepository",
    "PostgresqlDataEncryptionKeyRepository",
    "PostgresqlVaultConfigRepository",
    "PostgresqlSecretLeaseRepository",
    "PostgresqlCertificateRepository",
    "PostgresqlTlsConfigRepository",
    "PostgresqlSoxExtendedRepository",
]
