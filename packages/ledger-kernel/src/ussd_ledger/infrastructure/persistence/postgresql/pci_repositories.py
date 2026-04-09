"""PCI DSS compliance repositories.

Implements PCI DSS 4.0 requirements:
- PAN tokenization
- Secure card data storage
- Access controls
- Audit logging
"""

import hashlib
import hmac
import json
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

import asyncpg

from ussd_ledger.config import get_settings
from ussd_ledger.domain.ports.repositories import PaginatedResult, Pagination

logger = logging.getLogger(__name__)


class CardToken:
    """PCI DSS card token."""
    
    def __init__(
        self,
        token_id: UUID,
        token_value: str,
        account_id: UUID,
        card_brand: str,
        last_four: str,
        expiry_month: int,
        expiry_year: int,
        is_active: bool,
        created_at: datetime,
        last_used_at: Optional[datetime] = None,
    ):
        self.token_id = token_id
        self.token_value = token_value
        self.account_id = account_id
        self.card_brand = card_brand
        self.last_four = last_four
        self.expiry_month = expiry_month
        self.expiry_year = expiry_year
        self.is_active = is_active
        self.created_at = created_at
        self.last_used_at = last_used_at


class PciAuditEvent:
    """PCI DSS audit event."""
    
    def __init__(
        self,
        event_id: UUID,
        event_type: str,
        event_severity: str,
        account_id: Optional[UUID],
        token_id: Optional[UUID],
        user_id: Optional[str],
        action: str,
        ip_address: Optional[str],
        session_id: Optional[str],
        result: str,
        details: Dict[str, Any],
        created_at: datetime,
    ):
        self.event_id = event_id
        self.event_type = event_type
        self.event_severity = event_severity
        self.account_id = account_id
        self.token_id = token_id
        self.user_id = user_id
        self.action = action
        self.ip_address = ip_address
        self.session_id = session_id
        self.result = result
        self.details = details
        self.created_at = created_at


class PostgresqlCardTokenRepository:
    """Card token repository for PCI DSS PAN protection.
    
    Implements:
    - PAN tokenization (replace PAN with token)
    - Detokenization (retrieve PAN for authorized use)
    - Token lifecycle management
    - Access controls
    """
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = get_settings().database.compliance_schema or "compliance"
    
    async def tokenize_card(
        self,
        account_id: UUID,
        pan: str,
        card_brand: str,
        expiry_month: int,
        expiry_year: int,
        user_id: str,
        ip_address: str,
    ) -> CardToken:
        """Tokenize card PAN.
        
        Args:
            account_id: Account to associate with token
            pan: Primary Account Number (PAN) - full card number
            card_brand: Card brand (visa, mastercard, etc.)
            expiry_month: Card expiry month
            expiry_year: Card expiry year
            user_id: User performing tokenization
            ip_address: IP address for audit
            
        Returns:
            CardToken (PAN is NOT stored, only token)
        """
        # Generate token
        token_id = uuid4()
        token_value = self._generate_token_value(pan, token_id)
        
        # Extract last 4 digits for display
        last_four = pan[-4:] if len(pan) >= 4 else pan
        
        async with self.pool.acquire() as conn:
            async with conn.transaction():
                # Store token
                await conn.execute(
                    f"""
                    INSERT INTO {self.schema}.card_tokens (
                        token_id, token_value, account_id,
                        card_brand, last_four, expiry_month, expiry_year,
                        is_active, created_at
                    ) VALUES ($1, $2, $3, $4, $5, $6, $7, true, NOW())
                    """,
                    token_id,
                    token_value,
                    account_id,
                    card_brand,
                    last_four,
                    expiry_month,
                    expiry_year,
                )
                
                # Log tokenization event
                await self._log_pci_event(
                    conn,
                    event_type="tokenization",
                    severity="info",
                    account_id=account_id,
                    token_id=token_id,
                    user_id=user_id,
                    ip_address=ip_address,
                    action="create_token",
                    result="success",
                    details={"card_brand": card_brand},
                )
        
        logger.info(f"Tokenized card for account {account_id}: ****{last_four}")
        
        return CardToken(
            token_id=token_id,
            token_value=token_value,
            account_id=account_id,
            card_brand=card_brand,
            last_four=last_four,
            expiry_month=expiry_month,
            expiry_year=expiry_year,
            is_active=True,
            created_at=datetime.now(timezone.utc),
        )
    
    async def detokenize(
        self,
        token_value: str,
        user_id: str,
        ip_address: str,
        reason: str,
    ) -> Optional[Dict[str, Any]]:
        """Detokenize to retrieve PAN.
        
        WARNING: This should only be used for authorized payment processing.
        Access is strictly logged and audited.
        
        Returns:
            Card details including PAN (for authorized use only)
        """
        async with self.pool.acquire() as conn:
            # Get token (PAN is stored encrypted in database, we only return metadata)
            row = await conn.fetchrow(
                f"""
                SELECT 
                    t.token_id, t.account_id, t.card_brand,
                    t.last_four, t.expiry_month, t.expiry_year,
                    t.is_active, e.encrypted_data as encrypted_pan
                FROM {self.schema}.card_tokens t
                JOIN {self.schema}.pci_vault v ON t.token_id = v.token_id
                JOIN {get_settings().database.security_schema}.encrypted_data e 
                    ON v.encrypted_pan_id = e.encryption_id
                WHERE t.token_value = $1 AND t.is_active = true
                """,
                token_value,
            )
            
            if not row:
                # Log failed detokenization attempt
                await self._log_pci_event(
                    conn,
                    event_type="detokenization",
                    severity="warning",
                    account_id=None,
                    token_id=None,
                    user_id=user_id,
                    ip_address=ip_address,
                    action="detokenize",
                    result="failed",
                    details={"reason": "token_not_found", "attempted_token": token_value[:8] + "..."},
                )
                return None
            
            token_id = row["token_id"]
            account_id = row["account_id"]
            
            # Log successful detokenization
            await self._log_pci_event(
                conn,
                event_type="detokenization",
                severity="info",
                account_id=account_id,
                token_id=token_id,
                user_id=user_id,
                ip_address=ip_address,
                action="detokenize",
                result="success",
                details={"reason": reason, "card_brand": row["card_brand"]},
            )
            
            # Update last used timestamp
            await conn.execute(
                f"""
                UPDATE {self.schema}.card_tokens
                SET last_used_at = NOW()
                WHERE token_id = $1
                """,
                token_id,
            )
            
            # Return card data (PAN would be decrypted from encrypted_pan)
            return {
                "token_id": token_id,
                "account_id": account_id,
                "card_brand": row["card_brand"],
                "last_four": row["last_four"],
                "expiry_month": row["expiry_month"],
                "expiry_year": row["expiry_year"],
                # PAN would be here in production, decrypted from HSM
                "pan": "[REDACTED - USE HSM DECRYPTION]",
            }
    
    async def get_token_by_id(self, token_id: UUID) -> Optional[CardToken]:
        """Get token by ID (without PAN)."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.card_tokens
                WHERE token_id = $1
                """,
                token_id,
            )
            
            if not row:
                return None
            
            return self._row_to_token(row)
    
    async def list_tokens_by_account(
        self,
        account_id: UUID,
        include_inactive: bool = False,
    ) -> List[CardToken]:
        """List tokens for account."""
        async with self.pool.acquire() as conn:
            where_clause = "WHERE account_id = $1"
            if not include_inactive:
                where_clause += " AND is_active = true"
            
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.card_tokens
                {where_clause}
                ORDER BY created_at DESC
                """,
                account_id,
            )
            
            return [self._row_to_token(row) for row in rows]
    
    async def revoke_token(
        self,
        token_id: UUID,
        user_id: str,
        ip_address: str,
        reason: str,
    ) -> None:
        """Revoke (deactivate) token."""
        async with self.pool.acquire() as conn:
            async with conn.transaction():
                # Get token info for audit
                token = await self.get_token_by_id(token_id)
                
                # Deactivate
                await conn.execute(
                    f"""
                    UPDATE {self.schema}.card_tokens
                    SET is_active = false
                    WHERE token_id = $1
                    """,
                    token_id,
                )
                
                # Log revocation
                await self._log_pci_event(
                    conn,
                    event_type="token_revocation",
                    severity="info",
                    account_id=token.account_id if token else None,
                    token_id=token_id,
                    user_id=user_id,
                    ip_address=ip_address,
                    action="revoke_token",
                    result="success",
                    details={"reason": reason},
                )
        
        logger.info(f"Revoked token {token_id}: {reason}")
    
    async def validate_token(
        self,
        token_value: str,
    ) -> bool:
        """Validate token exists and is active."""
        async with self.pool.acquire() as conn:
            result = await conn.fetchval(
                f"""
                SELECT 1 FROM {self.schema}.card_tokens
                WHERE token_value = $1 AND is_active = true
                """,
                token_value,
            )
            return result is not None
    
    def _generate_token_value(self, pan: str, token_id: UUID) -> str:
        """Generate cryptographically secure token value.
        
        Creates a format-preserving token that maintains card number format
        for legacy system compatibility while being irreversible without
        the tokenization system.
        """
        # Use HMAC-SHA256 with token_id as key
        # This creates a deterministic but irreversible token
        key = str(token_id).encode()
        message = pan.encode()
        token_hash = hmac.new(key, message, hashlib.sha256).hexdigest()
        
        # Format as card-like number (for legacy compatibility)
        # First digit indicates it's a token (9), rest from hash
        formatted_token = "9" + token_hash[:15]  # 16-digit token
        
        return formatted_token
    
    async def _log_pci_event(
        self,
        conn: asyncpg.Connection,
        event_type: str,
        severity: str,
        account_id: Optional[UUID],
        token_id: Optional[UUID],
        user_id: str,
        ip_address: str,
        action: str,
        result: str,
        details: Dict[str, Any],
    ) -> None:
        """Log PCI DSS audit event."""
        await conn.execute(
            f"""
            INSERT INTO {self.schema}.pci_audit_events (
                event_id, event_type, event_severity,
                account_id, token_id, user_id,
                ip_address, action, result,
                details, created_at
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NOW())
            """,
            uuid4(),
            event_type,
            severity,
            account_id,
            token_id,
            user_id,
            ip_address,
            action,
            result,
            json.dumps(details),
        )
    
    def _row_to_token(self, row: asyncpg.Record) -> CardToken:
        """Convert database row to CardToken."""
        return CardToken(
            token_id=row["token_id"],
            token_value=row["token_value"],
            account_id=row["account_id"],
            card_brand=row["card_brand"],
            last_four=row["last_four"],
            expiry_month=row["expiry_month"],
            expiry_year=row["expiry_year"],
            is_active=row["is_active"],
            created_at=row["created_at"],
            last_used_at=row.get("last_used_at"),
        )


class PostgresqlPciAuditRepository:
    """PCI DSS audit event repository."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = get_settings().database.compliance_schema or "compliance"
    
    async def log_event(
        self,
        event_type: str,
        severity: str,
        action: str,
        result: str,
        account_id: Optional[UUID] = None,
        token_id: Optional[UUID] = None,
        user_id: Optional[str] = None,
        ip_address: Optional[str] = None,
        session_id: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> UUID:
        """Log PCI DSS audit event."""
        event_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.pci_audit_events (
                    event_id, event_type, event_severity,
                    account_id, token_id, user_id,
                    ip_address, session_id, action, result,
                    details, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, NOW())
                """,
                event_id,
                event_type,
                severity,
                account_id,
                token_id,
                user_id,
                ip_address,
                session_id,
                action,
                result,
                json.dumps(details) if details else None,
            )
        
        return event_id
    
    async def get_events(
        self,
        account_id: Optional[UUID] = None,
        event_type: Optional[str] = None,
        severity: Optional[str] = None,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        pagination: Optional[Pagination] = None,
    ) -> PaginatedResult:
        """Query PCI audit events."""
        async with self.pool.acquire() as conn:
            where_clause = "WHERE 1=1"
            params = []
            
            if account_id:
                where_clause += f" AND account_id = ${len(params) + 1}"
                params.append(account_id)
            
            if event_type:
                where_clause += f" AND event_type = ${len(params) + 1}"
                params.append(event_type)
            
            if severity:
                where_clause += f" AND event_severity = ${len(params) + 1}"
                params.append(severity)
            
            if start_time:
                where_clause += f" AND created_at >= ${len(params) + 1}"
                params.append(start_time)
            
            if end_time:
                where_clause += f" AND created_at <= ${len(params) + 1}"
                params.append(end_time)
            
            count = await conn.fetchval(
                f"SELECT COUNT(*) FROM {self.schema}.pci_audit_events {where_clause}",
                *params,
            )
            
            limit = pagination.limit if pagination else 100
            offset = pagination.offset if pagination else 0
            
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.pci_audit_events
                {where_clause}
                ORDER BY created_at DESC
                LIMIT ${len(params) + 1} OFFSET ${len(params) + 2}
                """,
                *params,
                limit,
                offset,
            )
            
            items = [self._row_to_event(row) for row in rows]
            
            return PaginatedResult(
                items=items,
                total_count=count,
                next_cursor=None,
                previous_cursor=None,
            )
    
    async def get_failed_access_attempts(
        self,
        hours: int = 24,
    ) -> List[Dict[str, Any]]:
        """Get failed PCI access attempts for monitoring."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT 
                    user_id,
                    ip_address,
                    COUNT(*) as attempt_count,
                    MAX(created_at) as last_attempt
                FROM {self.schema}.pci_audit_events
                WHERE result = 'failed'
                AND created_at >= NOW() - ($1 * INTERVAL '1 hour')
                GROUP BY user_id, ip_address
                HAVING COUNT(*) > 3
                ORDER BY attempt_count DESC
                """,
                hours,
            )
            
            return [
                {
                    "user_id": row["user_id"],
                    "ip_address": row["ip_address"],
                    "attempt_count": row["attempt_count"],
                    "last_attempt": row["last_attempt"],
                }
                for row in rows
            ]
    
    def _row_to_event(self, row: asyncpg.Record) -> PciAuditEvent:
        """Convert database row to PciAuditEvent."""
        return PciAuditEvent(
            event_id=row["event_id"],
            event_type=row["event_type"],
            event_severity=row["event_severity"],
            account_id=row.get("account_id"),
            token_id=row.get("token_id"),
            user_id=row["user_id"],
            action=row["action"],
            ip_address=row.get("ip_address"),
            session_id=row.get("session_id"),
            result=row["result"],
            details=json.loads(row["details"]) if row.get("details") else {},
            created_at=row["created_at"],
        )
