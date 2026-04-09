"""PostgreSQL USSD repository implementations - aligned with immutable ledger schema.

This module implements repositories for:
- ussd.ussd_sessions - Main session storage
- ussd.session_data - Key-value session storage
- ussd.session_history - Interaction audit trail
- ussd.session_events - Security events
- ussd.device_fingerprints - Device tracking

All repositories support:
- Row Level Security (RLS) via application_id
- MSISDN encryption/decryption
- Hash chain integrity
- Audit logging
"""

import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from uuid import UUID

import asyncpg

from ussd_ledger.config import get_settings
from ussd_ledger.domain.services.encryption import EncryptionService, HashService
from ussd_ledger.domain.ussd.device_fingerprint import (
    DeviceFingerprint,
    SessionEvent,
    SessionHistoryEntry,
    VelocityMetrics,
)
from ussd_ledger.domain.ussd.enums import EventSeverity, EventType, InteractionType, SessionStatus
from ussd_ledger.domain.ussd.session import SessionContext, UssdSession


class PostgresqlUssdSessionRepository:
    """
    PostgreSQL implementation of UssdSessionRepository.
    
    Aligned with ussd.ussd_sessions table schema including:
    - PII encryption (MSISDN)
    - Multi-layer timeouts
    - Device fingerprinting
    - Hash chain integrity
    """
    
    def __init__(
        self,
        pool: asyncpg.Pool,
        encryption_service: EncryptionService,
    ):
        self.pool = pool
        self.schema = get_settings().database.ussd_schema
        self._encryption = encryption_service
        self._hash = HashService()
    
    async def get_by_id(
        self,
        session_id: UUID,
        application_id: Optional[UUID] = None,
    ) -> Optional[UssdSession]:
        """
        Get session by ID with optional RLS enforcement.
        
        Args:
            session_id: Session UUID
            application_id: For RLS filtering (optional)
        """
        async with self.pool.acquire() as conn:
            # Set RLS context if provided
            if application_id:
                # Use string formatting for SET command (doesn't support placeholders)
                await conn.execute(
                    f"SET LOCAL app.current_application_id = '{str(application_id)}'"
                )
            
            row = await conn.fetchrow(
                f"""
                SELECT 
                    session_id, session_code, msisdn, msisdn_hash, msisdn_encrypted,
                    account_id, application_id, current_role_id,
                    status, menu_state, is_finalized, is_completed, completion_status,
                    context_data, input_history,
                    pending_transaction_id, completed_transaction_ids,
                    started_at, last_activity_at,
                    network_timeout_at, application_timeout_at, absolute_timeout_at,
                    finalized_at, completed_at, ended_at,
                    device_fingerprint, device_fingerprint_id, source_ip,
                    imsi_hash, imei_hash, sim_serial_hash, sim_first_seen_at,
                    fraud_score, velocity_flags, is_suspicious, suspicion_reason,
                    session_hash, previous_session_hash, termination_reason,
                    created_at, updated_at, created_by
                FROM {self.schema}.ussd_sessions
                WHERE session_id = $1
                """,
                session_id,
            )
            
            return self._row_to_entity(row) if row else None
    
    async def get_by_code(
        self,
        session_code: str,
        application_id: Optional[UUID] = None,
    ) -> Optional[UssdSession]:
        """Get session by session code."""
        async with self.pool.acquire() as conn:
            if application_id:
                await conn.execute(
                    f"SET LOCAL app.current_application_id = '{str(application_id)}'"
                )
            
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.ussd_sessions
                WHERE session_code = $1
                """,
                session_code,
            )
            
            return self._row_to_entity(row) if row else None
    
    async def get_active_by_msisdn_hash(
        self,
        msisdn_hash: str,
        application_id: UUID,
    ) -> Optional[UssdSession]:
        """
        Get active session by MSISDN hash (without decrypting).
        
        Uses the database function ussd.get_active_session_by_msisdn().
        """
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.get_active_session_by_msisdn($1)",
                msisdn_hash,
            )
            
            if row:
                # Fetch full session data
                return await self.get_by_id(row["session_id"], application_id)
            
            return None
    
    async def get_last_by_msisdn_hash(
        self,
        msisdn_hash: str,
    ) -> Optional[UssdSession]:
        """Get last session by MSISDN hash (for hash chain)."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.ussd_sessions
                WHERE msisdn_hash = $1
                ORDER BY created_at DESC
                LIMIT 1
                """,
                msisdn_hash,
            )
            return self._row_to_entity(row) if row else None
    
    async def save(
        self,
        session: UssdSession,
        application_id: Optional[UUID] = None,
    ) -> None:
        """
        Save session (insert or update).
        
        Handles:
        - MSISDN encryption
        - Hash generation
        - RLS context
        """
        async with self.pool.acquire() as conn:
            async with conn.transaction():
                # Set RLS context
                if application_id or session.application_id:
                    await conn.execute(
                        f"SET LOCAL app.current_application_id = '{str(application_id or session.application_id)}'"
                    )
                
                # Check if exists
                exists = await conn.fetchval(
                    f"SELECT 1 FROM {self.schema}.ussd_sessions WHERE session_id = $1",
                    session.session_id,
                )
                
                if exists:
                    await self._update(conn, session)
                else:
                    await self._insert(conn, session)
    
    async def _insert(self, conn: asyncpg.Connection, session: UssdSession) -> None:
        """Insert new session with encryption."""
        # Encrypt MSISDN
        msisdn_encrypted = None
        if session.msisdn:
            msisdn_encrypted = self._encryption.encrypt(session.msisdn)
            session.msisdn_hash = self._hash.generate_msisdn_hash(session.msisdn)
        
        # Generate session hash
        if not session.session_hash:
            session.session_hash = self._hash.generate_session_hash(
                str(session.session_id),
                session.msisdn or "",
                session.created_at.isoformat(),
                session.previous_session_hash,
            )
        
        await conn.execute(
            f"""
            INSERT INTO {self.schema}.ussd_sessions (
                session_id, session_code, msisdn, msisdn_hash, msisdn_encrypted,
                account_id, application_id, current_role_id,
                status, menu_state, previous_menu, menu_stack,
                context_data, context_data_encrypted, input_history, language_code,
                started_at, last_activity_at,
                network_timeout_at, application_timeout_at, absolute_timeout_at,
                ended_at,
                device_fingerprint, network_operator, country_code, cell_tower_id,
                imsi_hash, imei_hash, sim_serial_hash, sim_first_seen_at,
                fraud_score, velocity_flags, is_suspicious, suspicion_reason,
                session_hash, previous_session_hash, termination_reason,
                created_at, updated_at, created_by
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15,
                      $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28,
                      $29, $30, $31, $32, $33, $34, $35, $36, $37, $38, $39, $40)
            """,
            session.session_id,
            session.session_code,
            session.msisdn,  # Will be cleared by trigger
            session.msisdn_hash,
            msisdn_encrypted,
            session.account_id,
            session.application_id,
            session.current_role_id,
            session.status.value,
            session.context.menu_state,
            session.context.previous_menu,
            session.context.menu_stack,
            json.dumps(session.context.to_dict()),
            None,  # context_data_encrypted
            session.input_history,
            session.context.language_code,
            session.started_at,
            session.last_activity_at,
            session.network_timeout_at,
            session.application_timeout_at,
            session.absolute_timeout_at,
            session.ended_at,
            session.device_fingerprint,
            session.context.network_operator,
            session.context.country_code,
            session.context.cell_tower_id,
            session.imsi_hash,
            session.imei_hash,
            session.sim_serial_hash,
            session.sim_first_seen_at,
            session.fraud_score,
            json.dumps(session.velocity_flags.to_dict()),
            session.is_suspicious,
            session.suspicion_reason,
            session.session_hash,
            session.previous_session_hash,
            session.termination_reason.value if session.termination_reason else None,
            session.created_at,
            session.updated_at,
            session.created_by,
        )
    
    async def _update(self, conn: asyncpg.Connection, session: UssdSession) -> None:
        """Update existing session."""
        await conn.execute(
            f"""
            UPDATE {self.schema}.ussd_sessions SET
                account_id = $2,
                status = $3,
                menu_state = $4,
                is_finalized = $5,
                is_completed = $6,
                completion_status = $7,
                context_data = $8,
                input_history = $9,
                pending_transaction_id = $10,
                completed_transaction_ids = $11,
                last_activity_at = $12,
                network_timeout_at = $13,
                application_timeout_at = $14,
                absolute_timeout_at = $15,
                finalized_at = $16,
                completed_at = $17,
                ended_at = $18,
                device_fingerprint = $19,
                device_fingerprint_id = $20,
                fraud_score = $21,
                velocity_flags = $22,
                is_suspicious = $23,
                suspicion_reason = $24,
                termination_reason = $25,
                updated_at = $26
            WHERE session_id = $1
            """,
            session.session_id,
            session.account_id,
            session.status.value,
            session.context.menu_state,
            session.is_finalized,
            session.is_completed,
            session.completion_status,
            json.dumps(session.context.to_dict()),
            session.input_history,
            session.pending_transaction_id,
            session.completed_transaction_ids,
            session.last_activity_at,
            session.network_timeout_at,
            session.application_timeout_at,
            session.absolute_timeout_at,
            session.finalized_at,
            session.completed_at,
            session.ended_at,
            session.device_fingerprint,
            session.device_fingerprint_id,
            session.fraud_score,
            json.dumps(session.velocity_flags.to_dict()),
            session.is_suspicious,
            session.suspicion_reason,
            session.termination_reason.value if session.termination_reason else None,
            datetime.now(timezone.utc),
        )
    
    async def delete(self, session_id: UUID) -> None:
        """Delete session by ID."""
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"DELETE FROM {self.schema}.ussd_sessions WHERE session_id = $1",
                session_id,
            )
    
    async def count_active_by_msisdn_hash(
        self,
        msisdn_hash: str,
        application_id: Optional[UUID] = None,
    ) -> int:
        """Count active sessions for MSISDN hash."""
        async with self.pool.acquire() as conn:
            if application_id:
                await conn.execute(
                    f"SET LOCAL app.current_application_id = '{str(application_id)}'"
                )
            
            return await conn.fetchval(
                f"""
                SELECT COUNT(*) FROM {self.schema}.ussd_sessions
                WHERE msisdn_hash = $1
                AND status = 'ACTIVE'
                AND application_timeout_at > now()
                """,
                msisdn_hash,
            ) or 0
    
    async def cleanup_expired(self, batch_size: int = 1000) -> int:
        """Clean up expired sessions using database function."""
        async with self.pool.acquire() as conn:
            return await conn.fetchval(
                f"SELECT {self.schema}.cleanup_expired_sessions($1)",
                batch_size,
            )
    
    def _row_to_entity(self, row: asyncpg.Record) -> UssdSession:
        """Convert database row to UssdSession entity."""
        # Decrypt MSISDN
        msisdn = None
        if row.get("msisdn_encrypted"):
            try:
                msisdn = self._encryption.decrypt(row["msisdn_encrypted"])
            except Exception:
                msisdn = None  # Log error but don't fail
        
        # Parse context
        context = SessionContext()
        if row.get("context_data"):
            try:
                context = SessionContext.from_dict(json.loads(row["context_data"]))
            except Exception:
                pass
        
        # Parse velocity flags
        velocity_flags = row.get("velocity_flags", {})
        if isinstance(velocity_flags, str):
            try:
                velocity_flags = json.loads(velocity_flags)
            except Exception:
                velocity_flags = {}
        
        from ussd_ledger.domain.ussd.session import VelocityFlags
        
        return UssdSession(
            session_id=row["session_id"],
            session_code=row["session_code"],
            msisdn=msisdn or "",
            msisdn_hash=row.get("msisdn_hash"),
            msisdn_encrypted=row.get("msisdn_encrypted"),
            account_id=row.get("account_id"),
            application_id=row.get("application_id"),
            current_role_id=row.get("current_role_id"),
            status=SessionStatus(row["status"]),
            menu_state=row.get("menu_state", "START"),
            is_finalized=row.get("is_finalized", False),
            is_completed=row.get("is_completed", False),
            completion_status=row.get("completion_status"),
            context=context,
            input_history=row.get("input_history", []),
            pending_transaction_id=row.get("pending_transaction_id"),
            completed_transaction_ids=row.get("completed_transaction_ids", []),
            started_at=row["started_at"],
            last_activity_at=row["last_activity_at"],
            network_timeout_at=row["network_timeout_at"],
            application_timeout_at=row["application_timeout_at"],
            absolute_timeout_at=row["absolute_timeout_at"],
            finalized_at=row.get("finalized_at"),
            completed_at=row.get("completed_at"),
            ended_at=row.get("ended_at"),
            device_fingerprint=row.get("device_fingerprint"),
            device_fingerprint_id=row.get("device_fingerprint_id"),
            source_ip=row.get("source_ip"),
            imsi_hash=row.get("imsi_hash"),
            imei_hash=row.get("imei_hash"),
            sim_serial_hash=row.get("sim_serial_hash"),
            sim_first_seen_at=row.get("sim_first_seen_at"),
            fraud_score=row.get("fraud_score", 0),
            velocity_flags=VelocityFlags(**velocity_flags) if velocity_flags else VelocityFlags(),
            is_suspicious=row.get("is_suspicious", False),
            suspicion_reason=row.get("suspicion_reason"),
            session_hash=row.get("session_hash"),
            previous_session_hash=row.get("previous_session_hash"),
            termination_reason=row.get("termination_reason"),
            created_at=row["created_at"],
            updated_at=row.get("updated_at", row["created_at"]),
            created_by=row.get("created_by"),
        )


class PostgresqlDeviceFingerprintRepository:
    """PostgreSQL implementation for device fingerprint storage."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = get_settings().database.ussd_schema
    
    async def get_by_id(self, fingerprint_id: UUID) -> Optional[DeviceFingerprint]:
        """Get device fingerprint by ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.device_fingerprints
                WHERE fingerprint_id = $1
                """,
                fingerprint_id,
            )
            return self._row_to_entity(row) if row else None
    
    async def get_by_device_hash(self, device_hash: str) -> Optional[DeviceFingerprint]:
        """Get device fingerprint by composite device hash."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.device_fingerprints
                WHERE device_hash = $1
                """,
                device_hash,
            )
            return self._row_to_entity(row) if row else None
    
    async def save(self, fingerprint: DeviceFingerprint) -> None:
        """Save device fingerprint."""
        async with self.pool.acquire() as conn:
            async with conn.transaction():
                exists = await conn.fetchval(
                    f"SELECT 1 FROM {self.schema}.device_fingerprints WHERE fingerprint_id = $1",
                    fingerprint.fingerprint_id,
                )
                
                if exists:
                    await self._update(conn, fingerprint)
                else:
                    await self._insert(conn, fingerprint)
    
    async def _insert(self, conn: asyncpg.Connection, fp: DeviceFingerprint) -> None:
        """Insert new device fingerprint."""
        await conn.execute(
            f"""
            INSERT INTO {self.schema}.device_fingerprints (
                fingerprint_id, imsi_hash, imei_hash, sim_serial_hash, device_hash,
                device_type, device_model, os_version, screen_resolution,
                trust_level, trust_score, risk_profile,
                velocity_metrics, velocity_flags,
                max_sessions_per_hour, max_sessions_per_day, max_failed_pins_per_hour,
                first_seen_at, last_seen_at, sim_first_seen_at, sim_change_count, last_sim_change_at,
                total_sessions, successful_sessions, failed_sessions, total_session_duration_seconds,
                associated_msisdns, blacklist_reason, whitelisted_at,
                is_blacklisted, is_whitelisted, requires_additional_auth,
                created_at, updated_at
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17,
                      $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28, $29, $30, $31, $32, $33, $34)
            """,
            fp.fingerprint_id, fp.imsi_hash, fp.imei_hash, fp.sim_serial_hash, fp.device_hash,
            fp.device_type, fp.device_model, fp.os_version, fp.screen_resolution,
            fp.trust_level.value, fp.trust_score, fp.risk_profile.value,
            json.dumps(fp.velocity_metrics.to_dict()),
            json.dumps(fp.velocity_flags),
            fp.max_sessions_per_hour, fp.max_sessions_per_day, fp.max_failed_pins_per_hour,
            fp.first_seen_at, fp.last_seen_at, fp.sim_first_seen_at, fp.sim_change_count, fp.last_sim_change_at,
            fp.total_sessions, fp.successful_sessions, fp.failed_sessions, fp.total_session_duration_seconds,
            fp.associated_msisdns, fp.blacklist_reason, fp.whitelisted_at,
            fp.is_blacklisted, fp.is_whitelisted, fp.requires_additional_auth,
            fp.created_at, fp.updated_at,
        )
    
    async def _update(self, conn: asyncpg.Connection, fp: DeviceFingerprint) -> None:
        """Update existing device fingerprint."""
        await conn.execute(
            f"""
            UPDATE {self.schema}.device_fingerprints SET
                imsi_hash = $2, imei_hash = $3, sim_serial_hash = $4, device_hash = $5,
                device_type = $6, device_model = $7, os_version = $8, screen_resolution = $9,
                trust_level = $10, trust_score = $11, risk_profile = $12,
                velocity_metrics = $13, velocity_flags = $14,
                max_sessions_per_hour = $15, max_sessions_per_day = $16, max_failed_pins_per_hour = $17,
                last_seen_at = $18, sim_first_seen_at = $19, sim_change_count = $20, last_sim_change_at = $21,
                total_sessions = $22, successful_sessions = $23, failed_sessions = $24, total_session_duration_seconds = $25,
                associated_msisdns = $26, blacklist_reason = $27, whitelisted_at = $28,
                is_blacklisted = $29, is_whitelisted = $30, requires_additional_auth = $31,
                updated_at = $32
            WHERE fingerprint_id = $1
            """,
            fp.fingerprint_id, fp.imsi_hash, fp.imei_hash, fp.sim_serial_hash, fp.device_hash,
            fp.device_type, fp.device_model, fp.os_version, fp.screen_resolution,
            fp.trust_level.value, fp.trust_score, fp.risk_profile.value,
            json.dumps(fp.velocity_metrics.to_dict()),
            json.dumps(fp.velocity_flags),
            fp.max_sessions_per_hour, fp.max_sessions_per_day, fp.max_failed_pins_per_hour,
            fp.last_seen_at, fp.sim_first_seen_at, fp.sim_change_count, fp.last_sim_change_at,
            fp.total_sessions, fp.successful_sessions, fp.failed_sessions, fp.total_session_duration_seconds,
            fp.associated_msisdns, fp.blacklist_reason, fp.whitelisted_at,
            fp.is_blacklisted, fp.is_whitelisted, fp.requires_additional_auth,
            datetime.now(timezone.utc),
        )
    
    def _row_to_entity(self, row: asyncpg.Record) -> DeviceFingerprint:
        """Convert database row to DeviceFingerprint."""
        velocity_metrics = row.get("velocity_metrics", {})
        if isinstance(velocity_metrics, str):
            velocity_metrics = json.loads(velocity_metrics)
        
        velocity_flags = row.get("velocity_flags", [])
        if isinstance(velocity_flags, str):
            import json
            velocity_flags = json.loads(velocity_flags)
        
        from ussd_ledger.domain.ussd.device_fingerprint import TrustLevel, RiskProfile
        
        return DeviceFingerprint(
            fingerprint_id=row["fingerprint_id"],
            imsi_hash=row.get("imsi_hash"),
            imei_hash=row.get("imei_hash"),
            sim_serial_hash=row.get("sim_serial_hash"),
            device_hash=row.get("device_hash"),
            device_type=row.get("device_type", "unknown"),
            device_model=row.get("device_model"),
            os_version=row.get("os_version"),
            screen_resolution=row.get("screen_resolution"),
            trust_level=TrustLevel(row.get("trust_level", "unknown")),
            trust_score=row.get("trust_score", 50),
            risk_profile=RiskProfile(row.get("risk_profile", "medium")),
            velocity_metrics=VelocityMetrics(**velocity_metrics) if velocity_metrics else VelocityMetrics(),
            velocity_flags=velocity_flags or [],
            max_sessions_per_hour=row.get("max_sessions_per_hour", 10),
            max_sessions_per_day=row.get("max_sessions_per_day", 50),
            max_failed_pins_per_hour=row.get("max_failed_pins_per_hour", 3),
            first_seen_at=row["first_seen_at"],
            last_seen_at=row["last_seen_at"],
            sim_first_seen_at=row.get("sim_first_seen_at"),
            sim_change_count=row.get("sim_change_count", 0),
            last_sim_change_at=row.get("last_sim_change_at"),
            total_sessions=row.get("total_sessions", 0),
            successful_sessions=row.get("successful_sessions", 0),
            failed_sessions=row.get("failed_sessions", 0),
            total_session_duration_seconds=row.get("total_session_duration_seconds", 0),
            associated_msisdns=row.get("associated_msisdns", []),
            blacklist_reason=row.get("blacklist_reason"),
            whitelisted_at=row.get("whitelisted_at"),
            is_blacklisted=row.get("is_blacklisted", False),
            is_whitelisted=row.get("is_whitelisted", False),
            requires_additional_auth=row.get("requires_additional_auth", False),
            created_at=row["created_at"],
            updated_at=row.get("updated_at", row["created_at"]),
        )


class PostgresqlSessionHistoryRepository:
    """PostgreSQL implementation for session history (audit trail)."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = get_settings().database.ussd_schema
    
    async def add_entry(self, entry: SessionHistoryEntry) -> UUID:
        """Add history entry."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                INSERT INTO {self.schema}.session_history (
                    session_id, interaction_type, menu_id, menu_item_id,
                    user_input, input_type, system_response, response_code,
                    from_menu, to_menu, navigation_action,
                    processing_time_ms, network_latency_ms,
                    device_fingerprint, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
                RETURNING history_id
                """,
                entry.session_id,
                entry.interaction_type,
                entry.menu_id,
                entry.menu_item_id,
                entry.user_input,
                entry.input_type,
                entry.system_response,
                entry.response_code,
                entry.from_menu,
                entry.to_menu,
                entry.navigation_action,
                entry.processing_time_ms,
                entry.network_latency_ms,
                entry.device_fingerprint,
                entry.created_at,
            )
            return row["history_id"]
    
    async def get_by_session(
        self,
        session_id: UUID,
        limit: int = 100,
    ) -> List[SessionHistoryEntry]:
        """Get history entries for session."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.session_history
                WHERE session_id = $1
                ORDER BY created_at DESC
                LIMIT $2
                """,
                session_id,
                limit,
            )
            return [self._row_to_entity(row) for row in rows]


class PostgresqlSessionEventRepository:
    """PostgreSQL implementation for session security events."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = get_settings().database.ussd_schema
    
    async def add_event(
        self,
        session_id: UUID,
        event_type: str,
        event_severity: str = "INFO",
        event_description: Optional[str] = None,
        event_data: Optional[Dict[str, Any]] = None,
        triggered_by: Optional[str] = None,
    ) -> UUID:
        """Add security event with hash chain."""
        # Create event entity
        event = SessionEvent(
            session_id=session_id,
            event_type=event_type,
            event_severity=event_severity,
            event_description=event_description,
            event_data=event_data or {},
            triggered_by=triggered_by,
        )
        # Compute event hash
        event.event_hash = event.compute_hash()
        
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                INSERT INTO {self.schema}.session_events (
                    session_id, event_type, event_severity, event_description,
                    event_hash, previous_event_hash, event_data, triggered_by, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
                RETURNING event_id
                """,
                event.session_id,
                event.event_type,
                event.event_severity,
                event.event_description,
                event.event_hash,
                event.previous_event_hash,
                json.dumps(event.event_data),
                event.triggered_by,
                event.created_at,
            )
            return row["event_id"]
    
    async def get_by_session(
        self,
        session_id: UUID,
        severity: Optional[EventSeverity] = None,
        limit: int = 100,
    ) -> List[SessionEvent]:
        """Get events for session with optional severity filter."""
        async with self.pool.acquire() as conn:
            if severity:
                rows = await conn.fetch(
                    f"""
                    SELECT * FROM {self.schema}.session_events
                    WHERE session_id = $1 AND event_severity = $2
                    ORDER BY created_at DESC
                    LIMIT $3
                    """,
                    session_id,
                    severity.value,
                    limit,
                )
            else:
                rows = await conn.fetch(
                    f"""
                    SELECT * FROM {self.schema}.session_events
                    WHERE session_id = $1
                    ORDER BY created_at DESC
                    LIMIT $2
                    """,
                    session_id,
                    limit,
                )
            return [self._row_to_entity(row) for row in rows]
    
    def _row_to_entity(self, row: asyncpg.Record) -> SessionEvent:
        """Convert database row to SessionEvent."""
        event_data = row.get("event_data", {})
        if isinstance(event_data, str):
            event_data = json.loads(event_data)
        
        return SessionEvent(
            event_id=row["event_id"],
            session_id=row["session_id"],
            event_type=row["event_type"],
            event_severity=row["event_severity"],
            event_description=row.get("event_description"),
            event_hash=row["event_hash"],
            previous_event_hash=row.get("previous_event_hash"),
            event_data=event_data,
            triggered_by=row.get("triggered_by"),
            created_at=row["created_at"],
        )
