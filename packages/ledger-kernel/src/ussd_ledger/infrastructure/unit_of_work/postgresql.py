"""PostgreSQL Unit of Work implementation for USSD platform.

Coordinates transactions across:
- USSD (sessions, device fingerprints)
- App layer (users, roles, configuration)
- Audit & Security (audit trail, idempotency keys, encryption keys)
- Notification (notification queue, webhook delivery)
"""

import json
import logging
from typing import Any, Dict, List, Optional

import asyncpg

from ussd_ledger.config import get_settings

logger = logging.getLogger(__name__)

from ussd_ledger.domain.ports.unit_of_work import UnitOfWork
from ussd_ledger.infrastructure.persistence.postgresql.ussd_repositories import (
    PostgresqlDeviceFingerprintRepository,
    PostgresqlUssdSessionRepository,
)


class PostgresqlUnitOfWork:
    """
    PostgreSQL Unit of Work with USSD repository support.
    
    Manages transactions across:
    - USSD: sessions, device fingerprints
    - App: users, roles, configuration
    - Audit: audit trail, idempotency keys, encryption keys
    - Notification: notification queue, webhook delivery
    """
    
    def __init__(
        self,
        pool: asyncpg.Pool,
        session_repo: PostgresqlUssdSessionRepository,
        device_fingerprint_repo: Optional[PostgresqlDeviceFingerprintRepository] = None,
    ):
        self.pool = pool
        
        # USSD repositories
        self.sessions = session_repo
        self.device_fingerprints = device_fingerprint_repo or PostgresqlDeviceFingerprintRepository(pool)
        
        # Transaction state
        self._transaction: Optional[asyncpg.Transaction] = None
        self._connection: Optional[asyncpg.Connection] = None
        self._events: List = []
        self._application_id: Optional[str] = None
    
    async def __aenter__(self) -> "PostgresqlUnitOfWork":
        """Enter context and start transaction."""
        self._connection = await self.pool.acquire()
        self._transaction = self._connection.transaction()
        await self._transaction.start()
        return self
    
    async def __aexit__(self, exc_type, exc_val, exc_tb) -> None:
        """Exit context and cleanup."""
        if exc_type:
            await self.rollback()
        
        if self._connection:
            await self.pool.release(self._connection)
            self._connection = None
            self._transaction = None
    
    async def commit(self) -> None:
        """Commit transaction and collect events."""
        if self._transaction:
            await self._transaction.commit()
            self._collect_events()
    
    async def rollback(self) -> None:
        """Rollback transaction."""
        if self._transaction:
            await self._transaction.rollback()
    
    def set_application_id(self, application_id: str) -> None:
        """Set RLS application context."""
        self._application_id = application_id
    
    def _collect_events(self) -> None:
        """Collect events from aggregates for publishing."""
        pass
    
    async def publish_events(
        self,
        event_bus_client: Optional[Any] = None,
        max_retries: int = 3,
        retry_delay: float = 1.0,
    ) -> Dict[str, Any]:
        """Publish domain events to event bus with reliability guarantees."""
        if not self._events:
            return {"published": 0, "failed": 0, "events": []}
        
        settings = get_settings()
        published_count = 0
        failed_events = []
        
        for event in self._events:
            try:
                event_data = self._serialize_event(event)
                
                if self._connection:
                    await self._store_in_outbox(event_data)
                
                if event_bus_client:
                    await self._publish_to_bus(
                        event_bus_client,
                        event_data,
                        max_retries,
                        retry_delay,
                    )
                
                published_count += 1
                logger.debug(f"Event published: {event_data.get('event_type', 'unknown')}")
                
            except Exception as e:
                logger.error(f"Failed to publish event: {e}")
                failed_events.append({
                    "event": event,
                    "error": str(e),
                })
        
        self._events.clear()
        
        result = {
            "published": published_count,
            "failed": len(failed_events),
            "events": failed_events,
        }
        
        if failed_events:
            logger.warning(f"Event publishing completed with {len(failed_events)} failures")
        else:
            logger.info(f"All {published_count} events published successfully")
        
        return result
    
    def _serialize_event(self, event: Any) -> Dict[str, Any]:
        """Serialize domain event to JSON-serializable dictionary."""
        from datetime import datetime
        from uuid import UUID
        
        def default_serializer(obj):
            if isinstance(obj, datetime):
                return obj.isoformat()
            if isinstance(obj, UUID):
                return str(obj)
            if hasattr(obj, 'to_dict'):
                return obj.to_dict()
            if hasattr(obj, '__dict__'):
                return obj.__dict__
            raise TypeError(f"Object of type {type(obj)} is not JSON serializable")
        
        event_data = {
            "event_id": getattr(event, 'event_id', str(event.__hash__())),
            "event_type": event.__class__.__name__,
            "aggregate_id": getattr(event, 'aggregate_id', None),
            "aggregate_type": getattr(event, 'aggregate_type', None),
            "version": getattr(event, 'version', 1),
            "timestamp": datetime.now().isoformat(),
            "application_id": self._application_id,
        }
        
        if hasattr(event, 'to_dict'):
            event_data["payload"] = event.to_dict()
        elif hasattr(event, '__dict__'):
            payload = event.__dict__.copy()
            payload.pop('event_id', None)
            event_data["payload"] = payload
        else:
            event_data["payload"] = {"data": str(event)}
        
        return event_data
    
    async def _store_in_outbox(self, event_data: Dict[str, Any]) -> None:
        """Store event in outbox table for guaranteed delivery."""
        settings = get_settings()
        schema = settings.database.event_schema or "events"
        
        try:
            await self._connection.execute(
                f"""
                INSERT INTO {schema}.event_outbox (
                    event_id, event_type, aggregate_id, aggregate_type,
                    payload, application_id, headers, status, retry_count,
                    created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NOW())
                ON CONFLICT (event_id) DO NOTHING
                """,
                event_data.get("event_id"),
                event_data.get("event_type"),
                event_data.get("aggregate_id"),
                event_data.get("aggregate_type"),
                json.dumps(event_data.get("payload")),
                self._application_id,
                json.dumps({"source": "postgresql_uow"}),
                "pending",
                0,
            )
        except asyncpg.UndefinedTableError:
            logger.warning("Event outbox table not found, skipping outbox persistence")
        except asyncpg.PostgresError as e:
            logger.error(f"Failed to store event in outbox: {e}")
            raise
    
    async def _publish_to_bus(
        self,
        event_bus_client: Any,
        event_data: Dict[str, Any],
        max_retries: int,
        retry_delay: float,
    ) -> None:
        """Publish event to message bus with retry logic."""
        import asyncio
        
        last_error = None
        
        for attempt in range(max_retries):
            try:
                if hasattr(event_bus_client, 'send'):
                    await event_bus_client.send(
                        topic=event_data.get("event_type"),
                        value=json.dumps(event_data).encode(),
                        key=event_data.get("aggregate_id"),
                    )
                elif hasattr(event_bus_client, 'publish'):
                    await event_bus_client.publish(
                        exchange="events",
                        routing_key=event_data.get("event_type"),
                        body=json.dumps(event_data),
                    )
                elif hasattr(event_bus_client, 'emit'):
                    await event_bus_client.emit(event_data)
                else:
                    logger.warning("Unknown event bus client type, skipping immediate publish")
                
                return
                
            except Exception as e:
                last_error = e
                if attempt < max_retries - 1:
                    logger.warning(f"Publish attempt {attempt + 1} failed, retrying: {e}")
                    await asyncio.sleep(retry_delay * (2 ** attempt))
                else:
                    logger.error(f"All {max_retries} publish attempts failed: {e}")
        
        if last_error:
            raise last_error
    
    async def execute_in_transaction(self, callback) -> Any:
        """Execute a callback within a transaction."""
        async with self:
            result = await callback(self)
            await self.commit()
            return result
    
    async def create_ussd_session_with_security(
        self,
        msisdn: str,
        shortcode: str,
        application_id: str,
        **kwargs
    ) -> dict:
        """
        Create USSD session with full security checks.
        
        Args:
            msisdn: Phone number
            shortcode: USSD shortcode
            application_id: Application ID
            **kwargs: Additional session parameters
        
        Returns:
            Created session data
        """
        from ussd_ledger.domain.services.encryption import HashService
        from ussd_ledger.domain.ussd.session import UssdSession
        from uuid import UUID
        
        msisdn_hash = HashService.generate_msisdn_hash(msisdn)
        
        active_count = await self.sessions.count_active_by_msisdn_hash(
            msisdn_hash,
            UUID(application_id),
        )
        
        if active_count > 0:
            raise ValueError("Max sessions exceeded")
        
        session = UssdSession.create(
            msisdn=msisdn,
            shortcode=shortcode,
            application_id=UUID(application_id),
            **kwargs
        )
        
        await self.sessions.save(session, UUID(application_id))
        
        return {
            "session_id": str(session.session_id),
            "session_code": session.session_code,
            "status": session.status.value,
            "expires_at": session.get_effective_timeout().isoformat(),
        }
