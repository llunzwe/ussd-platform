"""
Kafka Event Publisher

Integration with Apache Kafka for event publishing.
Supports both single and batch publishing with retries.

Author: Eng. llunzwe
"""

import json
import logging
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

# Try to import aiokafka, fallback to mock if not available
try:
    from aiokafka import AIOKafkaProducer
    from aiokafka.errors import KafkaError
    KAFKA_AVAILABLE = True
except ImportError:
    KAFKA_AVAILABLE = False
    logger.warning("aiokafka not installed. Using mock implementation. "
                   "Install with: pip install aiokafka")

from .base import BaseEventPublisher, Event


class KafkaEventPublisher(BaseEventPublisher):
    """
    Kafka event publisher implementation.
    
    Publishes domain events to Kafka topics for:
    - Event-driven microservices
    - Real-time analytics
    - Audit logging
    - Integration with external systems
    
    Example:
        ```python
        publisher = KafkaEventPublisher(
            bootstrap_servers="kafka:9092",
            client_id="ussd-kernel-1"
        )
        
        async with publisher:
            await publisher.publish(Event(
                event_type="transaction.completed",
                aggregate_id="tx-123",
                payload={"amount": 100}
            ))
        ```
    """
    
    def __init__(
        self,
        bootstrap_servers: str = "localhost:9092",
        client_id: str = "ussd-kernel",
        max_retries: int = 3,
        retry_delay: float = 1.0,
        compression_type: str = "gzip",
        acks: str = "all",
        enable_idempotence: bool = True,
    ):
        """
        Initialize Kafka publisher.
        
        Args:
            bootstrap_servers: Kafka bootstrap servers (comma-separated)
            client_id: Client identifier
            max_retries: Maximum number of publish retries
            retry_delay: Delay between retries
            compression_type: Message compression (gzip, snappy, lz4)
            acks: Acknowledgment level (0, 1, all)
            enable_idempotence: Enable idempotent producer
        """
        super().__init__(client_id, max_retries, retry_delay)
        
        self.bootstrap_servers = bootstrap_servers
        self.compression_type = compression_type
        self.acks = acks
        self.enable_idempotence = enable_idempotence
        
        self._producer: Optional[Any] = None
        self._mock_mode = not KAFKA_AVAILABLE
    
    async def connect(self) -> None:
        """Connect to Kafka broker."""
        if self._mock_mode:
            logger.info("Kafka publisher in MOCK mode - events logged but not sent")
            self._connected = True
            return
        
        try:
            self._producer = AIOKafkaProducer(
                bootstrap_servers=self.bootstrap_servers,
                client_id=self.client_id,
                compression_type=self.compression_type,
                acks=self.acks,
                enable_idempotence=self.enable_idempotence,
                value_serializer=lambda v: json.dumps(v).encode("utf-8"),
                key_serializer=lambda k: k.encode("utf-8") if k else None,
            )
            
            await self._producer.start()
            self._connected = True
            logger.info(f"Connected to Kafka at {self.bootstrap_servers}")
        
        except Exception as e:
            logger.error(f"Failed to connect to Kafka: {e}")
            raise
    
    async def disconnect(self) -> None:
        """Disconnect from Kafka broker."""
        if self._mock_mode:
            self._connected = False
            return
        
        if self._producer:
            await self._producer.stop()
            self._connected = False
            logger.info("Disconnected from Kafka")
    
    async def publish(
        self,
        event: Event,
        topic: Optional[str] = None,
    ) -> bool:
        """
        Publish a single event to Kafka.
        
        Args:
            event: Event to publish
            topic: Target topic (defaults to event type)
            
        Returns:
            True if published successfully
        """
        if not self._connected:
            raise RuntimeError("Publisher not connected. Use 'async with' or call connect()")
        
        topic = topic or self._get_topic(event)
        
        # Mock mode - just log
        if self._mock_mode:
            logger.info(f"[MOCK] Publishing to {topic}: {event.event_type}")
            return True
        
        # Retry logic
        for attempt in range(self.max_retries):
            try:
                # Send to Kafka
                await self._producer.send(
                    topic=topic,
                    value=event.to_dict(),
                    key=event.aggregate_id,
                )
                
                logger.debug(f"Published event {event.event_id} to {topic}")
                return True
            
            except Exception as e:
                logger.warning(f"Publish failed (attempt {attempt + 1}): {e}")
                
                if attempt < self.max_retries - 1:
                    import asyncio
                    await asyncio.sleep(self.retry_delay * (2 ** attempt))
                else:
                    logger.error(f"Failed to publish event after {self.max_retries} attempts")
                    raise
        
        return False
    
    async def publish_batch(
        self,
        events: List[Event],
        topic: Optional[str] = None,
    ) -> int:
        """
        Publish multiple events to Kafka.
        
        Args:
            events: List of events to publish
            topic: Target topic (optional, events routed by type if not specified)
            
        Returns:
            Number of events published successfully
        """
        if not self._connected:
            raise RuntimeError("Publisher not connected")
        
        if not events:
            return 0
        
        # Mock mode
        if self._mock_mode:
            logger.info(f"[MOCK] Publishing batch of {len(events)} events")
            return len(events)
        
        published = 0
        
        # Group events by topic for efficiency
        events_by_topic: Dict[str, List[Event]] = {}
        for event in events:
            t = topic or self._get_topic(event)
            if t not in events_by_topic:
                events_by_topic[t] = []
            events_by_topic[t].append(event)
        
        # Publish to each topic
        for topic, topic_events in events_by_topic.items():
            try:
                # Create batch of futures
                futures = []
                for event in topic_events:
                    future = await self._producer.send(
                        topic=topic,
                        value=event.to_dict(),
                        key=event.aggregate_id,
                    )
                    futures.append(future)
                
                # Wait for all to complete
                await asyncio.gather(*futures, return_exceptions=True)
                
                published += len(topic_events)
                logger.debug(f"Published batch of {len(topic_events)} events to {topic}")
            
            except Exception as e:
                logger.error(f"Batch publish failed for topic {topic}: {e}")
        
        return published
    
    async def health_check(self) -> Dict[str, Any]:
        """
        Check Kafka connection health.
        
        Returns:
            Health status dictionary
        """
        if self._mock_mode:
            return {
                "status": "mock",
                "connected": self._connected,
                "message": "Running in mock mode (aiokafka not installed)",
            }
        
        if not self._connected or not self._producer:
            return {
                "status": "disconnected",
                "connected": False,
            }
        
        try:
            # Check if producer is ready
            # Note: aiokafka doesn't have a direct health check,
            # but we can check if it's started
            return {
                "status": "healthy" if self._producer._started else "unhealthy",
                "connected": self._connected,
                "bootstrap_servers": self.bootstrap_servers,
                "client_id": self.client_id,
            }
        
        except Exception as e:
            return {
                "status": "unhealthy",
                "connected": False,
                "error": str(e),
            }
    
    async def create_topic(
        self,
        topic: str,
        partitions: int = 1,
        replication_factor: int = 1,
    ) -> bool:
        """
        Create a Kafka topic.
        
        Args:
            topic: Topic name
            partitions: Number of partitions
            replication_factor: Replication factor
            
        Returns:
            True if created successfully
        """
        if self._mock_mode:
            logger.info(f"[MOCK] Creating topic: {topic}")
            return True
        
        try:
            from aiokafka.admin import AIOKafkaAdminClient, NewTopic
            
            admin = AIOKafkaAdminClient(
                bootstrap_servers=self.bootstrap_servers,
                client_id=f"{self.client_id}-admin",
            )
            
            await admin.start()
            
            new_topic = NewTopic(
                name=topic,
                num_partitions=partitions,
                replication_factor=replication_factor,
            )
            
            await admin.create_topics([new_topic])
            await admin.close()
            
            logger.info(f"Created topic: {topic}")
            return True
        
        except Exception as e:
            logger.error(f"Failed to create topic {topic}: {e}")
            return False


import asyncio
