"""
Base Event Publisher Interface

Abstract base class for event publishing to message buses.
Supports Kafka, RabbitMQ, AWS SQS, etc.

Author: Eng. llunzwe
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional
from uuid import uuid4


@dataclass
class Event:
    """
    Domain event for publishing.
    
    Attributes:
        event_id: Unique event identifier
        event_type: Type of event (e.g., 'transaction.completed')
        aggregate_id: ID of the aggregate that produced the event
        aggregate_type: Type of aggregate (e.g., 'account', 'transaction')
        payload: Event data
        metadata: Additional metadata
        timestamp: Event timestamp
        version: Event schema version
    """
    event_type: str
    aggregate_id: str
    payload: Dict[str, Any]
    event_id: str = field(default_factory=lambda: str(uuid4()))
    aggregate_type: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)
    timestamp: datetime = field(default_factory=datetime.utcnow)
    version: str = "1.0"
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert event to dictionary."""
        return {
            "event_id": self.event_id,
            "event_type": self.event_type,
            "aggregate_id": self.aggregate_id,
            "aggregate_type": self.aggregate_type,
            "payload": self.payload,
            "metadata": self.metadata,
            "timestamp": self.timestamp.isoformat(),
            "version": self.version,
        }


class BaseEventPublisher(ABC):
    """
    Abstract base class for event publishers.
    
    Provides a unified interface for publishing domain events
    to various message bus implementations.
    
    Example:
        ```python
        publisher = KafkaEventPublisher(bootstrap_servers="localhost:9092")
        
        await publisher.publish(Event(
            event_type="transaction.completed",
            aggregate_id="tx-123",
            payload={"amount": 100, "status": "success"}
        ))
        ```
    """
    
    def __init__(
        self,
        client_id: str = "ussd-kernel",
        max_retries: int = 3,
        retry_delay: float = 1.0,
    ):
        """
        Initialize event publisher.
        
        Args:
            client_id: Client identifier
            max_retries: Maximum number of publish retries
            retry_delay: Delay between retries in seconds
        """
        self.client_id = client_id
        self.max_retries = max_retries
        self.retry_delay = retry_delay
        self._connected = False
    
    @abstractmethod
    async def connect(self) -> None:
        """Connect to message broker."""
        raise NotImplementedError("Subclasses must implement connect()")
    
    @abstractmethod
    async def disconnect(self) -> None:
        """Disconnect from message broker."""
        raise NotImplementedError("Subclasses must implement disconnect()")
    
    @abstractmethod
    async def publish(
        self,
        event: Event,
        topic: Optional[str] = None,
    ) -> bool:
        """
        Publish a single event.
        
        Args:
            event: Event to publish
            topic: Target topic/queue (optional)
            
        Returns:
            True if published successfully
        """
        raise NotImplementedError("Subclasses must implement publish()")
    
    @abstractmethod
    async def publish_batch(
        self,
        events: List[Event],
        topic: Optional[str] = None,
    ) -> int:
        """
        Publish multiple events.
        
        Args:
            events: List of events to publish
            topic: Target topic/queue (optional)
            
        Returns:
            Number of events published successfully
        """
        raise NotImplementedError("Subclasses must implement publish_batch()")
    
    @abstractmethod
    async def health_check(self) -> Dict[str, Any]:
        """
        Check publisher health.
        
        Returns:
            Health status dictionary
        """
        raise NotImplementedError("Subclasses must implement health_check()")
    
    def _get_topic(self, event: Event) -> str:
        """
        Determine topic for event.
        
        Override for custom topic routing.
        
        Args:
            event: Event to route
            
        Returns:
            Topic name
        """
        # Default: use event type as topic
        return event.event_type.replace(".", "-")
    
    async def __aenter__(self):
        """Async context manager entry."""
        await self.connect()
        return self
    
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """Async context manager exit."""
        await self.disconnect()
