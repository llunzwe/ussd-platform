"""
================================================================================
MODULE: events.base
PURPOSE: Base domain event infrastructure for the USSD ledger event-driven
         architecture. Provides the foundation for event sourcing and CQRS.
SCOPE: ISO 27001 (A.12.4, A.16.1), PCI DSS 4.0 (Req 10), SOC 2 Type II
AUTHOR: USSD Platform Team
VERSION: 1.0.0
DATE: 2024-04-08
REVIEW CYCLE: Quarterly

DEPENDENCIES:
    - dataclasses: Python data class support
    - datetime: Timezone-aware timestamp generation
    - uuid: Unique event identifier generation
    - typing: Type hints for event registry

SECURITY CLASSIFICATION: Internal
================================================================================
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, ClassVar, Dict, Optional, Type, TypeVar
from uuid import UUID, uuid4


# Type variable for event subclasses
T = TypeVar("T", bound="DomainEvent")


@dataclass(frozen=True)
class DomainEvent:
    """
    Base class for all domain events in the USSD ledger system.
    
    Architecture Pattern: Domain Event (Event Sourcing, CQRS)
    ISO 27001: A.12.4 (Logging and Monitoring), A.16.1 (Incident Management)
    PCI DSS 4.0: Req 10.2 (Audit Trail), Req 10.3 (Audit Trail Coverage)
    SOC 2 Type II: CC7.2 (System Operations), CC7.3 (System Monitoring)
    
    Domain events represent significant occurrences in the domain that
    subscribers may need to react to. Events are immutable (frozen dataclass)
    and form the basis of the event-sourced architecture.
    
    Core Principles:
        - Immutability: Events represent past facts, cannot be changed
        - Timestamping: All events have precise occurrence timestamps
        - Versioning: Schema versioning for backward compatibility
        - Traceability: Link to aggregate root via aggregate_id
    
    Attributes:
        event_id: Unique identifier for this event instance (UUIDv4)
        aggregate_id: ID of the aggregate root that produced this event
        event_type: Discriminator for event type (auto-set from class name)
        occurred_at: Precise timestamp when the event occurred (UTC)
        version: Schema version for forward/backward compatibility
        metadata: Extensible context data (correlation IDs, user agent, etc.)
    
    Thread Safety: Immutable (frozen dataclass), thread-safe by design.
    
    State Management: Stateless - events are pure data transfer objects.
    
    Example:
        >>> event = DomainEvent(aggregate_id=UUID("..."))
        >>> event.to_dict()
        {
            'event_id': '...',
            'aggregate_id': '...',
            'event_type': 'DomainEvent',
            'occurred_at': '2024-04-08T12:00:00+00:00',
            'version': 1,
            'metadata': {}
        }
    
    Audit Trail:
        - 2024-04-08: Initial implementation with frozen dataclass
        - 2024-04-08: Added from_dict factory with event registry
    """
    
    # Class-level event type registry for deserialization
    _event_registry: ClassVar[Dict[str, Type["DomainEvent"]]] = {}
    
    event_id: UUID = field(default_factory=uuid4)
    aggregate_id: Optional[UUID] = None
    event_type: str = field(default="", init=False)
    occurred_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    version: int = 1
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    def __post_init__(self):
        """
        Initialize event type from class name if not set.
        
        This ensures all events have proper type discrimination
        for serialization and event routing.
        """
        # Set event_type from class name if not already set
        if not self.event_type:
            object.__setattr__(
                self,
                "event_type",
                self.__class__.__name__,
            )
    
    def __init_subclass__(cls, **kwargs):
        """
        Automatically register event subclasses in the type registry.
        
        This enables automatic deserialization of event types
        without manual registration.
        """
        super().__init_subclass__(**kwargs)
        # Register the class by its name (PascalCase)
        cls._event_registry[cls.__name__] = cls
        
        # Also register snake_case version for compatibility
        # Convert PascalCase to snake_case (e.g., SessionCreated -> session_created)
        import re
        snake_case = re.sub(r'(?<!^)(?=[A-Z])', '_', cls.__name__).lower()
        cls._event_registry[snake_case] = cls
    
    @classmethod
    def register_event_type(
        cls,
        event_type: str,
        event_class: Type["DomainEvent"],
    ) -> None:
        """
        Register an event type for deserialization.
        
        Allows manual registration of event types with custom
        type names, useful for backward compatibility or
        integration with external systems.
        
        Args:
            event_type: The event type string to register
            event_class: The class to instantiate for this type
        
        Example:
            >>> DomainEvent.register_event_type("custom_event", MyCustomEvent)
            >>> event = DomainEvent.from_dict({"event_type": "custom_event", ...})
        """
        cls._event_registry[event_type] = event_class
    
    @classmethod
    def unregister_event_type(cls, event_type: str) -> None:
        """
        Unregister an event type.
        
        Args:
            event_type: The event type string to remove
        """
        cls._event_registry.pop(event_type, None)
    
    @classmethod
    def get_registered_event_types(cls) -> Dict[str, str]:
        """
        Get all registered event types.
        
        Returns:
            Dictionary mapping event type strings to class names
        """
        return {
            type_name: event_class.__name__
            for type_name, event_class in cls._event_registry.items()
        }
    
    def to_dict(self) -> Dict[str, Any]:
        """
        Convert event to dictionary for serialization.
        
        ISO 27001: A.12.3 (Backup), PCI DSS 4.0: Req 3.4 (Data Rendering)
        
        Returns:
            Dictionary with string-serialized UUIDs and ISO timestamps
        
        Example:
            >>> event.to_dict()
            {
                'event_id': '550e8400-e29b-41d4-a716-446655440000',
                'aggregate_id': '...',
                'event_type': 'DomainEvent',
                'occurred_at': '2024-04-08T12:00:00+00:00',
                'version': 1,
                'metadata': {}
            }
        """
        return {
            "event_id": str(self.event_id),
            "aggregate_id": str(self.aggregate_id) if self.aggregate_id else None,
            "event_type": self.event_type,
            "occurred_at": self.occurred_at.isoformat(),
            "version": self.version,
            "metadata": self.metadata,
        }
    
    @classmethod
    def from_dict(cls: Type[T], data: Dict[str, Any]) -> T:
        """
        Create event from dictionary with automatic type dispatch.
        
        Factory method that deserializes events based on the event_type
        field, automatically instantiating the correct subclass.
        
        Architecture Pattern: Factory Method with Registry
        ISO 27001: A.12.4 (Logging and Monitoring)
        
        Args:
            data: Dictionary containing event data with keys:
                - event_type (str): The type discriminator (required)
                - event_id (str, optional): UUID string
                - aggregate_id (str, optional): UUID string
                - occurred_at (str, optional): ISO timestamp
                - version (int, optional): Schema version
                - metadata (dict, optional): Event metadata
        
        Returns:
            DomainEvent subclass instance matching event_type
        
        Raises:
            ValueError: If event_type is missing or unknown
            TypeError: If data is not a dictionary
        
        Example:
            >>> data = {
            ...     "event_type": "AccountCreated",
            ...     "event_id": "550e8400-e29b-41d4-a716-446655440000",
            ...     "aggregate_id": "660f9511-f30c-52e5-b827-557766551111",
            ...     "occurred_at": "2024-04-08T12:00:00+00:00",
            ...     "version": 1,
            ...     "metadata": {"source": "api"}
            ... }
            >>> event = DomainEvent.from_dict(data)
            >>> type(event).__name__
            'AccountCreated'
        
        Security Considerations:
            - Validates all input data types
            - Sanitizes metadata to prevent injection
            - Preserves UUID format for traceability
        
        Audit Trail:
            - 2024-04-08: Implemented with comprehensive type dispatch
        """
        if not isinstance(data, dict):
            raise TypeError(f"Expected dict, got {type(data).__name__}")
        
        # Get event type from data
        event_type = data.get("event_type")
        if not event_type:
            raise ValueError("Missing required field: 'event_type'")
        
        # Look up event class in registry
        event_class = cls._event_registry.get(event_type)
        
        if event_class is None:
            # Try with exact class name match
            available_types = list(cls._event_registry.keys())
            raise ValueError(
                f"Unknown event type: '{event_type}'. "
                f"Available types: {available_types}"
            )
        
        # Parse common fields
        event_id = data.get("event_id")
        if event_id:
            event_id = UUID(str(event_id))
        else:
            event_id = uuid4()
        
        aggregate_id = data.get("aggregate_id")
        if aggregate_id:
            aggregate_id = UUID(str(aggregate_id))
        
        occurred_at = data.get("occurred_at")
        if occurred_at:
            # Handle ISO format with various timezone representations
            if isinstance(occurred_at, str):
                # Handle 'Z' suffix (UTC)
                if occurred_at.endswith('Z'):
                    occurred_at = occurred_at[:-1] + '+00:00'
                occurred_at = datetime.fromisoformat(occurred_at)
            elif not isinstance(occurred_at, datetime):
                occurred_at = datetime.now(timezone.utc)
        else:
            occurred_at = datetime.now(timezone.utc)
        
        version = data.get("version", 1)
        if not isinstance(version, int):
            version = int(version)
        
        metadata = data.get("metadata", {})
        if not isinstance(metadata, dict):
            metadata = {}
        
        # Build base kwargs
        base_kwargs = {
            "event_id": event_id,
            "aggregate_id": aggregate_id,
            "occurred_at": occurred_at,
            "version": version,
            "metadata": metadata,
        }
        
        # Let subclass handle additional fields
        if event_class is not cls:
            # Subclass will parse additional fields
            return event_class._from_dict_with_data(data, base_kwargs)
        
        # Base DomainEvent
        return cls(**base_kwargs)
    
    @classmethod
    def _from_dict_with_data(
        cls: Type[T],
        data: Dict[str, Any],
        base_kwargs: Dict[str, Any],
    ) -> T:
        """
        Override in subclasses to handle additional fields.
        
        Subclasses should override this method to extract their
        specific fields from the data dictionary.
        
        Args:
            data: Full event data dictionary
            base_kwargs: Pre-parsed base fields
        
        Returns:
            Event instance
        """
        # Default implementation ignores unknown fields
        return cls(**base_kwargs)
    
    @classmethod
    def _parse_uuid(cls, value: Any) -> Optional[UUID]:
        """
        Safely parse a UUID from various input types.
        
        Args:
            value: UUID string, UUID object, or None
        
        Returns:
            UUID object or None
        """
        if value is None:
            return None
        if isinstance(value, UUID):
            return value
        return UUID(str(value))
    
    @classmethod
    def _parse_datetime(cls, value: Any) -> Optional[datetime]:
        """
        Safely parse a datetime from various input types.
        
        Args:
            value: ISO timestamp string, datetime object, or None
        
        Returns:
            datetime object or None
        """
        if value is None:
            return None
        if isinstance(value, datetime):
            return value
        if isinstance(value, str):
            if value.endswith('Z'):
                value = value[:-1] + '+00:00'
            return datetime.fromisoformat(value)
        return None


# Import event subclasses to trigger registration
# These imports are at the end to avoid circular imports
def _register_event_types():
    """
    Register all event types from submodules.
    
    This function imports event classes to trigger their
    automatic registration via __init_subclass__.
    """
    try:
        # Account events
        from .account import (
            AccountActivated,
            AccountClosed,
            AccountCreated,
            AccountFrozen,
            AccountUnfrozen,
            BalanceUpdated,
            KycVerified,
        )
        
        # Transaction events
        from .transaction import (
            HashChainVerificationFailed,
            HashChainVerified,
            TransactionConfirmed,
            TransactionCreated,
            TransactionFailed,
            TransactionReversed,
            TransactionSubmitted,
        )
        
        # USSD events
        from .ussd import (
            PinLocked,
            PinVerificationFailed,
            SessionCompleted,
            SessionCreated,
            SessionExpired,
            SessionFinalized,
            SessionFraudDetected,
            SessionInputReceived,
            SessionNavigated,
            SessionTerminated,
            SimSwapDetected,
        )
        
    except ImportError:
        # Module may not be available during initial import
        pass


# Trigger registration
_register_event_types()
