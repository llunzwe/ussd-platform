"""Domain events for the USSD platform.

Events represent significant occurrences in the domain that other
parts of the system may need to react to.
"""

from ussd_ledger.domain.events.base import DomainEvent
from ussd_ledger.domain.events.ussd import (
    SessionCreated,
    SessionInputReceived,
    SessionCompleted,
    SessionTerminated,
    SessionExpired,
)

__all__ = [
    # Base
    "DomainEvent",
    # USSD Session
    "SessionCreated",
    "SessionInputReceived",
    "SessionCompleted",
    "SessionTerminated",
    "SessionExpired",
]
