"""Datetime utilities for timezone-aware datetime handling.

Python 3.12+ compatible: Uses timezone-aware datetimes instead of deprecated utcnow().
"""

from datetime import datetime, timezone, timedelta
from typing import Optional


def utc_now() -> datetime:
    """Get current UTC time as timezone-aware datetime.
    
    Returns:
        Timezone-aware datetime in UTC
    """
    return datetime.now(timezone.utc)


def utc_now_naive() -> datetime:
    """Get current UTC time as naive datetime (for backward compatibility).
    
    Note: Prefer utc_now() for new code. This is for compatibility with
    existing database schemas that store naive datetimes.
    
    Returns:
        Naive datetime representing UTC time
    """
    return datetime.now(timezone.utc).replace(tzinfo=None)


def utc_from_timestamp(timestamp: float) -> datetime:
    """Create UTC datetime from Unix timestamp.
    
    Args:
        timestamp: Unix timestamp
        
    Returns:
        Timezone-aware datetime in UTC
    """
    return datetime.fromtimestamp(timestamp, timezone.utc)


def format_iso(dt: Optional[datetime]) -> Optional[str]:
    """Format datetime as ISO string.
    
    Args:
        dt: Datetime to format
        
    Returns:
        ISO formatted string or None
    """
    if dt is None:
        return None
    return dt.isoformat()


def parse_iso(iso_string: str) -> datetime:
    """Parse ISO format datetime string.
    
    Args:
        iso_string: ISO format datetime string
        
    Returns:
        Parsed datetime (timezone-aware if timezone info present)
    """
    return datetime.fromisoformat(iso_string)
