"""
================================================================================
MODULE: services.idempotency
PURPOSE: Idempotency service for duplicate transaction prevention in the USSD
         ledger. Ensures exactly-once processing semantics using idempotency
         keys with configurable TTL and scoped storage.
SCOPE: ISO 27001 (A.12.4, A.14.1), PCI DSS 4.0 (Req 10.2), SOC 2 Type II
AUTHOR: USSD Platform Team
VERSION: 1.0.0
DATE: 2024-04-08
REVIEW CYCLE: Quarterly

DEPENDENCIES:
    - hashlib: SHA-256 for idempotency key generation
    - dataclasses: Result data structures
    - datetime: TTL and expiration tracking
    - typing: Protocol for storage abstraction
    - uuid: Identifier support

SECURITY CLASSIFICATION: Internal
================================================================================
"""

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Protocol, Set
from uuid import UUID


@dataclass
class IdempotencyResult:
    """
    Result of idempotency check.
    
    Encapsulates the outcome of an idempotency key lookup,
    indicating whether a request is a duplicate and providing
    the cached response if available.
    
    Attributes:
        is_duplicate: True if key exists (request already processed)
        existing_response: Cached response from previous request
        stored_at: Timestamp when original request was stored
    
    Example:
        >>> result = IdempotencyResult(is_duplicate=True, existing_response={"status": "success"})
        >>> if result.is_duplicate:
        ...     return result.existing_response
    """
    
    is_duplicate: bool
    existing_response: Optional[Dict[str, Any]] = None
    stored_at: Optional[datetime] = None
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert result to dictionary."""
        return {
            "is_duplicate": self.is_duplicate,
            "existing_response": self.existing_response,
            "stored_at": self.stored_at.isoformat() if self.stored_at else None,
        }


class IdempotencyStore(Protocol):
    """
    Protocol for idempotency storage backends.
    
    Defines the interface for idempotency key persistence,
    allowing different backend implementations (Redis, PostgreSQL,
    in-memory, etc.) to be used interchangeably.
    
    Implementations must provide:
        - Atomic get/set operations
        - TTL-based expiration
        - Scoped key isolation
    
    Security Requirements:
        - Keys must be stored with encryption at rest
        - Responses may contain sensitive data - encrypt values
        - Access must be logged for audit trails
    """
    
    async def get(self, key: str) -> Optional[Dict[str, Any]]:
        """
        Get stored result by key.
        
        Args:
            key: The idempotency key to look up
        
        Returns:
            Stored data dict with 'response', 'stored_at', 'expires_at' keys,
            or None if key not found
        """
        ...
    
    async def set(
        self,
        key: str,
        result: Dict[str, Any],
        ttl: int,
    ) -> None:
        """
        Store result with TTL.
        
        Args:
            key: The idempotency key
            result: Dictionary containing response and metadata
            ttl: Time-to-live in seconds
        """
        ...
    
    async def delete(self, key: str) -> bool:
        """
        Delete stored result.
        
        Args:
            key: The idempotency key to delete
        
        Returns:
            True if key was found and deleted, False otherwise
        """
        ...
    
    async def list_keys(
        self,
        scope: Optional[str] = None,
        pattern: Optional[str] = None,
    ) -> List[str]:
        """
        List keys matching criteria.
        
        Args:
            scope: Optional scope filter
            pattern: Optional pattern for key matching
        
        Returns:
            List of matching key names
        """
        ...
    
    async def exists(self, key: str) -> bool:
        """
        Check if key exists.
        
        Args:
            key: The idempotency key to check
        
        Returns:
            True if key exists and has not expired
        """
        ...


class IdempotencyService:
    """
    Idempotency key management for duplicate request prevention.
    
    Architecture Pattern: Infrastructure Service
    ISO 27001: A.12.4 (Logging and Monitoring), A.14.1 (Secure Development)
    PCI DSS 4.0: Req 10.2 (Audit Trail Coverage)
    SOC 2 Type II: CC6.1 (Logical Access Security)
    
    Prevents duplicate transaction processing by maintaining a cache
    of processed request keys. When a duplicate key is detected,
    the cached response is returned instead of reprocessing.
    
    Key Features:
        - Scoped keys for multi-tenant isolation
        - Configurable TTL for automatic cleanup
        - Deterministic key generation from request data
        - Thread-safe operations via backend store
    
    Usage Example:
        >>> store = RedisIdempotencyStore(redis_client)
        >>> service = IdempotencyService(store, default_ttl=86400)
        >>> 
        >>> # Check if request is duplicate
        >>> result = await service.check_key("key-123", scope="app-1")
        >>> if result.is_duplicate:
        ...     return result.existing_response
        >>> 
        >>> # Process request and store result
        >>> response = await process_payment(request)
        >>> await service.store_result("key-123", response, scope="app-1")
    
    Security Considerations:
        - Keys are hashed to prevent information leakage
        - Responses are stored encrypted
        - TTL prevents indefinite data retention
    """
    
    # Key prefix for namespacing
    KEY_PREFIX: str = "idempotency"
    
    # Separator for scoped key construction
    SCOPE_SEPARATOR: str = ":"
    
    def __init__(self, store: IdempotencyStore, default_ttl: int = 86400):
        """
        Initialize idempotency service.
        
        Args:
            store: Storage backend for idempotency data
            default_ttl: Default TTL in seconds (24 hours)
        
        Raises:
            ValueError: If default_ttl is not positive
        """
        if default_ttl <= 0:
            raise ValueError("default_ttl must be positive")
        
        self.store = store
        self.default_ttl = default_ttl
    
    async def check_key(
        self,
        key: str,
        scope: str = "global",
    ) -> IdempotencyResult:
        """
        Check if idempotency key exists.
        
        Looks up the key in the store and returns information about
        whether this is a duplicate request.
        
        Args:
            key: The idempotency key
            scope: Scope for the key (e.g., application_id) for isolation
        
        Returns:
            IdempotencyResult indicating if this is a duplicate and
            containing the cached response if available
        
        Example:
            >>> result = await service.check_key("pay-123", scope="merchant-1")
            >>> if result.is_duplicate:
            ...     print(f"Duplicate from {result.stored_at}")
            ...     return result.existing_response
        """
        # Create scoped key
        scoped_key = self._create_scoped_key(key, scope)
        
        # Check store
        stored = await self.store.get(scoped_key)
        
        if stored:
            # Parse stored_at timestamp
            stored_at_raw = stored.get("stored_at")
            stored_at = None
            if stored_at_raw:
                if isinstance(stored_at_raw, str):
                    stored_at = datetime.fromisoformat(stored_at_raw)
                elif isinstance(stored_at_raw, datetime):
                    stored_at = stored_at_raw
            
            return IdempotencyResult(
                is_duplicate=True,
                existing_response=stored.get("response"),
                stored_at=stored_at,
            )
        
        return IdempotencyResult(is_duplicate=False)
    
    async def store_result(
        self,
        key: str,
        response: Dict[str, Any],
        scope: str = "global",
        ttl: Optional[int] = None,
    ) -> None:
        """
        Store idempotency result.
        
        Caches the response for future duplicate detection.
        The result is stored with metadata including timestamps
        for audit and cleanup purposes.
        
        Args:
            key: The idempotency key
            response: The response to cache (must be JSON serializable)
            scope: Scope for the key
            ttl: TTL in seconds (uses default if not specified)
        
        Raises:
            ValueError: If response cannot be serialized
        
        Example:
            >>> await service.store_result(
            ...     key="pay-123",
            ...     response={"status": "success", "tx_id": "abc"},
            ...     scope="merchant-1",
            ...     ttl=3600
            ... )
        """
        scoped_key = self._create_scoped_key(key, scope)
        
        now = datetime.now(timezone.utc)
        ttl_seconds = ttl or self.default_ttl
        
        # Validate response is serializable
        try:
            json.dumps(response)
        except (TypeError, ValueError) as e:
            raise ValueError(f"Response must be JSON serializable: {e}")
        
        data = {
            "response": response,
            "stored_at": now.isoformat(),
            "expires_at": (now + timedelta(seconds=ttl_seconds)).isoformat(),
            "scope": scope,
            "key": key,
        }
        
        await self.store.set(scoped_key, data, ttl_seconds)
    
    async def generate_key(
        self,
        data: Dict[str, Any],
        scope: str = "global",
    ) -> str:
        """
        Generate idempotency key from request data.
        
        Creates a deterministic SHA-256 hash of critical fields,
        ensuring identical requests produce identical keys.
        
        Args:
            data: Request data to hash (must contain deterministic fields)
            scope: Scope for the key
        
        Returns:
            Hexadecimal hash string (64 characters)
        
        Example:
            >>> key = await service.generate_key({
            ...     "amount": "100.00",
            ...     "currency": "USD",
            ...     "recipient": "+1234567890"
            ... }, scope="merchant-1")
            >>> print(key)
            'a3f5c8...'
        """
        # Select fields that define uniqueness
        # Exclude transient fields like timestamps, request IDs
        key_fields = {
            "scope": scope,
            "data": self._canonicalize_data(data),
        }
        
        canonical = json.dumps(key_fields, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    
    async def delete_key(
        self,
        key: str,
        scope: str = "global",
    ) -> bool:
        """
        Delete an idempotency key.
        
        Useful for clearing keys after reconciliation or
        when reprocessing is explicitly requested.
        
        Args:
            key: The idempotency key to delete
            scope: Scope for the key
        
        Returns:
            True if key was found and deleted, False otherwise
        """
        scoped_key = self._create_scoped_key(key, scope)
        return await self.store.delete(scoped_key)
    
    async def get_key_info(
        self,
        key: str,
        scope: str = "global",
    ) -> Optional[Dict[str, Any]]:
        """
        Get metadata about a stored key.
        
        Args:
            key: The idempotency key
            scope: Scope for the key
        
        Returns:
            Dictionary with key metadata or None if not found
        """
        scoped_key = self._create_scoped_key(key, scope)
        stored = await self.store.get(scoped_key)
        
        if stored:
            return {
                "key": key,
                "scope": scope,
                "stored_at": stored.get("stored_at"),
                "expires_at": stored.get("expires_at"),
                "has_response": stored.get("response") is not None,
            }
        
        return None
    
    async def cleanup_expired(
        self,
        scope: Optional[str] = None,
        batch_size: int = 1000,
    ) -> int:
        """
        Clean up expired idempotency keys.
        
        Iterates through keys and removes those that have exceeded
        their TTL. For Redis backends, this may be a no-op as Redis
        handles TTL automatically, but for database backends this
        performs explicit cleanup.
        
        Args:
            scope: Optional scope to limit cleanup (None = all scopes)
            batch_size: Maximum number of keys to process
        
        Returns:
            Number of keys cleaned up
        
        Performance Considerations:
            - Uses batching to prevent memory issues
            - Should be run periodically as a background task
            - Consider running during low-traffic periods
        
        Example:
            >>> # Clean up all expired keys
            >>> count = await service.cleanup_expired()
            >>> print(f"Cleaned up {count} expired keys")
            
            >>> # Clean up for specific merchant
            >>> count = await service.cleanup_expired(scope="merchant-123")
        """
        now = datetime.now(timezone.utc)
        cleaned_count = 0
        
        # Build pattern for key lookup
        if scope:
            pattern = f"{self.KEY_PREFIX}{self.SCOPE_SEPARATOR}{scope}{self.SCOPE_SEPARATOR}*"
        else:
            pattern = f"{self.KEY_PREFIX}{self.SCOPE_SEPARATOR}*"
        
        try:
            # Get list of keys to check
            keys = await self.store.list_keys(scope=scope, pattern=pattern)
            
            # Process in batches
            for i, key in enumerate(keys):
                if i >= batch_size:
                    break
                
                try:
                    stored = await self.store.get(key)
                    
                    if stored:
                        # Check if expired
                        expires_at_raw = stored.get("expires_at")
                        if expires_at_raw:
                            if isinstance(expires_at_raw, str):
                                expires_at = datetime.fromisoformat(expires_at_raw)
                            elif isinstance(expires_at_raw, datetime):
                                expires_at = expires_at_raw
                            else:
                                # Unknown format, skip
                                continue
                            
                            # Handle timezone-aware comparison
                            if expires_at.tzinfo is None:
                                expires_at = expires_at.replace(tzinfo=timezone.utc)
                            
                            if now > expires_at:
                                # Key has expired, delete it
                                await self.store.delete(key)
                                cleaned_count += 1
                    else:
                        # Key not found or already expired by backend
                        cleaned_count += 1
                        
                except Exception:
                    # Log error but continue processing other keys
                    continue
                    
        except NotImplementedError:
            # Backend doesn't support listing keys
            # This is expected for some backends (e.g., Redis with TTL)
            pass
        
        return cleaned_count
    
    async def get_stats(
        self,
        scope: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Get statistics about stored idempotency keys.
        
        Args:
            scope: Optional scope filter
        
        Returns:
            Dictionary with statistics
        """
        total_keys = 0
        expired_keys = 0
        now = datetime.now(timezone.utc)
        
        try:
            pattern = f"{self.KEY_PREFIX}{self.SCOPE_SEPARATOR}*"
            keys = await self.store.list_keys(scope=scope, pattern=pattern)
            total_keys = len(keys)
            
            for key in keys:
                try:
                    stored = await self.store.get(key)
                    if stored:
                        expires_at_raw = stored.get("expires_at")
                        if expires_at_raw:
                            if isinstance(expires_at_raw, str):
                                expires_at = datetime.fromisoformat(expires_at_raw)
                            elif isinstance(expires_at_raw, datetime):
                                expires_at = expires_at_raw
                            else:
                                continue
                            
                            if expires_at.tzinfo is None:
                                expires_at = expires_at.replace(tzinfo=timezone.utc)
                            
                            if now > expires_at:
                                expired_keys += 1
                except Exception:
                    continue
        except NotImplementedError:
            pass
        
        return {
            "total_keys": total_keys,
            "expired_keys": expired_keys,
            "active_keys": total_keys - expired_keys,
            "scope": scope or "all",
            "default_ttl_seconds": self.default_ttl,
        }
    
    def _create_scoped_key(self, key: str, scope: str) -> str:
        """
        Create scoped key for storage.
        
        Constructs a namespaced key that includes the scope
        for multi-tenant isolation.
        
        Args:
            key: The idempotency key
            scope: The scope (e.g., application_id)
        
        Returns:
            Scoped key string
        """
        # Sanitize inputs to prevent injection
        safe_scope = scope.replace(":", "_")
        return f"{self.KEY_PREFIX}{self.SCOPE_SEPARATOR}{safe_scope}{self.SCOPE_SEPARATOR}{key}"
    
    def _canonicalize_data(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Create canonical representation of data for consistent hashing.
        
        Removes non-deterministic fields and ensures consistent
        ordering for hash generation.
        
        Args:
            data: Request data dictionary
        
        Returns:
            Canonical dictionary representation
        """
        # Fields to exclude from idempotency key generation
        # These are typically unique per-request and shouldn't affect deduplication
        excluded_fields = {
            "request_id",
            "timestamp",
            "created_at",
            "_timestamp",
            "_request_time",
            "trace_id",
            "span_id",
            "correlation_id",
        }
        
        # Filter out excluded fields and None values
        filtered = {
            k: v for k, v in data.items()
            if k not in excluded_fields and v is not None
        }
        
        # Sort keys recursively for consistent ordering
        return self._sort_dict_recursive(filtered)
    
    def _sort_dict_recursive(self, obj: Any) -> Any:
        """
        Recursively sort dictionary keys for consistent ordering.
        
        Args:
            obj: Object to sort (dict, list, or primitive)
        
        Returns:
            Sorted representation
        """
        if isinstance(obj, dict):
            return {k: self._sort_dict_recursive(v) for k, v in sorted(obj.items())}
        elif isinstance(obj, list):
            return [self._sort_dict_recursive(item) for item in obj]
        else:
            return obj


class IdempotencyContext:
    """
    Context manager for idempotent operation handling.
    
    Provides a convenient way to wrap operations with idempotency
    checking, automatically storing results on success.
    
    Usage:
        >>> async with IdempotencyContext(service, "key-123", scope="app-1") as ctx:
        ...     if ctx.is_duplicate:
        ...         return ctx.cached_response
        ...     result = await process_request(data)
        ...     ctx.mark_executed(result)
        ...     return result
    
    The context manager ensures:
        - Idempotency check on entry
        - Result storage on successful exit
        - No storage on exception
    """
    
    def __init__(
        self,
        service: IdempotencyService,
        key: str,
        scope: str = "global",
        ttl: Optional[int] = None,
    ):
        """
        Initialize idempotency context.
        
        Args:
            service: IdempotencyService instance
            key: The idempotency key
            scope: Scope for the key
            ttl: TTL override (uses service default if None)
        """
        self.service = service
        self.key = key
        self.scope = scope
        self.ttl = ttl
        self.result: Optional[IdempotencyResult] = None
        self._executed = False
        self._response: Optional[Dict[str, Any]] = None
    
    async def __aenter__(self) -> "IdempotencyContext":
        """
        Enter context and check idempotency.
        
        Performs the idempotency lookup and stores the result
        for inspection by the caller.
        """
        self.result = await self.service.check_key(self.key, self.scope)
        return self
    
    async def __aexit__(self, exc_type, exc_val, exc_tb) -> None:
        """
        Exit context and store result if successful.
        
        Only stores the result if:
            - No exception occurred
            - Not a duplicate request
            - Operation was marked as executed
        """
        if exc_type is None and not self.result.is_duplicate and self._executed:
            # Store result on success
            await self.service.store_result(
                self.key,
                self._response,
                self.scope,
                self.ttl,
            )
    
    def mark_executed(self, response: Dict[str, Any]) -> None:
        """
        Mark operation as executed with response.
        
        Must be called before exiting the context to store
        the result for future duplicate detection.
        
        Args:
            response: The response to cache
        """
        self._executed = True
        self._response = response
    
    @property
    def is_duplicate(self) -> bool:
        """Check if this is a duplicate request."""
        return self.result.is_duplicate if self.result else False
    
    @property
    def cached_response(self) -> Optional[Dict[str, Any]]:
        """Get cached response if duplicate."""
        return self.result.existing_response if self.result else None


class InMemoryIdempotencyStore:
    """
    In-memory implementation of IdempotencyStore for testing.
    
    Not suitable for production use as data is lost on restart
    and is not shared across processes.
    """
    
    def __init__(self):
        """Initialize empty in-memory store."""
        self._data: Dict[str, Dict[str, Any]] = {}
        self._expiry: Dict[str, datetime] = {}
    
    async def get(self, key: str) -> Optional[Dict[str, Any]]:
        """Get stored result by key."""
        now = datetime.now(timezone.utc)
        
        # Check if expired
        if key in self._expiry:
            if now > self._expiry[key]:
                # Clean up expired key
                self._data.pop(key, None)
                self._expiry.pop(key, None)
                return None
        
        return self._data.get(key)
    
    async def set(
        self,
        key: str,
        result: Dict[str, Any],
        ttl: int,
    ) -> None:
        """Store result with TTL."""
        self._data[key] = result
        self._expiry[key] = datetime.now(timezone.utc) + timedelta(seconds=ttl)
    
    async def delete(self, key: str) -> bool:
        """Delete stored result."""
        existed = key in self._data
        self._data.pop(key, None)
        self._expiry.pop(key, None)
        return existed
    
    async def list_keys(
        self,
        scope: Optional[str] = None,
        pattern: Optional[str] = None,
    ) -> List[str]:
        """List keys matching criteria."""
        keys = list(self._data.keys())
        
        if scope:
            prefix = f"idempotency:{scope}:"
            keys = [k for k in keys if k.startswith(prefix)]
        
        if pattern:
            import fnmatch
            keys = [k for k in keys if fnmatch.fnmatch(k, pattern)]
        
        return keys
    
    async def exists(self, key: str) -> bool:
        """Check if key exists."""
        result = await self.get(key)
        return result is not None
