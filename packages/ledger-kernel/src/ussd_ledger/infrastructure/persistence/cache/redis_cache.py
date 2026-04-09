"""Redis caching layer for frequently accessed data.

Provides:
- Account caching
- Transaction caching  
- Session caching
- Configuration caching
- Rate limiting counters
- Distributed locking

Features:
- TTL-based expiration
- Circuit breaker for Redis failures
- Compression for large values
- Serialization with msgpack
- Metrics and monitoring

Author: Eng. llunzwe
"""

import hashlib
import json
import logging
import pickle
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple, Union
from functools import wraps

from ussd_ledger.config import get_settings

logger = logging.getLogger(__name__)


class CircuitBreaker:
    """Circuit breaker for Redis failures."""
    
    def __init__(
        self,
        failure_threshold: int = 5,
        recovery_timeout: float = 30.0,
    ):
        self.failure_threshold = failure_threshold
        self.recovery_timeout = recovery_timeout
        self.failures = 0
        self.last_failure_time: Optional[float] = None
        self.state = "closed"  # closed, open, half_open
    
    def record_success(self):
        """Record a successful operation."""
        self.failures = 0
        self.state = "closed"
    
    def record_failure(self):
        """Record a failed operation."""
        self.failures += 1
        self.last_failure_time = time.time()
        
        if self.failures >= self.failure_threshold:
            self.state = "open"
            logger.error(f"Circuit breaker opened for Redis after {self.failures} failures")
    
    def can_execute(self) -> bool:
        """Check if operation can be executed."""
        if self.state == "closed":
            return True
        
        if self.state == "open":
            # Check if recovery timeout has passed
            if self.last_failure_time:
                elapsed = time.time() - self.last_failure_time
                if elapsed >= self.recovery_timeout:
                    self.state = "half_open"
                    return True
            return False
        
        return True  # half_open


@dataclass
class CacheConfig:
    """Cache configuration."""
    
    default_ttl: int = 300  # 5 minutes
    max_key_length: int = 250
    compression_threshold: int = 1024  # Compress values larger than 1KB
    compression_level: int = 6
    namespace: str = "ussd"


class RedisCache:
    """
    Redis cache manager with advanced features.
    
    Example:
        ```python
        cache = RedisCache(redis_client)
        
        # Get or compute
        value = await cache.get_or_set(
            "account:123",
            compute_func=lambda: fetch_account("123"),
            ttl=300,
        )
        
        # Decorator
        @cache.cached(ttl=600)
        async def get_account(account_id: str):
            return await fetch_account(account_id)
        ```
    """
    
    def __init__(
        self,
        redis_client: Optional[Any] = None,
        config: Optional[CacheConfig] = None,
    ):
        """
        Initialize cache.
        
        Args:
            redis_client: Redis client (aioredis)
            config: Cache configuration
        """
        self.redis = redis_client
        self.config = config or CacheConfig()
        self.circuit_breaker = CircuitBreaker()
        self._metrics = {
            "hits": 0,
            "misses": 0,
            "errors": 0,
            "bytes_saved": 0,
        }
        
        if not self.redis:
            logger.warning("No Redis client provided, caching disabled")
    
    def _make_key(self, key: str) -> str:
        """Create namespaced cache key."""
        namespaced = f"{self.config.namespace}:{key}"
        
        # Hash if too long
        if len(namespaced) > self.config.max_key_length:
            key_hash = hashlib.sha256(namespaced.encode()).hexdigest()[:32]
            namespaced = f"{self.config.namespace}:hash:{key_hash}"
        
        return namespaced
    
    def _serialize(self, value: Any) -> bytes:
        """Serialize value to bytes."""
        # Use pickle for complex objects
        data = pickle.dumps(value, protocol=pickle.HIGHEST_PROTOCOL)
        
        # Compress if large
        if len(data) > self.config.compression_threshold:
            try:
                import zlib
                compressed = zlib.compress(data, level=self.config.compression_level)
                # Only use compression if it actually reduces size
                if len(compressed) < len(data):
                    data = b"\x01" + compressed  # \x01 prefix indicates compressed
                    self._metrics["bytes_saved"] += len(data) - len(compressed)
                else:
                    data = b"\x00" + data  # \x00 prefix indicates uncompressed
            except ImportError:
                data = b"\x00" + data
        else:
            data = b"\x00" + data
        
        return data
    
    def _deserialize(self, data: bytes) -> Any:
        """Deserialize bytes to value."""
        if not data:
            return None
        
        # Check compression prefix
        is_compressed = data[0] == 1
        data = data[1:]
        
        if is_compressed:
            try:
                import zlib
                data = zlib.decompress(data)
            except Exception as e:
                logger.error(f"Failed to decompress cache data: {e}")
                return None
        
        return pickle.loads(data)
    
    async def get(self, key: str) -> Optional[Any]:
        """Get value from cache."""
        if not self.redis or not self.circuit_breaker.can_execute():
            return None
        
        try:
            cache_key = self._make_key(key)
            data = await self.redis.get(cache_key)
            
            if data is None:
                self._metrics["misses"] += 1
                return None
            
            self._metrics["hits"] += 1
            self.circuit_breaker.record_success()
            return self._deserialize(data)
            
        except Exception as e:
            logger.error(f"Cache get error: {e}")
            self.circuit_breaker.record_failure()
            self._metrics["errors"] += 1
            return None
    
    async def set(
        self,
        key: str,
        value: Any,
        ttl: Optional[int] = None,
    ) -> bool:
        """Set value in cache."""
        if not self.redis or not self.circuit_breaker.can_execute():
            return False
        
        try:
            cache_key = self._make_key(key)
            data = self._serialize(value)
            
            ttl = ttl or self.config.default_ttl
            
            await self.redis.setex(cache_key, ttl, data)
            self.circuit_breaker.record_success()
            return True
            
        except Exception as e:
            logger.error(f"Cache set error: {e}")
            self.circuit_breaker.record_failure()
            self._metrics["errors"] += 1
            return False
    
    async def delete(self, key: str) -> bool:
        """Delete value from cache."""
        if not self.redis:
            return False
        
        try:
            cache_key = self._make_key(key)
            result = await self.redis.delete(cache_key)
            return result > 0
        except Exception as e:
            logger.error(f"Cache delete error: {e}")
            return False
    
    async def delete_pattern(self, pattern: str) -> int:
        """Delete all keys matching pattern."""
        if not self.redis:
            return 0
        
        try:
            full_pattern = self._make_key(pattern)
            keys = await self.redis.keys(full_pattern)
            if keys:
                return await self.redis.delete(*keys)
            return 0
        except Exception as e:
            logger.error(f"Cache delete_pattern error: {e}")
            return 0
    
    async def get_or_set(
        self,
        key: str,
        compute_func,
        ttl: Optional[int] = None,
        *args,
        **kwargs,
    ) -> Any:
        """
        Get from cache or compute and store.
        
        Args:
            key: Cache key
            compute_func: Function to compute value if not cached
            ttl: Time to live in seconds
            *args, **kwargs: Arguments for compute_func
            
        Returns:
            Cached or computed value
        """
        # Try cache first
        value = await self.get(key)
        if value is not None:
            return value
        
        # Compute value
        try:
            if callable(compute_func):
                value = await compute_func(*args, **kwargs)
            else:
                value = compute_func
        except Exception as e:
            logger.error(f"Compute function failed: {e}")
            raise
        
        # Store in cache
        await self.set(key, value, ttl)
        
        return value
    
    async def exists(self, key: str) -> bool:
        """Check if key exists in cache."""
        if not self.redis:
            return False
        
        try:
            cache_key = self._make_key(key)
            return await self.redis.exists(cache_key) > 0
        except Exception:
            return False
    
    async def ttl(self, key: str) -> int:
        """Get remaining TTL for key."""
        if not self.redis:
            return -2
        
        try:
            cache_key = self._make_key(key)
            return await self.redis.ttl(cache_key)
        except Exception:
            return -2
    
    async def increment(self, key: str, amount: int = 1) -> int:
        """Atomic increment operation."""
        if not self.redis:
            return 0
        
        try:
            cache_key = self._make_key(key)
            return await self.redis.incrby(cache_key, amount)
        except Exception as e:
            logger.error(f"Cache increment error: {e}")
            return 0
    
    async def decrement(self, key: str, amount: int = 1) -> int:
        """Atomic decrement operation."""
        return await self.increment(key, -amount)
    
    def cached(
        self,
        ttl: Optional[int] = None,
        key_prefix: Optional[str] = None,
    ):
        """
        Decorator to cache function results.
        
        Args:
            ttl: Cache TTL in seconds
            key_prefix: Prefix for cache key
            
        Returns:
            Decorator function
        """
        def decorator(func):
            @wraps(func)
            async def wrapper(*args, **kwargs):
                # Build cache key
                prefix = key_prefix or func.__name__
                key_parts = [prefix]
                
                # Add args to key (use repr for hashable args)
                for arg in args[1:] if args else []:  # Skip self
                    key_parts.append(str(hash(repr(arg))))
                
                # Add kwargs to key
                for k, v in sorted(kwargs.items()):
                    key_parts.append(f"{k}={hash(repr(v))}")
                
                cache_key = ":".join(key_parts)
                
                # Use get_or_set
                return await self.get_or_set(
                    cache_key,
                    lambda: func(*args, **kwargs),
                    ttl,
                )
            
            # Add cache management methods
            wrapper.cache_delete = lambda: self.delete_pattern(f"{key_prefix or func.__name__}:*")
            
            return wrapper
        return decorator
    
    async def acquire_lock(
        self,
        lock_name: str,
        timeout: int = 10,
        blocking: bool = True,
        blocking_timeout: Optional[int] = None,
    ) -> bool:
        """
        Acquire distributed lock.
        
        Args:
            lock_name: Name of lock
            timeout: Lock timeout in seconds
            blocking: Wait for lock
            blocking_timeout: Max time to wait
            
        Returns:
            True if lock acquired
        """
        if not self.redis:
            return True  # No Redis, no locking
        
        try:
            lock_key = self._make_key(f"lock:{lock_name}")
            lock_value = str(time.time())
            
            # Try to acquire with NX (only if not exists)
            acquired = await self.redis.set(
                lock_key,
                lock_value,
                nx=True,
                ex=timeout,
            )
            
            if acquired:
                return True
            
            if not blocking:
                return False
            
            # Wait for lock
            start = time.time()
            while blocking_timeout is None or (time.time() - start) < blocking_timeout:
                await asyncio.sleep(0.1)
                acquired = await self.redis.set(
                    lock_key,
                    lock_value,
                    nx=True,
                    ex=timeout,
                )
                if acquired:
                    return True
            
            return False
            
        except Exception as e:
            logger.error(f"Lock acquisition error: {e}")
            return False
    
    async def release_lock(self, lock_name: str) -> bool:
        """Release distributed lock."""
        if not self.redis:
            return True
        
        try:
            lock_key = self._make_key(f"lock:{lock_name}")
            return await self.delete(lock_key)
        except Exception as e:
            logger.error(f"Lock release error: {e}")
            return False
    
    def get_metrics(self) -> Dict[str, Any]:
        """Get cache metrics."""
        total = self._metrics["hits"] + self._metrics["misses"]
        hit_rate = self._metrics["hits"] / total if total > 0 else 0
        
        return {
            **self._metrics,
            "hit_rate": hit_rate,
            "total_requests": total,
        }
    
    async def clear(self) -> bool:
        """Clear all cache entries for namespace."""
        if not self.redis:
            return False
        
        try:
            pattern = self._make_key("*")
            keys = await self.redis.keys(pattern)
            if keys:
                await self.redis.delete(*keys)
            return True
        except Exception as e:
            logger.error(f"Cache clear error: {e}")
            return False


# Domain-specific cache managers
class AccountCache:
    """Cache manager for account data."""
    
    def __init__(self, cache: RedisCache):
        self.cache = cache
        self.ttl = 300  # 5 minutes
    
    def _key(self, account_id: str) -> str:
        return f"account:{account_id}"
    
    def _msisdn_key(self, msisdn: str) -> str:
        return f"account:msisdn:{msisdn}"
    
    async def get(self, account_id: str):
        return await self.cache.get(self._key(account_id))
    
    async def set(self, account_id: str, account_data):
        await self.cache.set(self._key(account_id), account_data, self.ttl)
    
    async def delete(self, account_id: str):
        await self.cache.delete(self._key(account_id))
    
    async def get_by_msisdn(self, msisdn: str):
        return await self.cache.get(self._msisdn_key(msisdn))
    
    async def set_by_msisdn(self, msisdn: str, account_data):
        await self.cache.set(self._msisdn_key(msisdn), account_data, self.ttl)


class TransactionCache:
    """Cache manager for transaction data."""
    
    def __init__(self, cache: RedisCache):
        self.cache = cache
        self.ttl = 60  # 1 minute for mutable data
        self.immutable_ttl = 3600  # 1 hour for immutable data
    
    def _key(self, transaction_id: str) -> str:
        return f"transaction:{transaction_id}"
    
    def _ref_key(self, transaction_ref: str) -> str:
        return f"transaction:ref:{transaction_ref}"
    
    async def get(self, transaction_id: str):
        return await self.cache.get(self._key(transaction_id))
    
    async def set(self, transaction_id: str, transaction_data, is_confirmed: bool = False):
        ttl = self.immutable_ttl if is_confirmed else self.ttl
        await self.cache.set(self._key(transaction_id), transaction_data, ttl)
    
    async def get_by_ref(self, transaction_ref: str):
        return await self.cache.get(self._ref_key(transaction_ref))
    
    async def set_by_ref(self, transaction_ref: str, transaction_id: str):
        await self.cache.set(self._ref_key(transaction_ref), transaction_id, self.immutable_ttl)


class SessionCache:
    """Cache manager for USSD sessions."""
    
    def __init__(self, cache: RedisCache):
        self.cache = cache
        self.ttl = 900  # 15 minutes (matches session timeout)
    
    def _key(self, session_id: str) -> str:
        return f"session:{session_id}"
    
    def _msisdn_key(self, msisdn: str) -> str:
        return f"session:msisdn:{msisdn}"
    
    async def get(self, session_id: str):
        return await self.cache.get(self._key(session_id))
    
    async def set(self, session_id: str, session_data):
        await self.cache.set(self._key(session_id), session_data, self.ttl)
    
    async def delete(self, session_id: str):
        await self.cache.delete(self._key(session_id))
    
    async def count_by_msisdn(self, msisdn: str) -> int:
        """Count active sessions for MSISDN."""
        count = await self.cache.get(self._msisdn_key(msisdn))
        return count or 0
    
    async def increment_msisdn(self, msisdn: str) -> int:
        return await self.cache.increment(self._msisdn_key(msisdn))
    
    async def decrement_msisdn(self, msisdn: str) -> int:
        return await self.cache.decrement(self._msisdn_key(msisdn))


# Convenience function
async def get_cache() -> RedisCache:
    """Get configured cache instance."""
    from redis.asyncio import Redis
    
    settings = get_settings()
    
    try:
        redis_client = Redis.from_url(
            str(settings.redis.url),
            max_connections=settings.redis.pool_size,
            decode_responses=False,  # We handle serialization ourselves
        )
        return RedisCache(redis_client)
    except Exception as e:
        logger.error(f"Failed to connect to Redis: {e}")
        return RedisCache(None)  # Return cache with no backend (pass-through)
