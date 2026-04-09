"""
================================================================================
MODULE: rate_limit
PURPOSE: Rate limiting middleware for FastAPI with multiple strategies
SCOPE: ISO 27001, PCI DSS 4.0, GDPR, SOC 2 Type II
AUTHOR: USSD Platform Team
VERSION: 1.0.0
DATE: 2026-04-08
REVIEW CYCLE: Quarterly

DEPENDENCIES:
    - fastapi
    - redis (optional, for distributed limiting)
    - dataclasses

SECURITY CLASSIFICATION: Internal

Provides configurable rate limiting with multiple strategies:
- Fixed window: Simple counter-based limiting
- Sliding window: More precise limiting with time windows
- Token bucket: Burst-friendly limiting

Storage backends:
- Redis: Distributed rate limiting (production)
- In-memory: Single-instance limiting (development only)

Compliance: ISO 27001 A.12.1.3 (Capacity Management)
================================================================================
"""

import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Dict, Optional, Union
from functools import wraps

from fastapi import HTTPException, Request, status
from fastapi.responses import JSONResponse


class RateLimitStrategy(Enum):
    """Rate limiting strategies."""
    
    FIXED_WINDOW = "fixed_window"      # Simple counter reset on window boundary
    SLIDING_WINDOW = "sliding_window"  # Precise per-request window
    TOKEN_BUCKET = "token_bucket"      # Burst-friendly with refill rate


@dataclass
class RateLimitConfig:
    """Rate limit configuration."""
    
    requests: int = 100                # Number of requests allowed
    window: int = 60                   # Window in seconds
    strategy: RateLimitStrategy = RateLimitStrategy.SLIDING_WINDOW
    key_func: Optional[Callable[[Request], str]] = None  # Custom key function
    per_path: bool = True              # Apply per-path or globally
    
    # Token bucket specific
    burst_size: Optional[int] = None   # Maximum burst (defaults to requests)
    refill_rate: Optional[float] = None  # Tokens per second


@dataclass
class RateLimitState:
    """Internal state for rate limiting."""
    
    count: int = 0
    window_start: float = field(default_factory=time.time)
    tokens: float = 0.0
    last_request: float = field(default_factory=time.time)


class RateLimiter:
    """
    Rate limiter with multiple storage backends.
    
    Example:
        ```python
        limiter = RateLimiter(redis_client=redis)
        
        @app.get("/api/data")
        @limiter.limit(requests=10, window=60)
        async def get_data():
            return {"data": "value"}
        ```
    """
    
    def __init__(
        self,
        redis_client: Optional[Any] = None,
        default_config: Optional[RateLimitConfig] = None,
    ):
        """
        Initialize rate limiter.
        
        Args:
            redis_client: Redis client for distributed rate limiting
            default_config: Default rate limit configuration
        """
        self.redis = redis_client
        self.default_config = default_config or RateLimitConfig()
        self._memory_storage: Dict[str, RateLimitState] = {}
        
        # Use in-memory storage if no Redis
        if not self.redis:
            import logging
            logging.getLogger(__name__).warning(
                "No Redis client provided, using in-memory rate limiting (not suitable for production)"
            )
    
    def _get_key(
        self,
        request: Request,
        config: RateLimitConfig,
        custom_key: Optional[str] = None,
    ) -> str:
        """Generate rate limit key for request."""
        if custom_key:
            return f"ratelimit:{custom_key}"
        
        if config.key_func:
            identifier = config.key_func(request)
        else:
            # Default: use client IP
            identifier = request.client.host if request.client else "unknown"
        
        path = request.url.path if config.per_path else "global"
        return f"ratelimit:{identifier}:{path}"
    
    async def _check_fixed_window(
        self,
        key: str,
        config: RateLimitConfig,
    ) -> tuple[bool, Dict[str, Any]]:
        """Check rate limit using fixed window strategy."""
        now = time.time()
        window_start = now - (now % config.window)
        window_key = f"{key}:{int(window_start)}"
        
        if self.redis:
            # Redis-based fixed window
            pipe = self.redis.pipeline()
            pipe.incr(window_key)
            pipe.expire(window_key, config.window)
            results = await pipe.execute()
            count = results[0]
        else:
            # Memory-based fixed window
            if window_key not in self._memory_storage:
                self._memory_storage[window_key] = RateLimitState(
                    count=0,
                    window_start=window_start,
                )
            self._memory_storage[window_key].count += 1
            count = self._memory_storage[window_key].count
            
            # Cleanup old windows
            self._cleanup_old_windows(config.window)
        
        remaining = max(0, config.requests - count)
        reset_time = window_start + config.window
        
        return count <= config.requests, {
            "limit": config.requests,
            "remaining": remaining,
            "reset": int(reset_time),
            "window": config.window,
        }
    
    async def _check_sliding_window(
        self,
        key: str,
        config: RateLimitConfig,
    ) -> tuple[bool, Dict[str, Any]]:
        """Check rate limit using sliding window strategy."""
        now = time.time()
        window_start = now - config.window
        
        if self.redis:
            # Redis-based sliding window using sorted set
            # Remove old entries
            await self.redis.zremrangebyscore(key, 0, window_start)
            
            # Count current entries
            count = await self.redis.zcard(key)
            
            # Add current request
            await self.redis.zadd(key, {str(now): now})
            await self.redis.expire(key, config.window)
        else:
            # Memory-based sliding window
            if key not in self._memory_storage:
                self._memory_storage[key] = RateLimitState()
            
            state = self._memory_storage[key]
            
            # Reset if window expired
            if now - state.window_start > config.window:
                state.count = 0
                state.window_start = now
            
            count = state.count + 1
            state.count = count
            state.last_request = now
        
        remaining = max(0, config.requests - count)
        reset_time = now + config.window
        
        return count <= config.requests, {
            "limit": config.requests,
            "remaining": remaining,
            "reset": int(reset_time),
            "window": config.window,
        }
    
    async def _check_token_bucket(
        self,
        key: str,
        config: RateLimitConfig,
    ) -> tuple[bool, Dict[str, Any]]:
        """Check rate limit using token bucket strategy."""
        now = time.time()
        
        burst = config.burst_size or config.requests
        refill_rate = config.refill_rate or (config.requests / config.window)
        
        if self.redis:
            # Redis-based token bucket using hash
            bucket_key = f"{key}:bucket"
            
            # Get current bucket state
            bucket = await self.redis.hgetall(bucket_key)
            
            if not bucket:
                tokens = burst - 1  # Consume one token
                last_update = now
            else:
                tokens = float(bucket.get(b"tokens", burst))
                last_update = float(bucket.get(b"last_update", now))
                
                # Refill tokens
                elapsed = now - last_update
                tokens = min(burst, tokens + elapsed * refill_rate)
                
                # Consume token
                tokens -= 1
            
            # Save bucket state
            await self.redis.hmset(bucket_key, {
                "tokens": tokens,
                "last_update": now,
            })
            await self.redis.expire(bucket_key, config.window)
        else:
            # Memory-based token bucket
            if key not in self._memory_storage:
                self._memory_storage[key] = RateLimitState(tokens=burst)
            
            state = self._memory_storage[key]
            
            # Refill tokens
            elapsed = now - state.last_request
            state.tokens = min(burst, state.tokens + elapsed * refill_rate)
            state.last_request = now
            
            # Consume token
            state.tokens -= 1
            tokens = state.tokens
        
        remaining = max(0, int(tokens))
        reset_time = now + (1 / refill_rate) if tokens < burst else now
        
        return tokens >= 0, {
            "limit": burst,
            "remaining": remaining,
            "reset": int(reset_time),
            "window": config.window,
        }
    
    async def is_allowed(
        self,
        request: Request,
        config: Optional[RateLimitConfig] = None,
        custom_key: Optional[str] = None,
    ) -> tuple[bool, Dict[str, Any]]:
        """
        Check if request is allowed within rate limit.
        
        Args:
            request: FastAPI request
            config: Rate limit config (uses default if not provided)
            custom_key: Custom rate limit key
            
        Returns:
            Tuple of (allowed, headers_dict)
        """
        config = config or self.default_config
        key = self._get_key(request, config, custom_key)
        
        if config.strategy == RateLimitStrategy.FIXED_WINDOW:
            return await self._check_fixed_window(key, config)
        elif config.strategy == RateLimitStrategy.TOKEN_BUCKET:
            return await self._check_token_bucket(key, config)
        else:  # Default to sliding window
            return await self._check_sliding_window(key, config)
    
    def limit(
        self,
        requests: Optional[int] = None,
        window: Optional[int] = None,
        strategy: Optional[RateLimitStrategy] = None,
        key_func: Optional[Callable[[Request], str]] = None,
        per_path: Optional[bool] = None,
        custom_key: Optional[str] = None,
    ) -> Callable:
        """
        Decorator to apply rate limiting to a route.
        
        Args:
            requests: Number of requests allowed
            window: Time window in seconds
            strategy: Rate limiting strategy
            key_func: Custom key function
            per_path: Apply per-path or globally
            custom_key: Custom rate limit key
            
        Returns:
            Decorator function
        """
        def decorator(func: Callable) -> Callable:
            @wraps(func)
            async def wrapper(*args, **kwargs):
                # Find request in args/kwargs
                request = kwargs.get('request')
                if not request and args:
                    for arg in args:
                        if isinstance(arg, Request):
                            request = arg
                            break
                
                if not request:
                    # No request found, skip rate limiting
                    return await func(*args, **kwargs)
                
                # Build config
                config = RateLimitConfig(
                    requests=requests or self.default_config.requests,
                    window=window or self.default_config.window,
                    strategy=strategy or self.default_config.strategy,
                    key_func=key_func or self.default_config.key_func,
                    per_path=per_path if per_path is not None else self.default_config.per_path,
                )
                
                # Check rate limit
                allowed, headers = await self.is_allowed(request, config, custom_key)
                
                if not allowed:
                    raise HTTPException(
                        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                        detail="Rate limit exceeded. Please try again later.",
                        headers={
                            **headers,
                            "Retry-After": str(headers.get("reset", 60)),
                        },
                    )
                
                # Call the endpoint
                response = await func(*args, **kwargs)
                
                # Add rate limit headers to response
                if isinstance(response, JSONResponse):
                    response.headers.update(headers)
                
                return response
            
            return wrapper
        return decorator
    
    def _cleanup_old_windows(self, window_size: int):
        """Clean up expired window entries from memory."""
        now = time.time()
        cutoff = now - (window_size * 2)  # Keep 2 windows
        
        keys_to_remove = [
            key for key, state in self._memory_storage.items()
            if hasattr(state, 'window_start') and state.window_start < cutoff
        ]
        
        for key in keys_to_remove:
            del self._memory_storage[key]


class RateLimitMiddleware:
    """
    FastAPI middleware for global rate limiting.
    
    Example:
        ```python
        from fastapi import FastAPI
        
        app = FastAPI()
        limiter = RateLimiter(redis_client=redis)
        
        app.add_middleware(
            RateLimitMiddleware,
            limiter=limiter,
            config=RateLimitConfig(requests=100, window=60),
        )
        ```
    """
    
    def __init__(
        self,
        app,
        limiter: RateLimiter,
        config: Optional[RateLimitConfig] = None,
        exclude_paths: Optional[list] = None,
    ):
        """
        Initialize middleware.
        
        Args:
            app: FastAPI app
            limiter: RateLimiter instance
            config: Rate limit config
            exclude_paths: Paths to exclude from rate limiting
        """
        self.app = app
        self.limiter = limiter
        self.config = config or RateLimitConfig()
        self.exclude_paths = exclude_paths or ["/health", "/ready", "/live"]
    
    async def __call__(self, scope, receive, send):
        """ASGI middleware entry point."""
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        
        request = Request(scope, receive)
        path = request.url.path
        
        # Skip excluded paths
        if any(path.startswith(excluded) for excluded in self.exclude_paths):
            await self.app(scope, receive, send)
            return
        
        # Check rate limit
        allowed, headers = await self.limiter.is_allowed(request, self.config)
        
        if not allowed:
            response = JSONResponse(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                content={"detail": "Rate limit exceeded. Please try again later."},
                headers=headers,
            )
            await response(scope, receive, send)
            return
        
        # Add rate limit headers to response
        original_send = send
        
        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                headers_list = message.get("headers", [])
                for key, value in headers.items():
                    headers_list.append([key.encode(), str(value).encode()])
            await original_send(message)
        
        await self.app(scope, receive, send_with_headers)


# Convenience instances
_default_limiter: Optional[RateLimiter] = None


def get_default_limiter(redis_client: Optional[Any] = None) -> RateLimiter:
    """Get or create default rate limiter."""
    global _default_limiter
    if _default_limiter is None:
        _default_limiter = RateLimiter(redis_client=redis_client)
    return _default_limiter
