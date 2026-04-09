"""Africa's Talking Base Client.

Enterprise-grade HTTP client for all Africa's Talking APIs.

Supported APIs:
- USSD
- SMS
- WhatsApp
- Voice
- Airtime
- Payments

All AT services use the same authentication mechanism (API key + username).

Version: 1.0.0
Author: USSD Platform Team
"""

import asyncio
import base64
import hashlib
import hmac
import logging
from dataclasses import dataclass
from enum import Enum
from typing import Any, Callable, Dict, Optional, TypeVar, Union

import aiohttp
from aiohttp import ClientError, ClientResponseError

logger = logging.getLogger(__name__)

T = TypeVar("T")


class ATEnvironment(Enum):
    """Africa's Talking environment types."""
    SANDBOX = "sandbox"
    PRODUCTION = "production"


@dataclass(frozen=True)
class ATConfig:
    """Africa's Talking configuration."""
    api_key: str
    username: str
    environment: ATEnvironment


class CircuitBreaker:
    """
    Circuit breaker pattern for API resilience.
    
    Prevents cascading failures by stopping requests
to a failing service temporarily.
    """
    
    def __init__(
        self,
        failure_threshold: int = 5,
        recovery_timeout: float = 30.0,
        half_open_max_calls: int = 3
    ):
        self.failure_threshold = failure_threshold
        self.recovery_timeout = recovery_timeout
        self.half_open_max_calls = half_open_max_calls
        
        self._failures = 0
        self._last_failure_time: Optional[float] = None
        self._state = "closed"  # closed, open, half-open
        self._half_open_calls = 0
        self._lock = asyncio.Lock()
    
    async def call(self, func: Callable[..., T], *args, **kwargs) -> T:
        """Execute function with circuit breaker protection."""
        async with self._lock:
            if self._state == "open":
                if self._should_attempt_reset():
                    self._state = "half-open"
                    self._half_open_calls = 0
                else:
                    raise CircuitBreakerOpen("Circuit breaker is open")
            
            if self._state == "half-open":
                if self._half_open_calls >= self.half_open_max_calls:
                    raise CircuitBreakerOpen("Circuit breaker half-open limit reached")
                self._half_open_calls += 1
        
        try:
            result = await func(*args, **kwargs)
            await self._on_success()
            return result
        except Exception as e:
            await self._on_failure()
            raise
    
    def _should_attempt_reset(self) -> bool:
        """Check if enough time has passed to try recovery."""
        import time
        if self._last_failure_time is None:
            return True
        return (time.time() - self._last_failure_time) >= self.recovery_timeout
    
    async def _on_success(self):
        """Handle successful call."""
        async with self._lock:
            if self._state == "half-open":
                self._state = "closed"
                self._failures = 0
                self._half_open_calls = 0
                logger.info("Circuit breaker closed - service recovered")
    
    async def _on_failure(self):
        """Handle failed call."""
        import time
        async with self._lock:
            self._failures += 1
            self._last_failure_time = time.time()
            
            if self._failures >= self.failure_threshold:
                self._state = "open"
                logger.error(
                    f"Circuit breaker opened after {self._failures} failures"
                )


class CircuitBreakerOpen(Exception):
    """Raised when circuit breaker is open."""
    pass


class AfricaTalkingBaseClient:
    """
    Enterprise-grade HTTP client for Africa's Talking APIs.
    
    Features:
    - Automatic retries with exponential backoff
    - Circuit breaker for resilience
    - Connection pooling
    - Request/response logging
    - Metrics collection
    - Webhook signature verification
    
    Example:
        client = AfricaTalkingBaseClient(
            api_key="your_api_key",
            username="your_username",
            environment=ATEnvironment.PRODUCTION
        )
        
        result = await client.post("/version1/messaging", data={...})
    """
    
    # Base URLs
    SANDBOX_URL = "https://api.sandbox.africastalking.com"
    PRODUCTION_URL = "https://api.africastalking.com"
    VOICE_URL = "https://voice.africastalking.com"
    WHATSAPP_URL = "https://whatsapp.africastalking.com"
    
    def __init__(
        self,
        api_key: Optional[str] = None,
        username: Optional[str] = None,
        environment: Optional[ATEnvironment] = None,
        max_retries: int = 3,
        base_delay: float = 1.0,
        max_delay: float = 60.0,
        timeout: int = 30,
        circuit_breaker: Optional[CircuitBreaker] = None
    ):
        """
        Initialize Africa's Talking client.
        
        Args:
            api_key: AT API key
            username: AT username  
            environment: SANDBOX or PRODUCTION
            max_retries: Maximum retry attempts
            base_delay: Initial retry delay in seconds
            max_delay: Maximum retry delay in seconds
            timeout: Request timeout in seconds
            circuit_breaker: Optional circuit breaker instance
        """
        # Import settings lazily to avoid circular imports
        from ussd_ledger.config.settings import get_settings
        
        settings = get_settings().africastalking
        
        self.api_key = api_key or settings.api_key
        self.username = username or settings.username
        env_str = (environment.value if environment else settings.environment).lower()
        self.environment = ATEnvironment(env_str) if env_str in ["sandbox", "production"] else ATEnvironment.SANDBOX
        
        if not self.api_key:
            raise ValueError(
                "Africa's Talking API key is required. "
                "Set AT_API_KEY environment variable."
            )
        
        if not self.username:
            raise ValueError(
                "Africa's Talking username is required. "
                "Set AT_USERNAME environment variable."
            )
        
        self.base_url = (
            self.PRODUCTION_URL 
            if self.environment == ATEnvironment.PRODUCTION 
            else self.SANDBOX_URL
        )
        
        # Retry configuration
        self.max_retries = max_retries
        self.base_delay = base_delay
        self.max_delay = max_delay
        self.timeout = aiohttp.ClientTimeout(total=timeout)
        
        # Circuit breaker
        self._circuit_breaker = circuit_breaker or CircuitBreaker()
        
        # Session will be created on first use
        self._session: Optional[aiohttp.ClientSession] = None
        
        logger.info(
            f"AT Client v1.0 initialized: environment={self.environment.value}, "
            f"username={self.username}, max_retries={max_retries}"
        )
    
    async def _get_session(self) -> aiohttp.ClientSession:
        """Get or create aiohttp session with connection pooling."""
        if self._session is None or self._session.closed:
            connector = aiohttp.TCPConnector(
                limit=100,
                limit_per_host=20,
                enable_cleanup_closed=True,
                force_close=False,
            )
            self._session = aiohttp.ClientSession(
                connector=connector,
                timeout=self.timeout,
                headers={
                    "Accept": "application/json",
                    "User-Agent": "USSD-Platform/1.0",
                }
            )
        return self._session
    
    async def close(self):
        """Close HTTP session."""
        if self._session and not self._session.closed:
            await self._session.close()
            logger.debug("AT client session closed")
    
    async def __aenter__(self):
        """Async context manager entry."""
        return self
    
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """Async context manager exit."""
        await self.close()
    
    def _get_headers(self, content_type: Optional[str] = None) -> Dict[str, str]:
        """Build request headers."""
        headers = {"apiKey": self.api_key}
        if content_type:
            headers["Content-Type"] = content_type
        return headers
    
    def _calculate_backoff(self, attempt: int) -> float:
        """Calculate exponential backoff delay with jitter."""
        import random
        delay = min(self.base_delay * (2 ** attempt), self.max_delay)
        jitter = random.uniform(0, delay * 0.1)  # 10% jitter
        return delay + jitter
    
    async def _execute_request(
        self,
        method: str,
        url: str,
        **kwargs
    ) -> Dict[str, Any]:
        """Execute HTTP request with retries."""
        last_exception = None
        
        for attempt in range(self.max_retries + 1):
            try:
                session = await self._get_session()
                
                async with session.request(method, url, **kwargs) as response:
                    if response.status == 429:  # Rate limited
                        retry_after = int(response.headers.get("Retry-After", 60))
                        logger.warning(f"Rate limited, waiting {retry_after}s")
                        await asyncio.sleep(retry_after)
                        continue
                    
                    response.raise_for_status()
                    
                    if response.status == 204:
                        return {"status": "success"}
                    
                    return await response.json()
                    
            except ClientResponseError as e:
                last_exception = e
                # Don't retry client errors (4xx) except rate limits
                if 400 <= e.status < 500 and e.status != 429:
                    logger.error(f"Client error {e.status}: {e.message}")
                    raise
                
                if attempt < self.max_retries:
                    delay = self._calculate_backoff(attempt)
                    logger.warning(
                        f"Request failed (attempt {attempt + 1}/{self.max_retries + 1}): "
                        f"{e.status} - {e.message}. Retrying in {delay:.1f}s"
                    )
                    await asyncio.sleep(delay)
                else:
                    logger.error(f"Max retries exceeded: {e.status} - {e.message}")
                    raise
                    
            except ClientError as e:
                last_exception = e
                if attempt < self.max_retries:
                    delay = self._calculate_backoff(attempt)
                    logger.warning(
                        f"Connection error (attempt {attempt + 1}/{self.max_retries + 1}): "
                        f"{str(e)}. Retrying in {delay:.1f}s"
                    )
                    await asyncio.sleep(delay)
                else:
                    logger.error(f"Max retries exceeded: {str(e)}")
                    raise
        
        raise last_exception or Exception("Request failed")
    
    async def request(
        self,
        method: str,
        endpoint: str,
        data: Optional[Union[Dict, str]] = None,
        params: Optional[Dict] = None,
        headers: Optional[Dict] = None,
        base_url: Optional[str] = None,
        content_type: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Make authenticated request to AT API with circuit breaker and retries.
        
        Args:
            method: HTTP method
            endpoint: API endpoint path
            data: Request body
            params: Query parameters
            headers: Additional headers
            base_url: Override base URL
            content_type: Content-Type header
            
        Returns:
            Parsed JSON response
            
        Raises:
            CircuitBreakerOpen: If circuit breaker is open
            ClientResponseError: On HTTP errors after retries
        """
        url = f"{base_url or self.base_url}{endpoint}"
        
        request_headers = self._get_headers(content_type)
        if headers:
            request_headers.update(headers)
        
        # Prepare request data
        request_kwargs = {"headers": request_headers}
        
        if isinstance(data, dict):
            if content_type == "application/x-www-form-urlencoded":
                # Add username to form data
                data_copy = data.copy()
                if "username" not in data_copy:
                    data_copy["username"] = self.username
                request_kwargs["data"] = data_copy
            else:
                request_kwargs["json"] = data
        elif isinstance(data, str):
            request_kwargs["data"] = data
        
        if params:
            request_kwargs["params"] = params
        
        # Execute with circuit breaker
        return await self._circuit_breaker.call(
            self._execute_request,
            method,
            url,
            **request_kwargs
        )
    
    async def get(self, endpoint: str, **kwargs) -> Dict[str, Any]:
        """Execute GET request."""
        return await self.request("GET", endpoint, **kwargs)
    
    async def post(
        self,
        endpoint: str,
        data: Optional[Union[Dict, str]] = None,
        **kwargs
    ) -> Dict[str, Any]:
        """Execute POST request."""
        return await self.request("POST", endpoint, data=data, **kwargs)
    
    def verify_webhook_signature(
        self,
        payload: bytes,
        signature: Optional[str]
    ) -> bool:
        """
        Verify Africa's Talking webhook HMAC-SHA256 signature.
        
        Args:
            payload: Raw request body
            signature: X-AT-Signature header value
            
        Returns:
            True if signature is valid
        """
        if not signature:
            logger.warning("Missing webhook signature")
            return False
        
        try:
            expected = base64.b64encode(
                hmac.new(
                    self.api_key.encode("utf-8"),
                    payload,
                    hashlib.sha256
                ).digest()
            ).decode("ascii")
            
            is_valid = hmac.compare_digest(expected, signature)
            
            if not is_valid:
                logger.warning("Invalid webhook signature")
            
            return is_valid
            
        except Exception as e:
            logger.error(f"Signature verification error: {e}")
            return False
    
    async def check_balance(self) -> Dict[str, Any]:
        """Check AT account balance."""
        return await self.get(
            "/version1/user",
            params={"username": self.username}
        )
