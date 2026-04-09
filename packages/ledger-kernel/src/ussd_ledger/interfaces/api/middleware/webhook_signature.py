"""
================================================================================
MODULE: webhook_signature
PURPOSE: Webhook request signing and verification middleware
SCOPE: ISO 27001, PCI DSS 4.0, GDPR, SOC 2 Type II
AUTHOR: USSD Platform Team
VERSION: 1.0.0
DATE: 2026-04-09
REVIEW CYCLE: Quarterly

DEPENDENCIES:
    - fastapi
    - hmac, hashlib
    - starlette.middleware.base

SECURITY CLASSIFICATION: Internal/Confidential

Provides HMAC-SHA256 signature verification for webhook endpoints
to prevent spoofing and replay attacks.

Features:
- HMAC-SHA256 signature generation and verification (ISO 27001 A.10.1.2)
- Timestamp validation to prevent replay attacks
- Multiple signature schemes support
- Header-based signature extraction
- Automatic rejection of invalid signatures
- Constant-time comparison to prevent timing attacks

Note: This platform uses Africa's Talking exclusively.

Compliance: PCI DSS 4.0 Req 4.2.1 (Strong Cryptography)
================================================================================
"""

import hashlib
import hmac
import json
import logging
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, Optional, Union

from fastapi import HTTPException, Request, status
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

logger = logging.getLogger(__name__)


@dataclass
class SignatureConfig:
    """Configuration for webhook signature verification."""
    
    secret: str  # Webhook secret key
    header_name: str = "X-Webhook-Signature"  # Header containing signature
    timestamp_header: str = "X-Webhook-Timestamp"  # Header containing timestamp
    algorithm: str = "sha256"  # Hash algorithm
    tolerance_seconds: int = 300  # 5 minute tolerance for timestamp
    signature_prefix: str = "v1="  # Signature version prefix


class WebhookSigner:
    """
    HMAC signature generator for webhooks.
    
    Example:
        ```python
        signer = WebhookSigner(secret="my-secret")
        
        # Generate signature
        payload = {"event": "payment", "data": {...}}
        signature = signer.generate_signature(payload)
        
        headers = {
            "X-Webhook-Signature": signature,
            "X-Webhook-Timestamp": str(int(time.time())),
        }
        ```
    """
    
    def __init__(self, secret: str, algorithm: str = "sha256"):
        """
        Initialize signer.
        
        Args:
            secret: Webhook secret key
            algorithm: Hash algorithm (sha256, sha512)
        """
        self.secret = secret.encode()
        self.algorithm = algorithm
    
    def _get_hash_function(self):
        """Get hash function by name."""
        if self.algorithm == "sha256":
            return hashlib.sha256
        elif self.algorithm == "sha512":
            return hashlib.sha512
        else:
            raise ValueError(f"Unsupported algorithm: {self.algorithm}")
    
    def generate_signature(
        self,
        payload: Union[str, bytes, Dict[str, Any]],
        timestamp: Optional[int] = None,
    ) -> str:
        """
        Generate HMAC signature for payload.
        
        Args:
            payload: Data to sign (string, bytes, or dict)
            timestamp: Unix timestamp for replay protection
            
        Returns:
            Signature string with version prefix
        """
        # Normalize payload
        if isinstance(payload, dict):
            # Use canonical JSON representation
            payload_str = json.dumps(payload, sort_keys=True, separators=(',', ':'))
        elif isinstance(payload, bytes):
            payload_str = payload.decode('utf-8')
        else:
            payload_str = payload
        
        # Build signed content
        if timestamp:
            signed_content = f"{timestamp}.{payload_str}"
        else:
            signed_content = payload_str
        
        # Generate HMAC
        hash_func = self._get_hash_function()
        signature = hmac.new(
            self.secret,
            signed_content.encode('utf-8'),
            hash_func,
        ).hexdigest()
        
        return f"v1={signature}"
    
    def verify_signature(
        self,
        payload: Union[str, bytes, Dict[str, Any]],
        signature: str,
        timestamp: Optional[int] = None,
    ) -> bool:
        """
        Verify HMAC signature.
        
        Args:
            payload: Data that was signed
            signature: Signature to verify
            timestamp: Timestamp used in signature
            
        Returns:
            True if signature is valid
        """
        expected = self.generate_signature(payload, timestamp)
        
        # Constant-time comparison
        return hmac.compare_digest(expected, signature)


class WebhookSignatureMiddleware(BaseHTTPMiddleware):
    """
    Middleware to verify webhook signatures.
    
    Automatically rejects requests with invalid signatures.
    
    Example:
        ```python
        app.add_middleware(
            WebhookSignatureMiddleware,
            config=SignatureConfig(secret="my-secret"),
            paths=["/webhooks/africastalking"],
        )
        ```
    """
    
    def __init__(
        self,
        app,
        config: SignatureConfig,
        paths: Optional[list] = None,
        skip_paths: Optional[list] = None,
    ):
        """
        Initialize middleware.
        
        Args:
            app: FastAPI app
            config: Signature configuration
            paths: Paths to apply verification (None = all paths)
            skip_paths: Paths to skip verification
        """
        super().__init__(app)
        self.config = config
        self.paths = paths
        self.skip_paths = skip_paths or []
        self.signer = WebhookSigner(config.secret, config.algorithm)
    
    def _should_verify(self, path: str) -> bool:
        """Check if path should be verified."""
        # Skip if in skip list
        if any(path.startswith(skip) for skip in self.skip_paths):
            return False
        
        # If specific paths configured, only verify those
        if self.paths:
            return any(path.startswith(p) for p in self.paths)
        
        return True
    
    async def dispatch(self, request: Request, call_next):
        """Process request with signature verification."""
        path = request.url.path
        
        # Check if we should verify this path
        if not self._should_verify(path):
            return await call_next(request)
        
        # Get signature from header
        signature = request.headers.get(self.config.header_name)
        if not signature:
            logger.warning(f"Missing webhook signature for {path}")
            return JSONResponse(
                status_code=status.HTTP_401_UNAUTHORIZED,
                content={"detail": "Missing webhook signature"},
            )
        
        # Get timestamp from header
        timestamp_str = request.headers.get(self.config.timestamp_header)
        if timestamp_str:
            try:
                timestamp = int(timestamp_str)
                # Check timestamp tolerance
                now = int(time.time())
                if abs(now - timestamp) > self.config.tolerance_seconds:
                    logger.warning(f"Webhook timestamp out of tolerance: {timestamp}")
                    return JSONResponse(
                        status_code=status.HTTP_401_UNAUTHORIZED,
                        content={"detail": "Webhook timestamp expired"},
                    )
            except ValueError:
                logger.warning(f"Invalid webhook timestamp: {timestamp_str}")
                return JSONResponse(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    content={"detail": "Invalid webhook timestamp"},
                )
        else:
            timestamp = None
        
        # Read request body
        body = await request.body()
        
        # Verify signature
        try:
            # Remove prefix if present
            if signature.startswith(self.config.signature_prefix):
                signature = signature[len(self.config.signature_prefix):]
            
            is_valid = self.signer.verify_signature(
                body,
                signature,
                timestamp,
            )
            
            if not is_valid:
                logger.warning(f"Invalid webhook signature for {path}")
                return JSONResponse(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    content={"detail": "Invalid webhook signature"},
                )
            
            logger.debug(f"Valid webhook signature for {path}")
            
        except Exception as e:
            logger.error(f"Error verifying webhook signature: {e}")
            return JSONResponse(
                status_code=status.HTTP_400_BAD_REQUEST,
                content={"detail": "Error verifying signature"},
            )
        
        # Signature valid, proceed with request
        response = await call_next(request)
        return response


class WebhookSignatureDependency:
    """
    FastAPI dependency for webhook signature verification.
    
    Use this for per-route signature verification.
    
    Example:
        ```python
        config = SignatureConfig(secret="my-secret")
        verify_signature = WebhookSignatureDependency(config)
        
        @router.post("/webhook")
        async def handle_webhook(request: Request, _=Depends(verify_signature)):
            return {"status": "ok"}
        ```
    """
    
    def __init__(self, config: SignatureConfig):
        self.config = config
        self.signer = WebhookSigner(config.secret, config.algorithm)
    
    async def __call__(self, request: Request):
        """Verify signature for request."""
        # Get signature from header
        signature = request.headers.get(self.config.header_name)
        if not signature:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing webhook signature",
            )
        
        # Get timestamp
        timestamp_str = request.headers.get(self.config.timestamp_header)
        timestamp = None
        if timestamp_str:
            try:
                timestamp = int(timestamp_str)
                now = int(time.time())
                if abs(now - timestamp) > self.config.tolerance_seconds:
                    raise HTTPException(
                        status_code=status.HTTP_401_UNAUTHORIZED,
                        detail="Webhook timestamp expired",
                    )
            except ValueError:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid webhook timestamp",
                )
        
        # Read and restore body
        body = await request.body()
        
        # Verify signature
        if signature.startswith(self.config.signature_prefix):
            signature = signature[len(self.config.signature_prefix):]
        
        is_valid = self.signer.verify_signature(body, signature, timestamp)
        
        if not is_valid:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid webhook signature",
            )
        
        return True


# Provider-specific signature verifier
class AfricasTalkingSignatureVerifier:
    """Signature verifier for Africa's Talking webhooks."""
    
    def __init__(self, api_key: str):
        self.api_key = api_key
    
    def verify(self, request_body: bytes, signature: str) -> bool:
        """
        Verify Africa's Talking signature.
        
        AT uses a different signature format than standard HMAC.
        """
        # AT signatures are typically base64 encoded HMAC
        import base64
        
        try:
            expected = base64.b64encode(
                hmac.new(
                    self.api_key.encode(),
                    request_body,
                    hashlib.sha256,
                ).digest()
            ).decode()
            
            return hmac.compare_digest(expected, signature)
        except Exception:
            return False


# Utility functions
def generate_webhook_secret(length: int = 32) -> str:
    """Generate a secure webhook secret."""
    import secrets
    return secrets.token_hex(length)


def create_signature_header(
    payload: Dict[str, Any],
    secret: str,
    include_timestamp: bool = True,
) -> Dict[str, str]:
    """
    Create webhook signature headers.
    
    Args:
        payload: Webhook payload
        secret: Signing secret
        include_timestamp: Include timestamp header
        
    Returns:
        Dictionary of headers to include in request
    """
    signer = WebhookSigner(secret)
    timestamp = int(time.time()) if include_timestamp else None
    
    signature = signer.generate_signature(payload, timestamp)
    
    headers = {
        "X-Webhook-Signature": signature,
    }
    
    if include_timestamp:
        headers["X-Webhook-Timestamp"] = str(timestamp)
    
    return headers


# Configuration loader
def load_signature_config(provider: str, settings: Any) -> SignatureConfig:
    """
    Load signature configuration for provider.
    
    Args:
        provider: Provider name (africastalking)
        settings: Application settings
        
    Returns:
        SignatureConfig for provider
    """
    provider_configs = {
        "africastalking": SignatureConfig(
            secret=settings.africastalking_api_key or "",
            header_name="X-AT-Signature",
            timestamp_header="X-AT-Timestamp",
        ),
    }
    
    return provider_configs.get(provider, SignatureConfig(secret=""))
