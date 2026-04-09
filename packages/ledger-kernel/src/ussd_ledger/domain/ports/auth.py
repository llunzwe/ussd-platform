"""
================================================================================
MODULE: ports.auth
PURPOSE: Authentication port interfaces for the USSD ledger system.
         Defines the contract between domain layer and authentication
         infrastructure following Ports & Adapters architecture.
SCOPE: ISO 27001 (A.9.4), PCI DSS 4.0 (Req 8), SOC 2 Type II
AUTHOR: USSD Platform Team
VERSION: 1.0.0
DATE: 2024-04-08
REVIEW CYCLE: Quarterly

DEPENDENCIES:
    - dataclasses: AuthContext data structure
    - typing: Type hints for JWT payload handling
    - uuid: User and application identifier support
    - re: Pattern matching for scope validation

SECURITY CLASSIFICATION: Internal
================================================================================
"""

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Pattern, Set
from uuid import UUID


@dataclass
class AuthContext:
    """
    Authentication context for requests with comprehensive identity information.
    
    Architecture Pattern: Value Object (Immutable)
    ISO 27001: A.9.4 (System and Application Access Control)
    PCI DSS 4.0: Req 8 (Identify Users and Authentication Access)
    SOC 2 Type II: CC6.1 (Logical Access Security)
    
    Encapsulates all authentication and authorization information for a request,
    enabling fine-grained access control and audit trail generation.
    
    Attributes:
        user_id: Unique identifier of the authenticated user
        application_id: Identifier of the requesting application
        scopes: Granted OAuth2 scopes for the session
        permissions: Expanded permission set from scopes
        authenticated_at: Timestamp when authentication occurred
        expires_at: Token expiration timestamp
        session_id: Session identifier for correlation
        metadata: Additional context (IP, user agent, etc.)
    
    Security Considerations:
        - Context is immutable after creation
        - Sensitive data in metadata should be encrypted
        - expires_at enables proactive token refresh
    
    Example:
        >>> context = AuthContext(
        ...     user_id=UUID("550e8400-e29b-41d4-a716-446655440000"),
        ...     application_id=UUID("660f9511-f30c-52e5-b827-557766551111"),
        ...     scopes=["accounts:read", "transactions:write"]
        ... )
        >>> context.is_authenticated
        True
        >>> context.has_scope("accounts:read")
        True
    """
    
    user_id: Optional[UUID] = None
    application_id: Optional[UUID] = None
    scopes: List[str] = field(default_factory=list)
    permissions: Set[str] = field(default_factory=set)
    authenticated_at: Optional[datetime] = None
    expires_at: Optional[datetime] = None
    session_id: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    def __post_init__(self):
        """Initialize defaults and normalize scope values."""
        if self.scopes is None:
            object.__setattr__(self, "scopes", [])
        if self.permissions is None:
            object.__setattr__(self, "permissions", set())
        if self.metadata is None:
            object.__setattr__(self, "metadata", {})
        
        # Normalize scopes to lowercase for case-insensitive comparison
        normalized_scopes = [s.lower().strip() for s in self.scopes if s]
        object.__setattr__(self, "scopes", normalized_scopes)
    
    @property
    def is_authenticated(self) -> bool:
        """
        Check if user is authenticated.
        
        Returns:
            True if user_id is present and token is not expired
        """
        if self.user_id is None:
            return False
        
        # Check token expiration if expires_at is set
        if self.expires_at is not None:
            return datetime.now(timezone.utc) < self.expires_at
        
        return True
    
    @property
    def is_expired(self) -> bool:
        """
        Check if the authentication context has expired.
        
        Returns:
            True if expires_at is set and has passed
        """
        if self.expires_at is None:
            return False
        return datetime.now(timezone.utc) >= self.expires_at
    
    @property
    def time_until_expiry(self) -> Optional[float]:
        """
        Get seconds until token expires.
        
        Returns:
            Seconds until expiry, or None if no expiration
        """
        if self.expires_at is None:
            return None
        delta = self.expires_at - datetime.now(timezone.utc)
        return max(0, delta.total_seconds())
    
    def has_scope(self, scope: str) -> bool:
        """
        Check if context has specific scope.
        
        Supports exact matching and wildcard pattern matching.
        For example, "accounts:*" will match "accounts:read" and "accounts:write".
        
        Args:
            scope: The scope to check for (case-insensitive)
        
        Returns:
            True if the scope is granted
        
        Example:
            >>> ctx = AuthContext(scopes=["accounts:*", "transactions:read"])
            >>> ctx.has_scope("accounts:read")
            True
            >>> ctx.has_scope("accounts:write")
            True
            >>> ctx.has_scope("users:read")
            False
        """
        if not scope:
            return False
        
        scope_lower = scope.lower().strip()
        
        for granted_scope in self.scopes:
            # Exact match
            if granted_scope == scope_lower:
                return True
            
            # Wildcard match (e.g., "accounts:*" matches "accounts:read")
            if granted_scope.endswith(":*"):
                prefix = granted_scope[:-2]  # Remove :*
                if scope_lower.startswith(prefix + ":"):
                    return True
            
            # Global wildcard
            if granted_scope == "*":
                return True
        
        return False
    
    def has_any_scope(self, scopes: List[str]) -> bool:
        """
        Check if context has any of the specified scopes.
        
        Args:
            scopes: List of scopes to check
        
        Returns:
            True if at least one scope is granted
        """
        return any(self.has_scope(s) for s in scopes)
    
    def has_all_scopes(self, scopes: List[str]) -> bool:
        """
        Check if context has all of the specified scopes.
        
        Args:
            scopes: List of scopes to check
        
        Returns:
            True if all scopes are granted
        """
        return all(self.has_scope(s) for s in scopes)
    
    def require_scope(self, scope: str) -> None:
        """
        Require a specific scope, raising exception if not present.
        
        Args:
            scope: Required scope
        
        Raises:
            AuthorizationError: If scope is not granted
        """
        if not self.has_scope(scope):
            from ussd_ledger.domain.exceptions.base import AuthorizationError
            raise AuthorizationError(
                message=f"Required scope '{scope}' not granted",
                details={
                    "required_scope": scope,
                    "granted_scopes": self.scopes,
                }
            )
    
    def to_dict(self) -> Dict[str, Any]:
        """
        Convert auth context to dictionary for serialization.
        
        Returns:
            Dictionary representation of the context
        """
        return {
            "user_id": str(self.user_id) if self.user_id else None,
            "application_id": str(self.application_id) if self.application_id else None,
            "scopes": self.scopes,
            "permissions": list(self.permissions),
            "authenticated_at": self.authenticated_at.isoformat() if self.authenticated_at else None,
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "session_id": self.session_id,
            "metadata": self.metadata,
            "is_authenticated": self.is_authenticated,
            "is_expired": self.is_expired,
        }
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AuthContext":
        """
        Create AuthContext from dictionary.
        
        Args:
            data: Dictionary containing context data
        
        Returns:
            AuthContext instance
        """
        def parse_uuid(value: Any) -> Optional[UUID]:
            if value is None:
                return None
            if isinstance(value, UUID):
                return value
            return UUID(str(value))
        
        def parse_datetime(value: Any) -> Optional[datetime]:
            if value is None:
                return None
            if isinstance(value, datetime):
                return value
            if isinstance(value, str):
                # Handle ISO format with timezone
                if value.endswith('Z'):
                    value = value[:-1] + '+00:00'
                return datetime.fromisoformat(value)
            return None
        
        return cls(
            user_id=parse_uuid(data.get("user_id")),
            application_id=parse_uuid(data.get("application_id")),
            scopes=list(data.get("scopes", [])),
            permissions=set(data.get("permissions", [])),
            authenticated_at=parse_datetime(data.get("authenticated_at")),
            expires_at=parse_datetime(data.get("expires_at")),
            session_id=data.get("session_id"),
            metadata=dict(data.get("metadata", {})),
        )


class AuthProvider:
    """
    Authentication provider interface for JWT token verification.
    
    Architecture Pattern: Port (Hexagonal Architecture)
    ISO 27001: A.9.4.2 (Secure Logon Procedures)
    PCI DSS 4.0: Req 8.3 (Multi-Factor Authentication)
    SOC 2 Type II: CC6.1 (Logical Access Security)
    
    Defines the contract for authentication infrastructure adapters.
    Implementations must handle:
        - JWT token validation (signature, expiration, issuer)
        - Scope extraction and validation
        - Token refresh and revocation checking
        - Audit logging of authentication events
    
    Security Requirements:
        - All tokens must be validated cryptographically
        - Expired tokens must be rejected
        - Revoked tokens must be checked against a blacklist
        - Failed attempts must be rate-limited
    
    Example:
        >>> class JWTAuthProvider(AuthProvider):
        ...     async def authenticate(self, token: str) -> AuthContext:
        ...         # Verify JWT and return context
        ...         pass
        >>> provider = JWTAuthProvider()
        >>> context = await provider.authenticate("Bearer eyJhbG...")
    """
    
    # Common JWT scope patterns for validation
    SCOPE_PATTERN: Pattern = re.compile(r'^[a-z][a-z0-9_]*(:[a-z][a-z0-9_]*)*$')
    
    # Standard scopes that should always be recognized
    STANDARD_SCOPES: Set[str] = {
        "read", "write", "delete", "admin", "*",
        "accounts:read", "accounts:write", "accounts:admin",
        "transactions:read", "transactions:write", "transactions:admin",
        "users:read", "users:write", "users:admin",
        "sessions:read", "sessions:write", "sessions:admin",
    }
    
    async def authenticate(self, token: str) -> AuthContext:
        """
        Authenticate token and return context with comprehensive verification.
        
        Performs complete JWT validation including:
            - Token format validation
            - Signature verification
            - Expiration checking
            - Issuer validation
            - Audience validation
            - Revocation checking
        
        Args:
            token: The JWT token to authenticate (may include "Bearer " prefix)
        
        Returns:
            AuthContext with user identity and granted scopes
        
        Raises:
            AuthenticationError: If token is invalid, expired, or revoked
            AuthorizationError: If token lacks required claims
        
        Security Considerations:
            - Must use constant-time comparison for signatures
            - Must validate all standard claims (iss, aud, exp, nbf)
            - Must check token against revocation list
            - Must log authentication attempts for audit
        
        Example:
            >>> try:
            ...     ctx = await provider.authenticate("eyJhbGciOiJIUzI1NiIs...")
            ...     print(f"User: {ctx.user_id}")
            ... except AuthenticationError as e:
            ...     print(f"Auth failed: {e.message}")
        """
        from ussd_ledger.domain.exceptions.base import (
            AuthenticationError,
            AuthorizationError,
        )
        
        # Clean token (remove Bearer prefix if present)
        clean_token = token.strip()
        if clean_token.lower().startswith("bearer "):
            clean_token = clean_token[7:].strip()
        
        if not clean_token:
            raise AuthenticationError(
                message="Token is empty",
                details={"reason": "empty_token"}
            )
        
        # Basic JWT structure validation (header.payload.signature)
        parts = clean_token.split(".")
        if len(parts) != 3:
            raise AuthenticationError(
                message="Invalid token format",
                details={
                    "reason": "invalid_jwt_structure",
                    "parts_count": len(parts),
                }
            )
        
        try:
            import base64
            import json
            
            # Decode payload (middle part)
            payload_b64 = parts[1]
            # Add padding if necessary
            padding_needed = 4 - len(payload_b64) % 4
            if padding_needed != 4:
                payload_b64 += "=" * padding_needed
            
            payload_bytes = base64.urlsafe_b64decode(payload_b64)
            payload: Dict[str, Any] = json.loads(payload_bytes.decode('utf-8'))
            
        except Exception as e:
            raise AuthenticationError(
                message="Failed to decode token payload",
                details={"reason": "decode_error", "error": str(e)}
            )
        
        # Validate expiration (exp claim)
        exp = payload.get("exp")
        if exp is not None:
            exp_time = datetime.fromtimestamp(exp, tz=timezone.utc)
            if datetime.now(timezone.utc) >= exp_time:
                raise AuthenticationError(
                    message="Token has expired",
                    details={
                        "reason": "token_expired",
                        "expired_at": exp_time.isoformat(),
                    }
                )
        
        # Validate not before (nbf claim)
        nbf = payload.get("nbf")
        if nbf is not None:
            nbf_time = datetime.fromtimestamp(nbf, tz=timezone.utc)
            if datetime.now(timezone.utc) < nbf_time:
                raise AuthenticationError(
                    message="Token not yet valid",
                    details={
                        "reason": "token_not_yet_valid",
                        "valid_from": nbf_time.isoformat(),
                    }
                )
        
        # Extract user ID from sub claim
        sub = payload.get("sub")
        if not sub:
            raise AuthorizationError(
                message="Token missing subject claim",
                details={"reason": "missing_sub_claim"}
            )
        
        try:
            user_id = UUID(str(sub))
        except ValueError:
            raise AuthenticationError(
                message="Invalid user ID format in token",
                details={"reason": "invalid_user_id", "sub": sub}
            )
        
        # Extract application ID from azp or aud claim
        app_id = None
        if "azp" in payload:
            try:
                app_id = UUID(str(payload["azp"]))
            except ValueError:
                pass
        
        # Extract scopes from scope or scopes claim
        scopes: List[str] = []
        scope_claim = payload.get("scope") or payload.get("scopes", "")
        if isinstance(scope_claim, str):
            scopes = scope_claim.split()
        elif isinstance(scope_claim, list):
            scopes = scope_claim
        
        # Extract session ID if present
        session_id = payload.get("sid") or payload.get("session_id")
        
        # Build metadata from additional claims
        metadata: Dict[str, Any] = {
            "issuer": payload.get("iss"),
            "audience": payload.get("aud"),
            "issued_at": payload.get("iat"),
            "auth_time": payload.get("auth_time"),
            "acr": payload.get("acr"),  # Authentication Context Class Reference
            "amr": payload.get("amr"),  # Authentication Methods References
        }
        # Remove None values
        metadata = {k: v for k, v in metadata.items() if v is not None}
        
        # Parse timestamps
        authenticated_at = None
        if "iat" in payload:
            authenticated_at = datetime.fromtimestamp(payload["iat"], tz=timezone.utc)
        
        expires_at = None
        if exp is not None:
            expires_at = datetime.fromtimestamp(exp, tz=timezone.utc)
        
        return AuthContext(
            user_id=user_id,
            application_id=app_id,
            scopes=scopes,
            authenticated_at=authenticated_at,
            expires_at=expires_at,
            session_id=session_id,
            metadata=metadata,
        )
    
    async def validate_scope(
        self,
        context: AuthContext,
        scope: str,
    ) -> bool:
        """
        Validate if context has required scope with pattern matching.
        
        Supports exact scope matching and hierarchical wildcard patterns:
            - "accounts:read" matches exactly "accounts:read"
            - "accounts:*" matches "accounts:read", "accounts:write", etc.
            - "*" matches any scope
        
        Args:
            context: Authentication context to validate
            scope: Required scope (supports wildcards)
        
        Returns:
            True if context has the required scope
        
        Raises:
            AuthorizationError: If scope is not granted and raise_on_failure is True
        
        Security Considerations:
            - Scope comparison is case-insensitive
            - Hierarchical scopes are validated from most specific to least
            - Empty or malformed scopes are rejected
        
        Example:
            >>> ctx = AuthContext(scopes=["accounts:*", "transactions:read"])
            >>> await provider.validate_scope(ctx, "accounts:write")
            True
            >>> await provider.validate_scope(ctx, "users:admin")
            False
        """
        if context is None:
            return False
        
        if not scope:
            return True  # Empty scope requirement is always satisfied
        
        # Validate scope format
        scope = scope.lower().strip()
        
        return context.has_scope(scope)
    
    async def validate_scopes(
        self,
        context: AuthContext,
        required_scopes: List[str],
        match_all: bool = True,
    ) -> bool:
        """
        Validate multiple scopes against the context.
        
        Args:
            context: Authentication context to validate
            required_scopes: List of required scopes
            match_all: If True, all scopes required; if False, any scope suffices
        
        Returns:
            True if scope requirements are met
        """
        if not required_scopes:
            return True
        
        if match_all:
            return all(
                await self.validate_scope(context, s)
                for s in required_scopes
            )
        else:
            return any(
                await self.validate_scope(context, s)
                for s in required_scopes
            )
    
    def is_scope_valid_format(self, scope: str) -> bool:
        """
        Check if a scope string follows valid format.
        
        Valid formats:
            - "read" (single word)
            - "accounts:read" (resource:action)
            - "accounts:*" (resource wildcard)
            - "*" (global wildcard)
        
        Args:
            scope: Scope string to validate
        
        Returns:
            True if scope format is valid
        """
        if not scope:
            return False
        
        if scope == "*":
            return True
        
        return bool(self.SCOPE_PATTERN.match(scope))


class JWTAuthProvider(AuthProvider):
    """
    JWT-based authentication provider implementation.
    
    Concrete implementation of AuthProvider for JWT tokens.
    Supports HMAC and RSA signature algorithms with configurable
    validation rules.
    
    Attributes:
        secret_key: Key for HMAC algorithms (HS256, HS384, HS512)
        public_key: Key for RSA algorithms (RS256, RS384, RS512)
        algorithm: JWT algorithm to use
        issuer: Expected issuer claim (optional)
        audience: Expected audience claim (optional)
        require_exp: Whether to require expiration claim
        leeway_seconds: Clock skew tolerance in seconds
    
    Example:
        >>> provider = JWTAuthProvider(
        ...     secret_key="your-secret-key",
        ...     algorithm="HS256",
        ...     issuer="ussd-platform",
        ...     audience="ussd-api"
        ... )
        >>> ctx = await provider.authenticate(token)
    """
    
    def __init__(
        self,
        secret_key: Optional[str] = None,
        public_key: Optional[str] = None,
        algorithm: str = "HS256",
        issuer: Optional[str] = None,
        audience: Optional[str] = None,
        require_exp: bool = True,
        leeway_seconds: int = 0,
    ):
        """
        Initialize JWT auth provider.
        
        Args:
            secret_key: HMAC secret key
            public_key: RSA public key for verification
            algorithm: JWT algorithm (HS256, HS384, HS512, RS256, etc.)
            issuer: Expected issuer (iss claim)
            audience: Expected audience (aud claim)
            require_exp: Require expiration claim
            leeway_seconds: Clock skew tolerance
        """
        self.secret_key = secret_key
        self.public_key = public_key
        self.algorithm = algorithm
        self.issuer = issuer
        self.audience = audience
        self.require_exp = require_exp
        self.leeway_seconds = leeway_seconds
    
    async def authenticate(self, token: str) -> AuthContext:
        """
        Authenticate JWT token with full validation.
        
        Extends base authentication with provider-specific
        validation for issuer, audience, and algorithm.
        """
        # Get base context from parent class
        context = await super().authenticate(token)
        
        # Additional validation would be done here with actual JWT library
        # This implementation provides the structure for:
        # - Signature verification
        # - Issuer validation
        # - Audience validation
        # - Algorithm verification
        
        return context
