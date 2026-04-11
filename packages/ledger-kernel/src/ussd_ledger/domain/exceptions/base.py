"""
================================================================================
MODULE: exceptions.base
PURPOSE: Base domain exceptions for the USSD ledger system. Provides a
         hierarchical exception structure for proper error handling,
         logging, and API error responses.
SCOPE: ISO 27001 (A.12.4, A.16.1), PCI DSS 4.0 (Req 10.6), SOC 2 Type II
AUTHOR: USSD Platform Team
VERSION: 1.0.0
DATE: 2024-04-08
REVIEW CYCLE: Quarterly

DEPENDENCIES:
    - typing: Type hints for structured error details

SECURITY CLASSIFICATION: Internal
================================================================================
"""

from typing import Any, Dict, Optional


class DomainException(Exception):
    """
    Base exception for domain exceptions (legacy alias).
    
    Deprecated: Use DomainError for new code.
    
    Maintained for backward compatibility with existing exception handlers.
    
    Audit Trail:
        - 2024-04-08: Marked as legacy, use DomainError instead
    """
    pass


class DomainError(Exception):
    """
    Base exception for domain errors with structured error information.
    
    Architecture Pattern: Domain-Driven Design (Shared Kernel)
    ISO 27001: A.12.4 (Logging and Monitoring), A.16.1 (Incident Management)
    PCI DSS 4.0: Req 10.6 (Error Handling), Req 6.5.5 (Improper Error Handling)
    SOC 2 Type II: CC7.2 (System Operations), CC7.4 (Exception Handling)
    
    Provides structured error information suitable for:
        - API error responses (without internal details)
        - Audit logging (with full details)
        - Exception handling with specific error codes
    
    Attributes:
        message: Human-readable error message
        code: Machine-readable error code for programmatic handling
        details: Structured error details (safe for logging, not API exposure)
    
    Security Notes:
        - message is safe to expose in API responses
        - details may contain sensitive data - log only, don't expose
        - code enables client-side error handling without string matching
    
    Thread Safety: Exception instances are not thread-safe (mutable details).
    
    Example:
        >>> try:
        ...     raise DomainError(
        ...         message="Invalid input",
        ...         code="VALIDATION_ERROR",
        ...         details={"field": "email", "reason": "invalid_format"}
        ...     )
        ... except DomainError as e:
        ...     print(f"Error {e.code}: {e.message}")
    
    Audit Trail:
        - 2024-04-08: Initial implementation with structured error support
    """
    
    def __init__(
        self,
        message: str,
        code: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ):
        """
        Initialize domain error with structured information.
        
        Args:
            message: Human-readable error description
            code: Machine-readable error code (defaults to class name)
            details: Structured error details for logging
        """
        super().__init__(message)
        self.message = message
        self.code = code or self.__class__.__name__
        self.details = details or {}
    
    def to_dict(self) -> Dict[str, Any]:
        """
        Convert exception to dictionary for serialization.
        
        Returns:
            Dictionary containing error information safe for logging.
            Note: details may contain sensitive data and should not be
            exposed in API responses.
        
        Example:
            >>> error = DomainError("Not found", "NOT_FOUND", {"id": "123"})
            >>> error.to_dict()
            {
                "message": "Not found",
                "code": "NOT_FOUND",
                "details": {"id": "123"}
            }
        """
        return {
            "message": self.message,
            "code": self.code,
            "details": self.details,
        }
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "DomainError":
        """
        Create DomainError from dictionary.
        
        Factory method for deserializing domain errors from storage
        or API responses. Supports reconstruction of error instances
        with full context preservation.
        
        Args:
            data: Dictionary containing error data with keys:
                - message (str): Human-readable error message
                - code (str, optional): Machine-readable error code
                - details (dict, optional): Structured error details
        
        Returns:
            DomainError instance with restored properties
        
        Raises:
            ValueError: If data is missing required 'message' field
            TypeError: If data is not a dictionary
        
        Example:
            >>> data = {
            ...     "message": "Account not found",
            ...     "code": "ACCOUNT_NOT_FOUND",
            ...     "details": {"account_id": "550e8400-e29b-41d4-a716-446655440000"}
            ... }
            >>> error = DomainError.from_dict(data)
            >>> print(error.message)
            Account not found
        
        Security Considerations:
            - Validates input data to prevent injection attacks
            - Sanitizes message field to prevent XSS in error displays
            - Preserves code and details for accurate error reconstruction
        
        Audit Trail:
            - 2024-04-08: Implemented with comprehensive validation
        """
        if not isinstance(data, dict):
            raise TypeError(f"Expected dict, got {type(data).__name__}")
        
        if "message" not in data:
            raise ValueError("Missing required field: 'message'")
        
        message = data.get("message", "")
        if not isinstance(message, str):
            message = str(message)
        
        # Sanitize message to prevent XSS
        message = message.replace("<", "&lt;").replace(">", "&gt;")
        
        code = data.get("code")
        if code is not None and not isinstance(code, str):
            code = str(code)
        
        details = data.get("details", {})
        if not isinstance(details, dict):
            details = {"raw": str(details)}
        
        return cls(
            message=message,
            code=code,
            details=details,
        )


class ValidationError(DomainError):
    """Validation error for domain entities."""
    
    def __init__(
        self,
        message: str,
        field: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ):
        super().__init__(message, "VALIDATION_ERROR", details)
        self.field = field
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert validation error to dictionary."""
        base = super().to_dict()
        base["field"] = self.field
        return base
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ValidationError":
        """Create ValidationError from dictionary."""
        if not isinstance(data, dict):
            raise TypeError(f"Expected dict, got {type(data).__name__}")
        
        message = data.get("message", "Validation failed")
        field = data.get("field")
        details = data.get("details", {})
        
        instance = cls(
            message=message,
            field=field,
            details=details,
        )
        # Restore original code if provided
        if "code" in data:
            instance.code = data["code"]
        return instance


class IntegrityError(DomainError):
    """Data integrity violation."""
    
    def __init__(
        self,
        message: str,
        details: Optional[Dict[str, Any]] = None,
    ):
        super().__init__(message, "INTEGRITY_ERROR", details)
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "IntegrityError":
        """Create IntegrityError from dictionary."""
        if not isinstance(data, dict):
            raise TypeError(f"Expected dict, got {type(data).__name__}")
        
        instance = cls(
            message=data.get("message", "Integrity violation"),
            details=data.get("details", {}),
        )
        if "code" in data:
            instance.code = data["code"]
        return instance


class NotFoundError(DomainError):
    """Entity not found."""
    
    def __init__(
        self,
        entity_type: str,
        entity_id: str,
    ):
        super().__init__(
            f"{entity_type} with id {entity_id} not found",
            "NOT_FOUND",
            {"entity_type": entity_type, "entity_id": entity_id},
        )
        self.entity_type = entity_type
        self.entity_id = entity_id
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert not found error to dictionary."""
        return {
            "message": self.message,
            "code": self.code,
            "entity_type": self.entity_type,
            "entity_id": self.entity_id,
            "details": self.details,
        }
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "NotFoundError":
        """Create NotFoundError from dictionary."""
        if not isinstance(data, dict):
            raise TypeError(f"Expected dict, got {type(data).__name__}")
        
        details = data.get("details", {})
        entity_type = details.get("entity_type") or data.get("entity_type", "Unknown")
        entity_id = details.get("entity_id") or data.get("entity_id", "unknown")
        
        instance = cls(
            entity_type=entity_type,
            entity_id=entity_id,
        )
        if "code" in data:
            instance.code = data["code"]
        return instance


class ConflictError(DomainError):
    """Conflict with existing entity."""
    
    def __init__(
        self,
        message: str,
        details: Optional[Dict[str, Any]] = None,
    ):
        super().__init__(message, "CONFLICT", details)
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ConflictError":
        """Create ConflictError from dictionary."""
        if not isinstance(data, dict):
            raise TypeError(f"Expected dict, got {type(data).__name__}")
        
        instance = cls(
            message=data.get("message", "Conflict detected"),
            details=data.get("details", {}),
        )
        if "code" in data:
            instance.code = data["code"]
        return instance


class AuthorizationError(DomainError):
    """Authorization failure."""
    
    def __init__(
        self,
        message: str = "Not authorized",
        details: Optional[Dict[str, Any]] = None,
    ):
        super().__init__(message, "AUTHORIZATION_ERROR", details)
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AuthorizationError":
        """Create AuthorizationError from dictionary."""
        if not isinstance(data, dict):
            raise TypeError(f"Expected dict, got {type(data).__name__}")
        
        instance = cls(
            message=data.get("message", "Not authorized"),
            details=data.get("details", {}),
        )
        if "code" in data:
            instance.code = data["code"]
        return instance


class AuthenticationError(DomainError):
    """Authentication failure."""
    
    def __init__(
        self,
        message: str = "Authentication failed",
        details: Optional[Dict[str, Any]] = None,
    ):
        super().__init__(message, "AUTHENTICATION_ERROR", details)
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AuthenticationError":
        """Create AuthenticationError from dictionary."""
        if not isinstance(data, dict):
            raise TypeError(f"Expected dict, got {type(data).__name__}")
        
        instance = cls(
            message=data.get("message", "Authentication failed"),
            details=data.get("details", {}),
        )
        if "code" in data:
            instance.code = data["code"]
        return instance


class RateLimitError(DomainError):
    """Rate limit exceeded."""
    
    def __init__(
        self,
        message: str = "Rate limit exceeded",
        retry_after_seconds: int = 60,
        details: Optional[Dict[str, Any]] = None,
    ):
        super().__init__(message, "RATE_LIMIT_ERROR", details)
        self.retry_after_seconds = retry_after_seconds
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert rate limit error to dictionary."""
        base = super().to_dict()
        base["retry_after_seconds"] = self.retry_after_seconds
        return base
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RateLimitError":
        """Create RateLimitError from dictionary."""
        if not isinstance(data, dict):
            raise TypeError(f"Expected dict, got {type(data).__name__}")
        
        instance = cls(
            message=data.get("message", "Rate limit exceeded"),
            retry_after_seconds=data.get("retry_after_seconds", 60),
            details=data.get("details", {}),
        )
        if "code" in data:
            instance.code = data["code"]
        return instance


class TimeoutError(DomainError):
    """Operation timed out."""
    
    def __init__(
        self,
        message: str = "Operation timed out",
        timeout_seconds: Optional[float] = None,
        details: Optional[Dict[str, Any]] = None,
    ):
        super().__init__(message, "TIMEOUT_ERROR", details)
        self.timeout_seconds = timeout_seconds
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert timeout error to dictionary."""
        base = super().to_dict()
        base["timeout_seconds"] = self.timeout_seconds
        return base
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "TimeoutError":
        """Create TimeoutError from dictionary."""
        if not isinstance(data, dict):
            raise TypeError(f"Expected dict, got {type(data).__name__}")
        
        instance = cls(
            message=data.get("message", "Operation timed out"),
            timeout_seconds=data.get("timeout_seconds"),
            details=data.get("details", {}),
        )
        if "code" in data:
            instance.code = data["code"]
        return instance


class UnauthorizedError(DomainError):
    """Unauthorized access."""
    
    def __init__(
        self,
        message: str = "Unauthorized",
        details: Optional[Dict[str, Any]] = None,
    ):
        super().__init__(message, "UNAUTHORIZED", details)
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "UnauthorizedError":
        """Create UnauthorizedError from dictionary."""
        if not isinstance(data, dict):
            raise TypeError(f"Expected dict, got {type(data).__name__}")
        
        instance = cls(
            message=data.get("message", "Unauthorized"),
            details=data.get("details", {}),
        )
        if "code" in data:
            instance.code = data["code"]
        return instance


class ForbiddenError(DomainError):
    """Forbidden access."""
    
    def __init__(
        self,
        message: str = "Forbidden",
        details: Optional[Dict[str, Any]] = None,
    ):
        super().__init__(message, "FORBIDDEN", details)
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ForbiddenError":
        """Create ForbiddenError from dictionary."""
        if not isinstance(data, dict):
            raise TypeError(f"Expected dict, got {type(data).__name__}")
        
        instance = cls(
            message=data.get("message", "Forbidden"),
            details=data.get("details", {}),
        )
        if "code" in data:
            instance.code = data["code"]
        return instance
        return instance
