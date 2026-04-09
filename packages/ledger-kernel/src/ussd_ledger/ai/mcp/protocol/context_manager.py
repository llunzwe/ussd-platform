"""
MCP Context Manager

Manages context for Model Context Protocol (MCP) servers.
Provides secure, auditable context sharing between AI systems
and the USSD Kernel data layer.

Author: Eng. llunzwe
"""

import hashlib
import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from typing import Any, Dict, List, Optional, Set
from uuid import UUID, uuid4

logger = logging.getLogger(__name__)


class ContextScope(Enum):
    """Scope of context access."""
    SINGLE_REQUEST = "single_request"    # One-time use
    SESSION = "session"                   # Session-bound
    PERSISTENT = "persistent"             # Long-lived


class DataSensitivity(Enum):
    """Data sensitivity levels."""
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    RESTRICTED = "restricted"


@dataclass
class MCPContext:
    """
    Context object for MCP communications.
    
    Encapsulates all context information needed for AI systems
    to securely access USSD Kernel data with full audit trails.
    
    Attributes:
        context_id: Unique context identifier
        session_id: Associated session ID
        account_id: Associated account ID
        user_id: User making the request
        application_id: Application identifier
        scope: Context scope
        permissions: Granted permissions
        sensitivity_levels: Allowed data sensitivity levels
        data_filters: Filters applied to data access
        audit_trail: List of all data access operations
        created_at: Creation timestamp
        expires_at: Expiration timestamp
        metadata: Additional metadata
    """
    context_id: str = field(default_factory=lambda: str(uuid4()))
    session_id: Optional[str] = None
    account_id: Optional[str] = None
    user_id: Optional[str] = None
    application_id: Optional[str] = None
    scope: ContextScope = ContextScope.SINGLE_REQUEST
    permissions: List[str] = field(default_factory=list)
    sensitivity_levels: List[DataSensitivity] = field(
        default_factory=lambda: [DataSensitivity.PUBLIC, DataSensitivity.INTERNAL]
    )
    data_filters: Dict[str, Any] = field(default_factory=dict)
    audit_trail: List[Dict[str, Any]] = field(default_factory=list)
    created_at: datetime = field(default_factory=datetime.utcnow)
    expires_at: Optional[datetime] = None
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    def __post_init__(self):
        """Set default expiration if not provided."""
        if self.expires_at is None:
            # Default 1 hour expiration
            self.expires_at = self.created_at + timedelta(hours=1)
    
    @property
    def is_expired(self) -> bool:
        """Check if context has expired."""
        return datetime.utcnow() > self.expires_at
    
    @property
    def age_seconds(self) -> float:
        """Get age of context in seconds."""
        return (datetime.utcnow() - self.created_at).total_seconds()
    
    def has_permission(self, permission: str) -> bool:
        """Check if context has a specific permission."""
        return permission in self.permissions
    
    def can_access_sensitivity(self, level: DataSensitivity) -> bool:
        """Check if context can access data of given sensitivity."""
        return level in self.sensitivity_levels
    
    def log_access(
        self,
        operation: str,
        table: str,
        record_count: int = 0,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        """
        Log a data access operation.
        
        Args:
            operation: Type of operation (query, insert, update, delete)
            table: Table accessed
            record_count: Number of records accessed
            details: Additional details
        """
        entry = {
            "timestamp": datetime.utcnow().isoformat(),
            "operation": operation,
            "table": table,
            "record_count": record_count,
            "details": details or {},
        }
        self.audit_trail.append(entry)
        logger.debug(f"Context {self.context_id}: {operation} on {table}")
    
    def compute_hash(self) -> str:
        """Compute integrity hash of the context."""
        data = json.dumps({
            "context_id": self.context_id,
            "session_id": self.session_id,
            "account_id": self.account_id,
            "user_id": self.user_id,
            "permissions": sorted(self.permissions),
            "created_at": self.created_at.isoformat(),
        }, sort_keys=True)
        return hashlib.sha256(data.encode()).hexdigest()[:16]
    
    def to_dict(self, include_audit: bool = True) -> Dict[str, Any]:
        """Convert to dictionary."""
        result = {
            "context_id": self.context_id,
            "session_id": self.session_id,
            "account_id": self.account_id,
            "user_id": self.user_id,
            "application_id": self.application_id,
            "scope": self.scope.value,
            "permissions": self.permissions,
            "sensitivity_levels": [s.value for s in self.sensitivity_levels],
            "data_filters": self.data_filters,
            "created_at": self.created_at.isoformat(),
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "is_expired": self.is_expired,
            "metadata": self.metadata,
        }
        
        if include_audit:
            result["audit_trail"] = self.audit_trail
            result["access_count"] = len(self.audit_trail)
        
        return result
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "MCPContext":
        """Create from dictionary."""
        return cls(
            context_id=data["context_id"],
            session_id=data.get("session_id"),
            account_id=data.get("account_id"),
            user_id=data.get("user_id"),
            application_id=data.get("application_id"),
            scope=ContextScope(data.get("scope", "single_request")),
            permissions=data.get("permissions", []),
            sensitivity_levels=[
                DataSensitivity(s) for s in data.get("sensitivity_levels", ["public"])
            ],
            data_filters=data.get("data_filters", {}),
            audit_trail=data.get("audit_trail", []),
            created_at=datetime.fromisoformat(data["created_at"]),
            expires_at=datetime.fromisoformat(data["expires_at"]) if data.get("expires_at") else None,
            metadata=data.get("metadata", {}),
        )


@dataclass
class ContextTemplate:
    """
    Template for creating MCP contexts.
    
    Pre-defines common context configurations for different use cases.
    """
    name: str
    description: str
    scope: ContextScope
    permissions: List[str]
    sensitivity_levels: List[DataSensitivity]
    default_filters: Dict[str, Any] = field(default_factory=dict)
    ttl_seconds: int = 3600


class MCPContextManager:
    """
    Manager for MCP contexts.
    
    Provides:
    - Context creation and lifecycle management
    - Context validation and verification
    - Context caching and cleanup
    - Audit logging
    
    Example:
        ```python
        manager = MCPContextManager()
        
        # Create context for AI query
        context = manager.create_context(
            user_id="user_123",
            account_id="acc_456",
            permissions=["read:transactions", "read:accounts"],
            scope=ContextScope.SESSION,
        )
        
        # Validate context
        if manager.validate_context(context.context_id):
            # Use context for data access
            logger.debug(f"Context {context.context_id} validated successfully")
        
        # Clean up expired contexts
        await manager.cleanup_expired()
        ```
    """
    
    # Predefined context templates
    TEMPLATES = {
        "rag_query": ContextTemplate(
            name="rag_query",
            description="Context for RAG system queries",
            scope=ContextScope.SINGLE_REQUEST,
            permissions=["read:transactions", "read:accounts", "read:sessions"],
            sensitivity_levels=[DataSensitivity.PUBLIC, DataSensitivity.INTERNAL],
            ttl_seconds=300,  # 5 minutes
        ),
        "fraud_detection": ContextTemplate(
            name="fraud_detection",
            description="Context for fraud detection AI",
            scope=ContextScope.SESSION,
            permissions=["read:transactions", "read:accounts", "read:devices", "write:fraud_scores"],
            sensitivity_levels=[DataSensitivity.PUBLIC, DataSensitivity.INTERNAL, DataSensitivity.CONFIDENTIAL],
            ttl_seconds=1800,  # 30 minutes
        ),
        "customer_support_agent": ContextTemplate(
            name="customer_support_agent",
            description="Context for customer support AI agent",
            scope=ContextScope.SESSION,
            permissions=["read:transactions", "read:accounts", "read:sessions", "write:support_tickets"],
            sensitivity_levels=[DataSensitivity.PUBLIC, DataSensitivity.INTERNAL, DataSensitivity.CONFIDENTIAL],
            ttl_seconds=3600,  # 1 hour
        ),
        "analytics_readonly": ContextTemplate(
            name="analytics_readonly",
            description="Read-only context for analytics",
            scope=ContextScope.PERSISTENT,
            permissions=["read:transactions", "read:accounts", "read:analytics"],
            sensitivity_levels=[DataSensitivity.PUBLIC, DataSensitivity.INTERNAL],
            default_filters={"time_range": "last_90_days"},
            ttl_seconds=86400,  # 24 hours
        ),
    }
    
    def __init__(self, max_contexts: int = 10000):
        """
        Initialize the context manager.
        
        Args:
            max_contexts: Maximum number of active contexts
        """
        self.max_contexts = max_contexts
        self._contexts: Dict[str, MCPContext] = {}
        self._session_contexts: Dict[str, str] = {}  # session_id -> context_id
        self._access_counts: Dict[str, int] = {}
    
    def create_context(
        self,
        user_id: Optional[str] = None,
        account_id: Optional[str] = None,
        session_id: Optional[str] = None,
        application_id: Optional[str] = None,
        permissions: Optional[List[str]] = None,
        scope: ContextScope = ContextScope.SINGLE_REQUEST,
        sensitivity_levels: Optional[List[DataSensitivity]] = None,
        data_filters: Optional[Dict[str, Any]] = None,
        ttl_seconds: int = 3600,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> MCPContext:
        """
        Create a new MCP context.
        
        Args:
            user_id: User identifier
            account_id: Account identifier
            session_id: Session identifier
            application_id: Application identifier
            permissions: List of granted permissions
            scope: Context scope
            sensitivity_levels: Allowed sensitivity levels
            data_filters: Data access filters
            ttl_seconds: Time to live in seconds
            metadata: Additional metadata
            
        Returns:
            New MCPContext
        """
        # Enforce max contexts limit
        if len(self._contexts) >= self.max_contexts:
            self._evict_oldest_context()
        
        expires_at = datetime.utcnow() + timedelta(seconds=ttl_seconds)
        
        context = MCPContext(
            session_id=session_id,
            account_id=account_id,
            user_id=user_id,
            application_id=application_id,
            scope=scope,
            permissions=permissions or [],
            sensitivity_levels=sensitivity_levels or [DataSensitivity.PUBLIC],
            data_filters=data_filters or {},
            expires_at=expires_at,
            metadata=metadata or {},
        )
        
        self._contexts[context.context_id] = context
        
        if session_id:
            self._session_contexts[session_id] = context.context_id
        
        self._access_counts[context.context_id] = 0
        
        logger.info(f"Created context {context.context_id} for user {user_id}")
        
        return context
    
    def create_from_template(
        self,
        template_name: str,
        user_id: Optional[str] = None,
        account_id: Optional[str] = None,
        session_id: Optional[str] = None,
        overrides: Optional[Dict[str, Any]] = None,
    ) -> Optional[MCPContext]:
        """
        Create a context from a predefined template.
        
        Args:
            template_name: Name of the template
            user_id: User identifier
            account_id: Account identifier
            session_id: Session identifier
            overrides: Optional overrides for template values
            
        Returns:
            MCPContext or None if template not found
        """
        template = self.TEMPLATES.get(template_name)
        if not template:
            return None
        
        overrides = overrides or {}
        
        return self.create_context(
            user_id=user_id,
            account_id=account_id,
            session_id=session_id,
            scope=overrides.get("scope", template.scope),
            permissions=overrides.get("permissions", template.permissions),
            sensitivity_levels=overrides.get("sensitivity_levels", template.sensitivity_levels),
            data_filters={**template.default_filters, **overrides.get("data_filters", {})},
            ttl_seconds=overrides.get("ttl_seconds", template.ttl_seconds),
            metadata={"template": template_name, **overrides.get("metadata", {})},
        )
    
    def get_context(self, context_id: str) -> Optional[MCPContext]:
        """
        Get a context by ID.
        
        Args:
            context_id: Context identifier
            
        Returns:
            MCPContext or None
        """
        context = self._contexts.get(context_id)
        
        if context and context.is_expired:
            self._remove_context(context_id)
            return None
        
        if context:
            self._access_counts[context_id] += 1
        
        return context
    
    def get_context_by_session(self, session_id: str) -> Optional[MCPContext]:
        """
        Get context by session ID.
        
        Args:
            session_id: Session identifier
            
        Returns:
            MCPContext or None
        """
        context_id = self._session_contexts.get(session_id)
        if context_id:
            return self.get_context(context_id)
        return None
    
    def validate_context(self, context_id: str) -> bool:
        """
        Validate a context (exists and not expired).
        
        Args:
            context_id: Context identifier
            
        Returns:
            True if valid
        """
        context = self.get_context(context_id)
        return context is not None
    
    def revoke_context(self, context_id: str, reason: Optional[str] = None) -> bool:
        """
        Revoke a context before its expiration.
        
        Args:
            context_id: Context identifier
            reason: Optional reason for revocation
            
        Returns:
            True if revoked
        """
        context = self._contexts.get(context_id)
        if not context:
            return False
        
        context.log_access("context_revoked", "mcp_context", details={"reason": reason})
        self._remove_context(context_id)
        
        logger.info(f"Revoked context {context_id}: {reason}")
        return True
    
    def extend_context(self, context_id: str, additional_seconds: int) -> bool:
        """
        Extend the expiration of a context.
        
        Args:
            context_id: Context identifier
            additional_seconds: Seconds to add
            
        Returns:
            True if extended
        """
        context = self._contexts.get(context_id)
        if not context:
            return False
        
        context.expires_at = datetime.utcnow() + timedelta(seconds=additional_seconds)
        return True
    
    async def cleanup_expired(self) -> int:
        """
        Clean up all expired contexts.
        
        Returns:
            Number of contexts removed
        """
        expired_ids = [
            cid for cid, ctx in self._contexts.items()
            if ctx.is_expired
        ]
        
        for cid in expired_ids:
            self._remove_context(cid)
        
        if expired_ids:
            logger.info(f"Cleaned up {len(expired_ids)} expired contexts")
        
        return len(expired_ids)
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get context manager statistics."""
        active_contexts = [c for c in self._contexts.values() if not c.is_expired]
        expired_contexts = [c for c in self._contexts.values() if c.is_expired]
        
        return {
            "total_contexts": len(self._contexts),
            "active_contexts": len(active_contexts),
            "expired_contexts": len(expired_contexts),
            "session_mappings": len(self._session_contexts),
            "total_accesses": sum(self._access_counts.values()),
            "average_accesses_per_context": (
                sum(self._access_counts.values()) / len(self._access_counts)
                if self._access_counts else 0
            ),
        }
    
    def _remove_context(self, context_id: str) -> None:
        """Remove a context from all tracking."""
        context = self._contexts.pop(context_id, None)
        
        if context and context.session_id:
            self._session_contexts.pop(context.session_id, None)
        
        self._access_counts.pop(context_id, None)
    
    def _evict_oldest_context(self) -> None:
        """Evict the oldest/least used context."""
        if not self._contexts:
            return
        
        # Find oldest context
        oldest_id = min(
            self._contexts.keys(),
            key=lambda cid: self._contexts[cid].created_at
        )
        
        self._remove_context(oldest_id)
        logger.warning(f"Evicted oldest context {oldest_id} due to limit")
