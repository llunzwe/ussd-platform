"""
MCP Permission Handler

Manages permissions and access control for MCP servers.
Implements fine-grained authorization with resource-level controls.

Author: Eng. llunzwe
"""

import fnmatch
import logging
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set

from .context_manager import MCPContext, DataSensitivity

logger = logging.getLogger(__name__)


class PermissionLevel(Enum):
    """Permission levels for MCP access."""
    NONE = "none"              # No access
    READ = "read"              # Read-only access
    WRITE = "write"            # Read and write
    ADMIN = "admin"            # Full administrative access


@dataclass
class Permission:
    """
    A single permission definition.
    
    Attributes:
        resource: Resource type (e.g., "accounts", "transactions")
        action: Action allowed (e.g., "read", "write", "delete")
        conditions: Optional conditions for the permission
        description: Human-readable description
    """
    resource: str
    action: str
    conditions: Dict[str, Any] = field(default_factory=dict)
    description: str = ""
    
    def matches(self, resource: str, action: str) -> bool:
        """Check if permission matches resource and action."""
        # Support wildcards
        resource_match = fnmatch.fnmatch(resource, self.resource)
        action_match = fnmatch.fnmatch(action, self.action)
        return resource_match and action_match
    
    def to_string(self) -> str:
        """Convert to permission string."""
        return f"{self.action}:{self.resource}"
    
    @classmethod
    def from_string(cls, permission_str: str, **kwargs) -> "Permission":
        """Create from permission string."""
        parts = permission_str.split(":", 1)
        if len(parts) != 2:
            raise ValueError(f"Invalid permission string: {permission_str}")
        
        return cls(
            action=parts[0],
            resource=parts[1],
            **kwargs
        )


@dataclass
class ResourcePolicy:
    """
    Access policy for a resource.
    
    Attributes:
        resource: Resource name
        allowed_actions: List of allowed actions
        required_sensitivity: Minimum sensitivity level required
        field_restrictions: Fields that can/cannot be accessed
        rate_limits: Rate limiting configuration
        audit_required: Whether to audit all access
    """
    resource: str
    allowed_actions: List[str] = field(default_factory=lambda: ["read"])
    required_sensitivity: DataSensitivity = DataSensitivity.INTERNAL
    field_restrictions: Dict[str, List[str]] = field(default_factory=dict)
    rate_limits: Dict[str, Any] = field(default_factory=dict)
    audit_required: bool = True
    
    def allows_action(self, action: str) -> bool:
        """Check if action is allowed."""
        return action in self.allowed_actions
    
    def get_allowed_fields(self, all_fields: List[str]) -> List[str]:
        """Get list of allowed fields based on restrictions."""
        if "include" in self.field_restrictions:
            return [f for f in all_fields if f in self.field_restrictions["include"]]
        
        if "exclude" in self.field_restrictions:
            return [f for f in all_fields if f not in self.field_restrictions["exclude"]]
        
        return all_fields


class PermissionHandler:
    """
    Handler for MCP permissions.
    
    Provides:
    - Permission validation
    - Resource policy enforcement
    - Rate limiting
    - Audit logging integration
    
    Example:
        ```python
        handler = PermissionHandler()
        
        # Define policies
        handler.register_policy(ResourcePolicy(
            resource="accounts",
            allowed_actions=["read"],
            required_sensitivity=DataSensitivity.INTERNAL,
            field_restrictions={"exclude": ["pin_hash", "security_question"]}
        ))
        
        # Check permission
        if handler.check_permission(context, "read", "accounts", account_id="123"):
            # Access granted - proceed with data access
            logger.debug("Permission granted for accounts read")
        ```
    """
    
    # Standard permission definitions
    STANDARD_PERMISSIONS = {
        # Account permissions
        "read:accounts": Permission(
            action="read",
            resource="accounts",
            description="Read account information",
        ),
        "write:accounts": Permission(
            action="write",
            resource="accounts",
            description="Modify account information",
        ),
        
        # Transaction permissions
        "read:transactions": Permission(
            action="read",
            resource="transactions",
            description="Read transaction history",
        ),
        "write:transactions": Permission(
            action="write",
            resource="transactions",
            description="Create new transactions",
        ),
        
        # Session permissions
        "read:sessions": Permission(
            action="read",
            resource="sessions",
            description="Read session data",
        ),
        "write:sessions": Permission(
            action="write",
            resource="sessions",
            description="Modify session data",
        ),
        
        # Device permissions
        "read:devices": Permission(
            action="read",
            resource="devices",
            description="Read device fingerprint data",
        ),
        
        # Fraud permissions
        "read:fraud": Permission(
            action="read",
            resource="fraud",
            description="Read fraud detection data",
        ),
        "write:fraud": Permission(
            action="write",
            resource="fraud",
            description="Write fraud scores and cases",
        ),
        
        # Ledger permissions
        "read:ledger": Permission(
            action="read",
            resource="ledger",
            description="Read immutable ledger data",
        ),
        
        # Compliance permissions
        "read:compliance": Permission(
            action="read",
            resource="compliance",
            description="Read compliance data",
        ),
        
        # Admin permissions
        "admin": Permission(
            action="*",
            resource="*",
            description="Full administrative access",
        ),
    }
    
    def __init__(self):
        """Initialize the permission handler."""
        self._policies: Dict[str, ResourcePolicy] = {}
        self._custom_permissions: Dict[str, Permission] = {}
        self._rate_limiters: Dict[str, Any] = {}
    
    def register_policy(self, policy: ResourcePolicy) -> None:
        """
        Register a resource policy.
        
        Args:
            policy: Resource policy to register
        """
        self._policies[policy.resource] = policy
        logger.debug(f"Registered policy for resource: {policy.resource}")
    
    def register_custom_permission(self, permission: Permission) -> None:
        """
        Register a custom permission.
        
        Args:
            permission: Custom permission definition
        """
        key = permission.to_string()
        self._custom_permissions[key] = permission
    
    def check_permission(
        self,
        context: MCPContext,
        action: str,
        resource: str,
        resource_id: Optional[str] = None,
        sensitivity: Optional[DataSensitivity] = None,
    ) -> bool:
        """
        Check if context has permission for an action on a resource.
        
        Args:
            context: MCP context
            action: Action to check (read, write, delete, etc.)
            resource: Resource to access
            resource_id: Specific resource ID (for ownership checks)
            sensitivity: Data sensitivity level
            
        Returns:
            True if permission granted
        """
        # Check if context is expired
        if context.is_expired:
            logger.warning(f"Permission denied: context {context.context_id} expired")
            return False
        
        # Check sensitivity level
        if sensitivity and not context.can_access_sensitivity(sensitivity):
            logger.warning(
                f"Permission denied: context cannot access {sensitivity.value} data"
            )
            return False
        
        # Build permission string
        permission_str = f"{action}:{resource}"
        wildcard_permission = f"{action}:*"
        admin_permission = "admin"
        
        # Check if context has the permission
        has_permission = (
            permission_str in context.permissions or
            wildcard_permission in context.permissions or
            admin_permission in context.permissions
        )
        
        if not has_permission:
            logger.warning(
                f"Permission denied: context lacks {permission_str}"
            )
            return False
        
        # Check resource policy
        policy = self._policies.get(resource)
        if policy:
            # Check action
            if not policy.allows_action(action):
                logger.warning(f"Permission denied: action {action} not allowed on {resource}")
                return False
            
            # Check sensitivity
            if sensitivity and sensitivity.value > policy.required_sensitivity.value:
                logger.warning(f"Permission denied: sensitivity level too high")
                return False
        
        # Check ownership for sensitive operations
        if action in ["write", "delete"] and resource_id:
            if not self._check_ownership(context, resource, resource_id):
                logger.warning(f"Permission denied: ownership check failed")
                return False
        
        # Check rate limits
        if not self._check_rate_limit(context, resource, action):
            logger.warning(f"Permission denied: rate limit exceeded")
            return False
        
        return True
    
    def filter_fields(
        self,
        context: MCPContext,
        resource: str,
        data: Dict[str, Any],
    ) -> Dict[str, Any]:
        """
        Filter data fields based on permissions.
        
        Args:
            context: MCP context
            resource: Resource type
            data: Data dictionary
            
        Returns:
            Filtered data dictionary
        """
        policy = self._policies.get(resource)
        if not policy:
            return data
        
        allowed_fields = policy.get_allowed_fields(list(data.keys()))
        return {k: v for k, v in data.items() if k in allowed_fields}
    
    def get_permission_description(self, permission_str: str) -> str:
        """
        Get human-readable description of a permission.
        
        Args:
            permission_str: Permission string
            
        Returns:
            Description string
        """
        # Check standard permissions
        if permission_str in self.STANDARD_PERMISSIONS:
            return self.STANDARD_PERMISSIONS[permission_str].description
        
        # Check custom permissions
        if permission_str in self._custom_permissions:
            return self._custom_permissions[permission_str].description
        
        # Generate generic description
        try:
            perm = Permission.from_string(permission_str)
            return f"{perm.action.capitalize()} access to {perm.resource}"
        except ValueError:
            return "Unknown permission"
    
    def get_resource_permissions(self, resource: str) -> List[str]:
        """
        Get all permissions related to a resource.
        
        Args:
            resource: Resource name
            
        Returns:
            List of permission strings
        """
        permissions = []
        
        for key, perm in self.STANDARD_PERMISSIONS.items():
            if fnmatch.fnmatch(resource, perm.resource):
                permissions.append(key)
        
        for key, perm in self._custom_permissions.items():
            if fnmatch.fnmatch(resource, perm.resource):
                permissions.append(key)
        
        return permissions
    
    def validate_permissions(self, permissions: List[str]) -> List[str]:
        """
        Validate a list of permissions.
        
        Args:
            permissions: List of permission strings
            
        Returns:
            List of invalid permissions
        """
        invalid = []
        
        for perm_str in permissions:
            # Check if it's a standard permission
            if perm_str in self.STANDARD_PERMISSIONS:
                continue
            
            # Check if it's a custom permission
            if perm_str in self._custom_permissions:
                continue
            
            # Check if it follows the pattern
            try:
                Permission.from_string(perm_str)
            except ValueError:
                invalid.append(perm_str)
        
        return invalid
    
    def _check_ownership(
        self,
        context: MCPContext,
        resource: str,
        resource_id: str,
    ) -> bool:
        """Check if context owns the resource."""
        # For account-scoped resources
        if resource in ["accounts", "transactions"]:
            # Check if resource_id matches context's account
            if context.account_id and resource_id == context.account_id:
                return True
            
            # Check if context has admin permission
            if "admin" in context.permissions:
                return True
            
            return False
        
        # For session-scoped resources
        if resource == "sessions":
            if context.session_id and resource_id == context.session_id:
                return True
            
            if "admin" in context.permissions:
                return True
            
            return False
        
        # Default: allow for admin, deny for others
        return "admin" in context.permissions
    
    def _check_rate_limit(
        self,
        context: MCPContext,
        resource: str,
        action: str,
    ) -> bool:
        """Check rate limits for the operation."""
        policy = self._policies.get(resource)
        if not policy or not policy.rate_limits:
            return True
        
        # Build rate limit key
        limit_key = f"{context.context_id}:{resource}:{action}"
        
        # Get rate limit config
        max_requests = policy.rate_limits.get("max_requests", 100)
        window_seconds = policy.rate_limits.get("window_seconds", 60)
        
        # Check in-memory rate limiter
        current_count = self._rate_limiters.get(limit_key, 0)
        
        if current_count >= max_requests:
            logger.warning(f"Rate limit exceeded for {limit_key}")
            return False
        
        # Increment counter (in real implementation, use Redis with TTL)
        self._rate_limiters[limit_key] = current_count + 1
        
        return True
    
    def create_permission_set(
        self,
        role: str,
        custom_permissions: Optional[List[str]] = None,
    ) -> List[str]:
        """
        Create a permission set for a role.
        
        Args:
            role: Role name
            custom_permissions: Additional custom permissions
            
        Returns:
            List of permission strings
        """
        role_permissions = {
            "viewer": ["read:accounts", "read:transactions", "read:sessions"],
            "operator": [
                "read:accounts", "read:transactions", "read:sessions",
                "write:sessions"
            ],
            "analyst": [
                "read:accounts", "read:transactions", "read:sessions",
                "read:devices", "read:fraud", "read:ledger"
            ],
            "admin": ["admin"],
            "rag_system": ["read:accounts", "read:transactions", "read:sessions"],
            "fraud_detector": [
                "read:accounts", "read:transactions", "read:devices",
                "write:fraud"
            ],
            "support_agent": [
                "read:accounts", "read:transactions", "read:sessions",
                "write:sessions"
            ],
        }
        
        permissions = role_permissions.get(role, []).copy()
        
        if custom_permissions:
            permissions.extend(custom_permissions)
        
        return list(set(permissions))  # Deduplicate
