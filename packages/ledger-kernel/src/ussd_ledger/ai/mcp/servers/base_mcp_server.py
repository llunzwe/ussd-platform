"""
Base MCP Server

Abstract base class for all MCP servers providing common functionality
for secure, auditable data access.

Author: Eng. llunzwe
"""

import logging
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional, TypeVar, Generic
from datetime import datetime

from ..protocol.context_manager import MCPContext, DataSensitivity
from ..protocol.permission_handler import PermissionHandler, Permission

logger = logging.getLogger(__name__)

T = TypeVar('T')


class MCPAccessDenied(Exception):
    """Exception raised when MCP access is denied."""
    
    def __init__(self, message: str = "Access denied", 
                 resource: Optional[str] = None,
                 action: Optional[str] = None,
                 context_id: Optional[str] = None):
        """
        Initialize access denied exception.
        
        Args:
            message: Error message
            resource: Resource that was being accessed
            action: Action that was denied
            context_id: Context ID of the request
        """
        super().__init__(message)
        self.resource = resource
        self.action = action
        self.context_id = context_id
        self.timestamp = datetime.utcnow().isoformat()


class MCPResourceNotFound(Exception):
    """Exception raised when MCP resource is not found."""
    
    def __init__(self, message: str = "Resource not found",
                 resource_type: Optional[str] = None,
                 resource_id: Optional[str] = None):
        """
        Initialize resource not found exception.
        
        Args:
            message: Error message
            resource_type: Type of resource
            resource_id: ID of resource that was not found
        """
        super().__init__(message)
        self.resource_type = resource_type
        self.resource_id = resource_id
        self.timestamp = datetime.utcnow().isoformat()


class BaseMCPServer(ABC, Generic[T]):
    """
    Abstract base class for MCP servers.
    
    Provides:
    - Permission checking
    - Audit logging
    - Data filtering
    - Error handling
    - Rate limiting hooks
    
    Type Parameters:
        T: The type of data returned by this server
    
    Example:
        ```python
        class MyMCPServer(BaseMCPServer[MyDataType]):
            def __init__(self, repository):
                super().__init__("my_resource")
                self.repository = repository
            
            async def get(self, context, resource_id):
                await self._check_permission(context, "read", resource_id)
                data = await self.repository.get(resource_id)
                return self._filter_fields(context, data)
        ```
    """
    
    def __init__(
        self,
        resource_name: str,
        permission_handler: Optional[PermissionHandler] = None,
        default_sensitivity: DataSensitivity = DataSensitivity.INTERNAL,
    ):
        """
        Initialize the MCP server.
        
        Args:
            resource_name: Name of the resource this server manages
            permission_handler: Permission handler instance
            default_sensitivity: Default data sensitivity level
        """
        self.resource_name = resource_name
        self.permission_handler = permission_handler or PermissionHandler()
        self.default_sensitivity = default_sensitivity
        self._query_count = 0
        self._error_count = 0
    
    async def _check_permission(
        self,
        context: MCPContext,
        action: str,
        resource_id: Optional[str] = None,
        sensitivity: Optional[DataSensitivity] = None,
    ) -> None:
        """
        Check if context has permission for an action.
        
        Args:
            context: MCP context
            action: Action to check
            resource_id: Optional resource ID
            sensitivity: Optional sensitivity override
            
        Raises:
            MCPAccessDenied: If permission check fails
        """
        if not self.permission_handler.check_permission(
            context=context,
            action=action,
            resource=self.resource_name,
            resource_id=resource_id,
            sensitivity=sensitivity or self.default_sensitivity,
        ):
            context.log_access(
                operation=f"{action}_denied",
                table=self.resource_name,
                details={"resource_id": resource_id},
            )
            raise MCPAccessDenied(
                f"Access denied: {action} on {self.resource_name}"
            )
    
    def _filter_fields(
        self,
        context: MCPContext,
        data: Dict[str, Any],
    ) -> Dict[str, Any]:
        """
        Filter data fields based on context permissions.
        
        Args:
            context: MCP context
            data: Data dictionary
            
        Returns:
            Filtered data
        """
        return self.permission_handler.filter_fields(
            context=context,
            resource=self.resource_name,
            data=data,
        )
    
    def _filter_fields_list(
        self,
        context: MCPContext,
        data_list: List[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        """
        Filter fields for a list of data items.
        
        Args:
            context: MCP context
            data_list: List of data dictionaries
            
        Returns:
            List of filtered data
        """
        return [self._filter_fields(context, item) for item in data_list]
    
    def _log_access(
        self,
        context: MCPContext,
        operation: str,
        record_count: int = 0,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        """
        Log a data access operation.
        
        Args:
            context: MCP context
            operation: Operation performed
            record_count: Number of records accessed
            details: Additional details
        """
        context.log_access(
            operation=operation,
            table=self.resource_name,
            record_count=record_count,
            details=details,
        )
        self._query_count += 1
    
    def _log_error(
        self,
        context: MCPContext,
        operation: str,
        error: str,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        """
        Log an error.
        
        Args:
            context: MCP context
            operation: Operation that failed
            error: Error message
            details: Additional details
        """
        logger.error(f"MCP Server {self.resource_name}: {operation} failed: {error}")
        context.log_access(
            operation=f"{operation}_error",
            table=self.resource_name,
            details={"error": error, **(details or {})},
        )
        self._error_count += 1
    
    def _handle_not_found(self, resource_id: str) -> None:
        """
        Handle resource not found scenario.
        
        Args:
            resource_id: ID of the resource that was not found
            
        Raises:
            MCPResourceNotFound: Always
        """
        raise MCPResourceNotFound(
            f"{self.resource_name} with id '{resource_id}' not found"
        )
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get server statistics."""
        return {
            "resource_name": self.resource_name,
            "query_count": self._query_count,
            "error_count": self._error_count,
            "error_rate": (
                self._error_count / self._query_count
                if self._query_count > 0 else 0
            ),
        }
    
    @abstractmethod
    async def health_check(self) -> Dict[str, Any]:
        """
        Perform health check.
        
        Returns:
            Health status dictionary with keys:
            - status: "healthy" or "unhealthy"
            - details: Additional health check details
            - timestamp: ISO format timestamp
            
        Raises:
            NotImplementedError: If not implemented by subclass
        """
        raise NotImplementedError(
            f"MCP Server {self.__class__.__name__} must implement health_check()"
        )
