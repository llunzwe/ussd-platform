"""MCP (Model Context Protocol) module for secure AI data access."""

from .protocol.context_manager import MCPContext, MCPContextManager
from .protocol.permission_handler import PermissionHandler, PermissionLevel
from .client.mcp_client import MCPClient

__all__ = [
    "MCPContext",
    "MCPContextManager",
    "PermissionHandler",
    "PermissionLevel",
    "MCPClient",
]
