"""
MCP Client

Unified client for accessing all MCP servers.
Provides a simple interface for AI systems to access USSD Kernel data.

Author: Eng. llunzwe
"""

import logging
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from ..protocol.context_manager import MCPContext
from ..servers.session_mcp_server import SessionMCPServer
from ..servers.device_mcp_server import DeviceMCPServer
from ..servers.compliance_mcp_server import ComplianceMCPServer

logger = logging.getLogger(__name__)


@dataclass
class MCPClientConfig:
    """Configuration for MCP client."""
    enable_session_server: bool = True
    enable_device_server: bool = True
    enable_compliance_server: bool = False  # Disabled by default (highly sensitive)
    
    # Rate limiting
    max_requests_per_minute: int = 1000
    
    # Timeout
    default_timeout_seconds: int = 30


class MCPClient:
    """
    Unified client for all MCP servers.
    
    Provides a clean interface for AI systems to access
    USSD Kernel data through MCP protocol.
    
    Example:
        ```python
        client = MCPClient(
            session_server=session_mcp_server,
            device_server=device_mcp_server,
            # ... other servers
        )
        
        # Use with context
        context = mcp_context_manager.create_context(
            user_id="user_123",
            permissions=["read:sessions"]
        )
        
        # Access session data
        session = await client.session.get(context, session_id="sess_123")
        ```
    """
    
    def __init__(
        self,
        session_server: Optional[SessionMCPServer] = None,
        device_server: Optional[DeviceMCPServer] = None,
        compliance_server: Optional[ComplianceMCPServer] = None,
        config: Optional[MCPClientConfig] = None,
    ):
        """
        Initialize MCP client.
        
        Args:
            session_server: Session MCP server
            device_server: Device MCP server
            compliance_server: Compliance MCP server
            config: Client configuration
        """
        self.session = session_server
        self.device = device_server
        self.compliance = compliance_server
        self.config = config or MCPClientConfig()
        
        # Track request counts for rate limiting
        self._request_count = 0
        self._last_reset = 0
    
    async def _check_rate_limit(self) -> bool:
        """Check if request is within rate limit."""
        import time
        
        now = int(time.time())
        if now - self._last_reset >= 60:
            self._request_count = 0
            self._last_reset = now
        
        if self._request_count >= self.config.max_requests_per_minute:
            return False
        
        self._request_count += 1
        return True
    
    async def execute_with_context(
        self,
        server: str,
        operation: str,
        context: MCPContext,
        **kwargs
    ) -> Any:
        """
        Execute operation on specified server with context.
        
        Args:
            server: Server name (session, device, compliance)
            operation: Operation name
            context: MCP context
            **kwargs: Operation parameters
        
        Returns:
            Operation result
        """
        if not await self._check_rate_limit():
            raise Exception("Rate limit exceeded")
        
        # Get server instance
        server_instance = getattr(self, server, None)
        if not server_instance:
            raise Exception(f"Server '{server}' not available")
        
        # Execute operation
        method = getattr(server_instance, operation, None)
        if not method:
            raise Exception(f"Operation '{operation}' not found on server '{server}'")
        
        return await method(context, **kwargs)
