"""
Session MCP Server

Provides secure access to USSD session data for AI systems.
Supports session context, history, and behavioral analysis.

Author: Eng. llunzwe
"""

import logging
from typing import Any, Dict, List, Optional

from .base_mcp_server import BaseMCPServer
from ..protocol.context_manager import MCPContext, DataSensitivity
from ..protocol.permission_handler import PermissionHandler

logger = logging.getLogger(__name__)


class SessionMCPServer(BaseMCPServer[Dict[str, Any]]):
    """
    MCP Server for USSD session data.
    
    Provides AI systems with secure access to session information
    for conversational context and behavioral analysis.
    
    Exposed Data:
    - Session state and context
    - Session history
    - Navigation patterns
    - Session events
    """
    
    SENSITIVE_FIELDS = {
        "pin_entered",
        "auth_credentials",
        "raw_input_buffer",
    }
    
    def __init__(
        self,
        repository: Any,
        permission_handler: Optional[PermissionHandler] = None,
    ):
        super().__init__(
            resource_name="sessions",
            permission_handler=permission_handler,
            default_sensitivity=DataSensitivity.INTERNAL,
        )
        self.repository = repository
    
    async def get_current_context(
        self,
        context: MCPContext,
        session_id: str,
    ) -> Dict[str, Any]:
        """Get current session context."""
        await self._check_permission(context, "read", session_id)
        
        session = await self.repository.get_session(session_id)
        if not session:
            self._handle_not_found(session_id)
        
        filtered = self._filter_fields(context, session)
        self._log_access(context, "get_current_context", 1, {"session_id": session_id})
        return filtered
    
    async def get_history(
        self,
        context: MCPContext,
        session_id: str,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        """Get session navigation history."""
        await self._check_permission(context, "read", session_id)
        
        history = await self.repository.get_session_history(
            session_id=session_id,
            limit=limit,
        )
        
        filtered = self._filter_fields_list(context, history)
        self._log_access(context, "get_history", len(filtered), {"session_id": session_id})
        return filtered
    
    async def get_events(
        self,
        context: MCPContext,
        session_id: str,
        event_types: Optional[List[str]] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """Get session events."""
        await self._check_permission(context, "read", session_id)
        
        events = await self.repository.get_session_events(
            session_id=session_id,
            event_types=event_types,
            limit=limit,
        )
        
        filtered = self._filter_fields_list(context, events)
        self._log_access(context, "get_events", len(filtered), {"session_id": session_id})
        return filtered
    
    async def get_user_sessions(
        self,
        context: MCPContext,
        account_id: str,
        days: int = 7,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        """Get recent sessions for a user."""
        await self._check_permission(context, "read", account_id)
        
        sessions = await self.repository.get_user_sessions(
            account_id=account_id,
            days=days,
            limit=limit,
        )
        
        filtered = self._filter_fields_list(context, sessions)
        self._log_access(context, "get_user_sessions", len(filtered), {"account_id": account_id})
        return filtered
    
    async def get_journey_analysis(
        self,
        context: MCPContext,
        session_id: str,
    ) -> Dict[str, Any]:
        """Get user journey analysis for a session."""
        await self._check_permission(context, "read", session_id)
        
        analysis = await self.repository.get_journey_analysis(session_id)
        
        self._log_access(context, "get_journey_analysis", 1, {"session_id": session_id})
        return analysis
    
    async def health_check(self) -> Dict[str, Any]:
        """Health check."""
        try:
            await self.repository.health_check()
            return {"status": "healthy", "resource": self.resource_name}
        except Exception as e:
            return {"status": "unhealthy", "error": str(e)}
