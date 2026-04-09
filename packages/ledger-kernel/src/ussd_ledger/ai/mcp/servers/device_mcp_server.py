"""
Device MCP Server

Provides secure access to device fingerprint data for AI systems.
Supports trust scores, device history, and fingerprint analysis.

Author: Eng. llunzwe
"""

import logging
from typing import Any, Dict, List, Optional

from .base_mcp_server import BaseMCPServer
from ..protocol.context_manager import MCPContext, DataSensitivity
from ..protocol.permission_handler import PermissionHandler

logger = logging.getLogger(__name__)


class DeviceMCPServer(BaseMCPServer[Dict[str, Any]]):
    """
    MCP Server for device fingerprint data.
    
    Provides AI systems with secure access to:
    - Device trust scores
    - Device history
    - Fingerprint analysis
    - Blacklist status
    """
    
    SENSITIVE_FIELDS = {
        "raw_fingerprint",
        "device_imei",
        "sim_serial",
    }
    
    def __init__(
        self,
        repository: Any,
        permission_handler: Optional[PermissionHandler] = None,
    ):
        super().__init__(
            resource_name="devices",
            permission_handler=permission_handler,
            default_sensitivity=DataSensitivity.CONFIDENTIAL,
        )
        self.repository = repository
    
    async def get_trust_score(
        self,
        context: MCPContext,
        device_fingerprint: str,
    ) -> Dict[str, Any]:
        """Get trust score for a device."""
        await self._check_permission(context, "read")
        
        score = await self.repository.get_trust_score(device_fingerprint)
        
        filtered = self._filter_fields(context, score)
        self._log_access(context, "get_trust_score", 1, {"fingerprint": device_fingerprint[:16]})
        return filtered
    
    async def get_device_history(
        self,
        context: MCPContext,
        device_fingerprint: str,
        days: int = 30,
    ) -> List[Dict[str, Any]]:
        """Get device usage history."""
        await self._check_permission(context, "read")
        
        history = await self.repository.get_device_history(
            device_fingerprint=device_fingerprint,
            days=days,
        )
        
        filtered = self._filter_fields_list(context, history)
        self._log_access(context, "get_device_history", len(filtered), {"fingerprint": device_fingerprint[:16]})
        return filtered
    
    async def check_blacklist(
        self,
        context: MCPContext,
        device_fingerprint: str,
    ) -> Dict[str, Any]:
        """Check if device is blacklisted."""
        await self._check_permission(context, "read")
        
        result = await self.repository.check_blacklist(device_fingerprint)
        
        self._log_access(context, "check_blacklist", 1, {"fingerprint": device_fingerprint[:16]})
        return result
    
    async def get_account_devices(
        self,
        context: MCPContext,
        account_id: str,
        limit: int = 10,
    ) -> List[Dict[str, Any]]:
        """Get devices used by an account."""
        await self._check_permission(context, "read", account_id)
        
        devices = await self.repository.get_account_devices(
            account_id=account_id,
            limit=limit,
        )
        
        filtered = self._filter_fields_list(context, devices)
        self._log_access(context, "get_account_devices", len(filtered), {"account_id": account_id})
        return filtered
    
    async def get_similar_devices(
        self,
        context: MCPContext,
        device_fingerprint: str,
        threshold: float = 0.8,
    ) -> List[Dict[str, Any]]:
        """Get similar device fingerprints."""
        await self._check_permission(context, "read")
        
        devices = await self.repository.get_similar_devices(
            device_fingerprint=device_fingerprint,
            threshold=threshold,
        )
        
        self._log_access(context, "get_similar_devices", len(devices), {"fingerprint": device_fingerprint[:16]})
        return devices
    
    async def analyze_device_patterns(
        self,
        context: MCPContext,
        account_id: str,
        days: int = 30,
    ) -> Dict[str, Any]:
        """Analyze device usage patterns for an account."""
        await self._check_permission(context, "read", account_id)
        
        analysis = await self.repository.analyze_device_patterns(
            account_id=account_id,
            days=days,
        )
        
        self._log_access(context, "analyze_device_patterns", 1, {"account_id": account_id})
        return analysis
    
    async def health_check(self) -> Dict[str, Any]:
        """Health check."""
        try:
            await self.repository.health_check()
            return {"status": "healthy", "resource": self.resource_name}
        except Exception as e:
            return {"status": "unhealthy", "error": str(e)}
