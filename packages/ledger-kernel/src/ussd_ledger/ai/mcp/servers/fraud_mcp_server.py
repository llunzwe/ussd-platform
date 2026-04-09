"""
Fraud MCP Server

Provides secure access to fraud detection data for AI systems.
Supports risk scores, fraud cases, and detection rules.

Author: Eng. llunzwe
"""

import logging
from typing import Any, Dict, List, Optional

from .base_mcp_server import BaseMCPServer
from ..protocol.context_manager import MCPContext, DataSensitivity
from ..protocol.permission_handler import PermissionHandler

logger = logging.getLogger(__name__)


class FraudMCPServer(BaseMCPServer[Dict[str, Any]]):
    """
    MCP Server for fraud detection data.
    
    Provides AI systems with secure access to:
    - Risk scores
    - Fraud cases
    - Detection rules
    - Pattern analysis
    """
    
    SENSITIVE_FIELDS = {
        "investigation_notes",
        "internal_flags",
        "raw_detection_data",
    }
    
    def __init__(
        self,
        repository: Any,
        permission_handler: Optional[PermissionHandler] = None,
    ):
        super().__init__(
            resource_name="fraud",
            permission_handler=permission_handler,
            default_sensitivity=DataSensitivity.RESTRICTED,
        )
        self.repository = repository
    
    async def get_risk_score(
        self,
        context: MCPContext,
        account_id: str,
    ) -> Dict[str, Any]:
        """Get current risk score for an account."""
        await self._check_permission(context, "read", account_id)
        
        score = await self.repository.get_risk_score(account_id)
        
        filtered = self._filter_fields(context, score)
        self._log_access(context, "get_risk_score", 1, {"account_id": account_id})
        return filtered
    
    async def get_risk_history(
        self,
        context: MCPContext,
        account_id: str,
        days: int = 30,
    ) -> List[Dict[str, Any]]:
        """Get risk score history."""
        await self._check_permission(context, "read", account_id)
        
        history = await self.repository.get_risk_history(
            account_id=account_id,
            days=days,
        )
        
        filtered = self._filter_fields_list(context, history)
        self._log_access(context, "get_risk_history", len(filtered), {"account_id": account_id})
        return filtered
    
    async def get_fraud_cases(
        self,
        context: MCPContext,
        account_id: Optional[str] = None,
        status: Optional[str] = None,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        """Get fraud cases."""
        # This is sensitive - requires special permission
        if "read:fraud_cases" not in context.permissions and "admin" not in context.permissions:
            raise self._access_denied()
        
        cases = await self.repository.get_fraud_cases(
            account_id=account_id,
            status=status,
            limit=limit,
        )
        
        filtered = self._filter_fields_list(context, cases)
        self._log_access(context, "get_fraud_cases", len(filtered), {"account_id": account_id})
        return filtered
    
    async def get_detection_rules(
        self,
        context: MCPContext,
        active_only: bool = True,
    ) -> List[Dict[str, Any]]:
        """Get fraud detection rules."""
        if "read:fraud_rules" not in context.permissions and "admin" not in context.permissions:
            raise self._access_denied()
        
        rules = await self.repository.get_detection_rules(active_only=active_only)
        
        self._log_access(context, "get_detection_rules", len(rules), {})
        return rules
    
    async def write_risk_score(
        self,
        context: MCPContext,
        account_id: str,
        score: int,
        factors: List[str],
    ) -> bool:
        """Write a risk score (for AI fraud detection)."""
        await self._check_permission(context, "write", account_id)
        
        success = await self.repository.save_risk_score(
            account_id=account_id,
            score=score,
            factors=factors,
            source="ai_model",
        )
        
        self._log_access(
            context,
            "write_risk_score",
            1,
            {"account_id": account_id, "score": score},
        )
        return success
    
    async def get_velocity_metrics(
        self,
        context: MCPContext,
        account_id: str,
        window_minutes: int = 60,
    ) -> Dict[str, Any]:
        """Get velocity metrics for an account."""
        await self._check_permission(context, "read", account_id)
        
        metrics = await self.repository.get_velocity_metrics(
            account_id=account_id,
            window_minutes=window_minutes,
        )
        
        self._log_access(context, "get_velocity_metrics", 1, {"account_id": account_id})
        return metrics
    
    def _access_denied(self):
        """Create access denied exception."""
        from .base_mcp_server import MCPAccessDenied
        return MCPAccessDenied("Access denied: insufficient fraud permissions")
    
    async def health_check(self) -> Dict[str, Any]:
        """Health check."""
        try:
            await self.repository.health_check()
            return {"status": "healthy", "resource": self.resource_name}
        except Exception as e:
            return {"status": "unhealthy", "error": str(e)}
