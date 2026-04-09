"""
Compliance MCP Server

Provides secure access to compliance data for AI systems.
Supports KYC/KYB status, sanctions screening, and regulatory data.

Author: Eng. llunzwe
"""

import logging
from typing import Any, Dict, List, Optional

from .base_mcp_server import BaseMCPServer
from ..protocol.context_manager import MCPContext, DataSensitivity
from ..protocol.permission_handler import PermissionHandler

logger = logging.getLogger(__name__)


class ComplianceMCPServer(BaseMCPServer[Dict[str, Any]]):
    """
    MCP Server for compliance data.
    
    Provides AI systems with secure access to:
    - KYC/KYB verification status
    - Sanctions screening results
    - AML alerts
    - Regulatory flags
    """
    
    SENSITIVE_FIELDS = {
        "full_document_images",
        "biometric_data",
        "investigation_notes",
    }
    
    def __init__(
        self,
        repository: Any,
        permission_handler: Optional[PermissionHandler] = None,
    ):
        super().__init__(
            resource_name="compliance",
            permission_handler=permission_handler,
            default_sensitivity=DataSensitivity.RESTRICTED,
        )
        self.repository = repository
    
    async def get_kyc_status(
        self,
        context: MCPContext,
        account_id: str,
    ) -> Dict[str, Any]:
        """Get KYC verification status."""
        await self._check_permission(context, "read", account_id)
        
        status = await self.repository.get_kyc_status(account_id)
        
        filtered = self._filter_fields(context, status)
        self._log_access(context, "get_kyc_status", 1, {"account_id": account_id})
        return filtered
    
    async def check_sanctions(
        self,
        context: MCPContext,
        account_id: str,
    ) -> Dict[str, Any]:
        """Check sanctions screening status."""
        await self._check_permission(context, "read", account_id)
        
        result = await self.repository.check_sanctions(account_id)
        
        self._log_access(context, "check_sanctions", 1, {"account_id": account_id})
        return result
    
    async def get_aml_alerts(
        self,
        context: MCPContext,
        account_id: Optional[str] = None,
        status: Optional[str] = None,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        """Get AML alerts."""
        # Requires special permission
        if "read:aml" not in context.permissions and "admin" not in context.permissions:
            from .base_mcp_server import MCPAccessDenied
            raise MCPAccessDenied("Access denied: AML data requires special permission")
        
        alerts = await self.repository.get_aml_alerts(
            account_id=account_id,
            status=status,
            limit=limit,
        )
        
        filtered = self._filter_fields_list(context, alerts)
        self._log_access(context, "get_aml_alerts", len(filtered), {"account_id": account_id})
        return filtered
    
    async def get_regulatory_flags(
        self,
        context: MCPContext,
        account_id: str,
    ) -> List[Dict[str, Any]]:
        """Get regulatory flags for an account."""
        await self._check_permission(context, "read", account_id)
        
        flags = await self.repository.get_regulatory_flags(account_id)
        
        self._log_access(context, "get_regulatory_flags", len(flags), {"account_id": account_id})
        return flags
    
    async def get_verification_documents(
        self,
        context: MCPContext,
        account_id: str,
    ) -> List[Dict[str, Any]]:
        """Get list of verification documents."""
        await self._check_permission(context, "read", account_id)
        
        docs = await self.repository.get_verification_documents(account_id)
        
        # Only return metadata, not actual documents
        filtered = [
            {
                "document_type": d.get("document_type"),
                "status": d.get("status"),
                "uploaded_at": d.get("uploaded_at"),
                "verified_at": d.get("verified_at"),
            }
            for d in docs
        ]
        
        self._log_access(context, "get_verification_documents", len(filtered), {"account_id": account_id})
        return filtered
    
    async def get_compliance_summary(
        self,
        context: MCPContext,
        account_id: str,
    ) -> Dict[str, Any]:
        """Get overall compliance summary."""
        await self._check_permission(context, "read", account_id)
        
        summary = await self.repository.get_compliance_summary(account_id)
        
        self._log_access(context, "get_compliance_summary", 1, {"account_id": account_id})
        return summary
    
    async def health_check(self) -> Dict[str, Any]:
        """Health check."""
        try:
            await self.repository.health_check()
            return {"status": "healthy", "resource": self.resource_name}
        except Exception as e:
            return {"status": "unhealthy", "error": str(e)}
