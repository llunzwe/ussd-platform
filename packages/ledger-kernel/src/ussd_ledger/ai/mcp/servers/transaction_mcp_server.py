"""
Transaction MCP Server

Provides secure access to transaction data for AI systems.
Supports historical queries, aggregations, and pattern analysis.

Author: Eng. llunzwe
"""

import logging
from typing import Any, Dict, List, Optional
from datetime import datetime, timedelta

from .base_mcp_server import BaseMCPServer, MCPAccessDenied, MCPResourceNotFound
from ..protocol.context_manager import MCPContext, DataSensitivity
from ..protocol.permission_handler import PermissionHandler

logger = logging.getLogger(__name__)


class TransactionMCPServer(BaseMCPServer[Dict[str, Any]]):
    """
    MCP Server for transaction data access.
    
    Provides AI systems with secure access to transaction history
    for analysis, recommendations, and fraud detection.
    
    Exposed Data:
    - Transaction history
    - Transaction details (amount, type, status)
    - Transaction patterns
    - Aggregated statistics
    
    Example:
        ```python
        server = TransactionMCPServer(transaction_repository)
        
        # Get transactions
        txs = await server.get_by_account(
            context,
            account_id="acc_123",
            days=30
        )
        
        # Get transaction statistics
        stats = await server.get_statistics(
            context,
            account_id="acc_123",
            days=90
        )
        ```
    """
    
    # Sensitive transaction fields
    SENSITIVE_FIELDS = {
        "pin_entered",
        "auth_token",
        "raw_request",
        "ip_address",
        "device_fingerprint_full",
    }
    
    def __init__(
        self,
        repository: Any,
        permission_handler: Optional[PermissionHandler] = None,
    ):
        """Initialize transaction MCP server."""
        super().__init__(
            resource_name="transactions",
            permission_handler=permission_handler,
            default_sensitivity=DataSensitivity.CONFIDENTIAL,
        )
        self.repository = repository
    
    async def get_by_id(
        self,
        context: MCPContext,
        transaction_id: str,
    ) -> Dict[str, Any]:
        """Get transaction by ID."""
        tx = await self.repository.get_transaction(transaction_id)
        if not tx:
            self._handle_not_found(transaction_id)
        
        # Check ownership
        await self._check_permission(context, "read", tx.get("account_id"))
        
        filtered = self._filter_fields(context, tx)
        self._log_access(context, "get_by_id", 1, {"tx_id": transaction_id})
        return filtered
    
    async def get_by_account(
        self,
        context: MCPContext,
        account_id: str,
        days: int = 30,
        transaction_type: Optional[str] = None,
        status: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """Get transactions for an account."""
        await self._check_permission(context, "read", account_id)
        
        days = min(days, 365)  # Limit history
        limit = min(limit, 1000)
        
        txs = await self.repository.get_transactions(
            account_id=account_id,
            days=days,
            transaction_type=transaction_type,
            status=status,
            limit=limit,
        )
        
        filtered = self._filter_fields_list(context, txs)
        self._log_access(
            context,
            "get_by_account",
            len(filtered),
            {"account_id": account_id, "days": days},
        )
        return filtered
    
    async def get_statistics(
        self,
        context: MCPContext,
        account_id: str,
        days: int = 30,
    ) -> Dict[str, Any]:
        """Get transaction statistics."""
        await self._check_permission(context, "read", account_id)
        
        stats = await self.repository.get_transaction_stats(
            account_id=account_id,
            days=days,
        )
        
        self._log_access(context, "get_statistics", 1, {"account_id": account_id})
        return stats
    
    async def get_category_breakdown(
        self,
        context: MCPContext,
        account_id: str,
        days: int = 30,
    ) -> Dict[str, Any]:
        """Get spending by category."""
        await self._check_permission(context, "read", account_id)
        
        breakdown = await self.repository.get_category_breakdown(
            account_id=account_id,
            days=days,
        )
        
        self._log_access(context, "get_category_breakdown", 1, {"account_id": account_id})
        return breakdown
    
    async def search(
        self,
        context: MCPContext,
        account_id: str,
        query: str,
        days: int = 90,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        """Search transactions."""
        await self._check_permission(context, "read", account_id)
        
        results = await self.repository.search_transactions(
            account_id=account_id,
            query=query,
            days=days,
            limit=limit,
        )
        
        filtered = self._filter_fields_list(context, results)
        self._log_access(context, "search", len(filtered), {"account_id": account_id, "query": query})
        return filtered
    
    async def get_merchant_frequency(
        self,
        context: MCPContext,
        account_id: str,
        days: int = 90,
        limit: int = 20,
    ) -> List[Dict[str, Any]]:
        """Get frequently used merchants/recipients."""
        await self._check_permission(context, "read", account_id)
        
        merchants = await self.repository.get_merchant_frequency(
            account_id=account_id,
            days=days,
            limit=limit,
        )
        
        self._log_access(context, "get_merchant_frequency", len(merchants), {"account_id": account_id})
        return merchants
    
    async def get_daily_volume(
        self,
        context: MCPContext,
        account_id: str,
        days: int = 30,
    ) -> List[Dict[str, Any]]:
        """Get daily transaction volume."""
        await self._check_permission(context, "read", account_id)
        
        volume = await self.repository.get_daily_volume(
            account_id=account_id,
            days=days,
        )
        
        self._log_access(context, "get_daily_volume", len(volume), {"account_id": account_id})
        return volume
    
    async def health_check(self) -> Dict[str, Any]:
        """Health check."""
        try:
            await self.repository.health_check()
            return {"status": "healthy", "resource": self.resource_name}
        except Exception as e:
            return {"status": "unhealthy", "resource": self.resource_name, "error": str(e)}
