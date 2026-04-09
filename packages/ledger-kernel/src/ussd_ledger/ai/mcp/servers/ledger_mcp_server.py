"""
Ledger MCP Server

Provides secure access to immutable ledger data for AI systems.
Supports block queries, integrity verification, and audit trails.

Author: Eng. llunzwe
"""

import logging
from typing import Any, Dict, List, Optional

from .base_mcp_server import BaseMCPServer
from ..protocol.context_manager import MCPContext, DataSensitivity
from ..protocol.permission_handler import PermissionHandler

logger = logging.getLogger(__name__)


class LedgerMCPServer(BaseMCPServer[Dict[str, Any]]):
    """
    MCP Server for immutable ledger data.
    
    Provides AI systems with secure, read-only access to:
    - Block data
    - Transaction hashes
    - Merkle proofs
    - Audit trails
    """
    
    def __init__(
        self,
        repository: Any,
        permission_handler: Optional[PermissionHandler] = None,
    ):
        super().__init__(
            resource_name="ledger",
            permission_handler=permission_handler,
            default_sensitivity=DataSensitivity.CONFIDENTIAL,
        )
        self.repository = repository
    
    async def get_block(
        self,
        context: MCPContext,
        block_number: int,
    ) -> Dict[str, Any]:
        """Get a block by number."""
        await self._check_permission(context, "read")
        
        block = await self.repository.get_block(block_number)
        if not block:
            self._handle_not_found(str(block_number))
        
        self._log_access(context, "get_block", 1, {"block_number": block_number})
        return block
    
    async def get_transaction_proof(
        self,
        context: MCPContext,
        transaction_id: str,
    ) -> Dict[str, Any]:
        """Get Merkle proof for a transaction."""
        await self._check_permission(context, "read")
        
        proof = await self.repository.get_transaction_proof(transaction_id)
        
        self._log_access(context, "get_transaction_proof", 1, {"tx_id": transaction_id})
        return proof
    
    async def verify_integrity(
        self,
        context: MCPContext,
        block_number: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Verify ledger integrity."""
        await self._check_permission(context, "read")
        
        result = await self.repository.verify_integrity(block_number)
        
        self._log_access(context, "verify_integrity", 1, {"block_number": block_number})
        return result
    
    async def get_audit_trail(
        self,
        context: MCPContext,
        account_id: str,
        days: int = 30,
    ) -> List[Dict[str, Any]]:
        """Get audit trail for an account."""
        await self._check_permission(context, "read", account_id)
        
        trail = await self.repository.get_audit_trail(
            account_id=account_id,
            days=days,
        )
        
        self._log_access(context, "get_audit_trail", len(trail), {"account_id": account_id})
        return trail
    
    async def get_latest_blocks(
        self,
        context: MCPContext,
        count: int = 10,
    ) -> List[Dict[str, Any]]:
        """Get latest blocks."""
        await self._check_permission(context, "read")
        
        count = min(count, 100)
        blocks = await self.repository.get_latest_blocks(count)
        
        self._log_access(context, "get_latest_blocks", len(blocks), {})
        return blocks
    
    async def health_check(self) -> Dict[str, Any]:
        """Health check."""
        try:
            await self.repository.health_check()
            return {"status": "healthy", "resource": self.resource_name}
        except Exception as e:
            return {"status": "unhealthy", "error": str(e)}
