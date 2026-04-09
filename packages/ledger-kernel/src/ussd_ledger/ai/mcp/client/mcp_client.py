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
from ..servers.account_mcp_server import AccountMCPServer
from ..servers.transaction_mcp_server import TransactionMCPServer
from ..servers.session_mcp_server import SessionMCPServer
from ..servers.fraud_mcp_server import FraudMCPServer
from ..servers.ledger_mcp_server import LedgerMCPServer
from ..servers.device_mcp_server import DeviceMCPServer
from ..servers.compliance_mcp_server import ComplianceMCPServer

logger = logging.getLogger(__name__)


@dataclass
class MCPClientConfig:
    """Configuration for MCP client."""
    enable_account_server: bool = True
    enable_transaction_server: bool = True
    enable_session_server: bool = True
    enable_fraud_server: bool = True
    enable_ledger_server: bool = True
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
            account_server=account_mcp_server,
            transaction_server=transaction_mcp_server,
            # ... other servers
        )
        
        # Use with context
        context = mcp_context_manager.create_context(
            user_id="user_123",
            permissions=["read:accounts", "read:transactions"]
        )
        
        # Access account data
        account = await client.account.get(context, account_id="acc_123")
        
        # Access transaction data
        transactions = await client.transaction.get_by_account(
            context,
            account_id="acc_123",
            days=30
        )
        ```
    """
    
    def __init__(
        self,
        account_server: Optional[AccountMCPServer] = None,
        transaction_server: Optional[TransactionMCPServer] = None,
        session_server: Optional[SessionMCPServer] = None,
        fraud_server: Optional[FraudMCPServer] = None,
        ledger_server: Optional[LedgerMCPServer] = None,
        device_server: Optional[DeviceMCPServer] = None,
        compliance_server: Optional[ComplianceMCPServer] = None,
        config: Optional[MCPClientConfig] = None,
    ):
        """
        Initialize MCP client.
        
        Args:
            account_server: Account MCP server
            transaction_server: Transaction MCP server
            session_server: Session MCP server
            fraud_server: Fraud MCP server
            ledger_server: Ledger MCP server
            device_server: Device MCP server
            compliance_server: Compliance MCP server
            config: Client configuration
        """
        self.config = config or MCPClientConfig()
        
        # Initialize server accessors
        self.account = _AccountAccessor(account_server) if account_server else None
        self.transaction = _TransactionAccessor(transaction_server) if transaction_server else None
        self.session = _SessionAccessor(session_server) if session_server else None
        self.fraud = _FraudAccessor(fraud_server) if fraud_server else None
        self.ledger = _LedgerAccessor(ledger_server) if ledger_server else None
        self.device = _DeviceAccessor(device_server) if device_server else None
        self.compliance = _ComplianceAccessor(compliance_server) if compliance_server else None
        
        self._request_count = 0
        self._error_count = 0
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get client statistics."""
        return {
            "request_count": self._request_count,
            "error_count": self._error_count,
            "servers": {
                "account": self.account is not None,
                "transaction": self.transaction is not None,
                "session": self.session is not None,
                "fraud": self.fraud is not None,
                "ledger": self.ledger is not None,
                "device": self.device is not None,
                "compliance": self.compliance is not None,
            },
        }
    
    async def health_check(self) -> Dict[str, Any]:
        """Check health of all servers."""
        results = {}
        
        if self.account:
            results["account"] = await self.account._server.health_check()
        if self.transaction:
            results["transaction"] = await self.transaction._server.health_check()
        if self.session:
            results["session"] = await self.session._server.health_check()
        if self.fraud:
            results["fraud"] = await self.fraud._server.health_check()
        if self.ledger:
            results["ledger"] = await self.ledger._server.health_check()
        if self.device:
            results["device"] = await self.device._server.health_check()
        if self.compliance:
            results["compliance"] = await self.compliance._server.health_check()
        
        all_healthy = all(r.get("status") == "healthy" for r in results.values())
        
        return {
            "overall": "healthy" if all_healthy else "degraded",
            "servers": results,
        }


class _AccountAccessor:
    """Accessor for account MCP server."""
    
    def __init__(self, server: AccountMCPServer):
        self._server = server
    
    async def get(self, context: MCPContext, account_id: str, **kwargs) -> Dict[str, Any]:
        """Get account by ID."""
        return await self._server.get(context, account_id, **kwargs)
    
    async def query(self, context: MCPContext, **kwargs) -> List[Dict[str, Any]]:
        """Query accounts."""
        return await self._server.query(context, **kwargs)
    
    async def get_balance_history(self, context: MCPContext, account_id: str, **kwargs) -> List[Dict[str, Any]]:
        """Get balance history."""
        return await self._server.get_balance_history(context, account_id, **kwargs)
    
    async def get_transaction_summary(self, context: MCPContext, account_id: str, **kwargs) -> Dict[str, Any]:
        """Get transaction summary."""
        return await self._server.get_transaction_summary(context, account_id, **kwargs)


class _TransactionAccessor:
    """Accessor for transaction MCP server."""
    
    def __init__(self, server: TransactionMCPServer):
        self._server = server
    
    async def get_by_id(self, context: MCPContext, transaction_id: str) -> Dict[str, Any]:
        """Get transaction by ID."""
        return await self._server.get_by_id(context, transaction_id)
    
    async def get_by_account(self, context: MCPContext, account_id: str, **kwargs) -> List[Dict[str, Any]]:
        """Get transactions by account."""
        return await self._server.get_by_account(context, account_id, **kwargs)
    
    async def get_statistics(self, context: MCPContext, account_id: str, **kwargs) -> Dict[str, Any]:
        """Get transaction statistics."""
        return await self._server.get_statistics(context, account_id, **kwargs)
    
    async def get_category_breakdown(self, context: MCPContext, account_id: str, **kwargs) -> Dict[str, Any]:
        """Get category breakdown."""
        return await self._server.get_category_breakdown(context, account_id, **kwargs)


class _SessionAccessor:
    """Accessor for session MCP server."""
    
    def __init__(self, server: SessionMCPServer):
        self._server = server
    
    async def get_current_context(self, context: MCPContext, session_id: str) -> Dict[str, Any]:
        """Get current session context."""
        return await self._server.get_current_context(context, session_id)
    
    async def get_history(self, context: MCPContext, session_id: str, **kwargs) -> List[Dict[str, Any]]:
        """Get session history."""
        return await self._server.get_history(context, session_id, **kwargs)
    
    async def get_events(self, context: MCPContext, session_id: str, **kwargs) -> List[Dict[str, Any]]:
        """Get session events."""
        return await self._server.get_events(context, session_id, **kwargs)


class _FraudAccessor:
    """Accessor for fraud MCP server."""
    
    def __init__(self, server: FraudMCPServer):
        self._server = server
    
    async def get_risk_score(self, context: MCPContext, account_id: str) -> Dict[str, Any]:
        """Get risk score."""
        return await self._server.get_risk_score(context, account_id)
    
    async def get_risk_history(self, context: MCPContext, account_id: str, **kwargs) -> List[Dict[str, Any]]:
        """Get risk history."""
        return await self._server.get_risk_history(context, account_id, **kwargs)
    
    async def write_risk_score(self, context: MCPContext, account_id: str, score: int, factors: List[str]) -> bool:
        """Write risk score."""
        return await self._server.write_risk_score(context, account_id, score, factors)


class _LedgerAccessor:
    """Accessor for ledger MCP server."""
    
    def __init__(self, server: LedgerMCPServer):
        self._server = server
    
    async def get_block(self, context: MCPContext, block_number: int) -> Dict[str, Any]:
        """Get block by number."""
        return await self._server.get_block(context, block_number)
    
    async def get_transaction_proof(self, context: MCPContext, transaction_id: str) -> Dict[str, Any]:
        """Get transaction proof."""
        return await self._server.get_transaction_proof(context, transaction_id)
    
    async def verify_integrity(self, context: MCPContext, **kwargs) -> Dict[str, Any]:
        """Verify ledger integrity."""
        return await self._server.verify_integrity(context, **kwargs)


class _DeviceAccessor:
    """Accessor for device MCP server."""
    
    def __init__(self, server: DeviceMCPServer):
        self._server = server
    
    async def get_trust_score(self, context: MCPContext, device_fingerprint: str) -> Dict[str, Any]:
        """Get trust score."""
        return await self._server.get_trust_score(context, device_fingerprint)
    
    async def check_blacklist(self, context: MCPContext, device_fingerprint: str) -> Dict[str, Any]:
        """Check blacklist."""
        return await self._server.check_blacklist(context, device_fingerprint)
    
    async def get_account_devices(self, context: MCPContext, account_id: str, **kwargs) -> List[Dict[str, Any]]:
        """Get account devices."""
        return await self._server.get_account_devices(context, account_id, **kwargs)


class _ComplianceAccessor:
    """Accessor for compliance MCP server."""
    
    def __init__(self, server: ComplianceMCPServer):
        self._server = server
    
    async def get_kyc_status(self, context: MCPContext, account_id: str) -> Dict[str, Any]:
        """Get KYC status."""
        return await self._server.get_kyc_status(context, account_id)
    
    async def check_sanctions(self, context: MCPContext, account_id: str) -> Dict[str, Any]:
        """Check sanctions."""
        return await self._server.check_sanctions(context, account_id)
    
    async def get_compliance_summary(self, context: MCPContext, account_id: str) -> Dict[str, Any]:
        """Get compliance summary."""
        return await self._server.get_compliance_summary(context, account_id)
