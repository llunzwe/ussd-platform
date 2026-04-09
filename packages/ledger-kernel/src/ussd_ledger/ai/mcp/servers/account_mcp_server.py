"""
Account MCP Server

Provides secure, controlled access to account data for AI systems.
Implements field-level filtering and comprehensive audit logging.

Author: Eng. llunzwe
"""

import logging
from typing import Any, Dict, List, Optional
from datetime import datetime, timedelta

from .base_mcp_server import BaseMCPServer, MCPAccessDenied, MCPResourceNotFound
from ..protocol.context_manager import MCPContext, DataSensitivity
from ..protocol.permission_handler import PermissionHandler

logger = logging.getLogger(__name__)


class AccountMCPServer(BaseMCPServer[Dict[str, Any]]):
    """
    MCP Server for account data access.
    
    Provides AI systems with secure access to account information
    with proper permission checks and audit logging.
    
    Exposed Data:
    - Account balances and status
    - Account metadata (type, creation date, etc.)
    - KYC/KYB status
    - Account limits and settings
    
    Sensitive fields (filtered based on permissions):
    - PIN hashes
    - Security questions
    - Full PII (anonymized for AI)
    
    Example:
        ```python
        server = AccountMCPServer(account_repository)
        
        # Get account data
        account = await server.get(context, account_id="acc_123")
        
        # Query accounts
        accounts = await server.query(
            context,
            filters={"status": "active"},
            limit=100
        )
        
        # Get balance history
        history = await server.get_balance_history(
            context,
            account_id="acc_123",
            days=30
        )
        ```
    """
    
    # Fields that require elevated permissions
    SENSITIVE_FIELDS = {
        "pin_hash",
        "security_question_hash",
        "security_answer_hash",
        "raw_pii",
        "api_secret",
    }
    
    # Fields that are anonymized by default
    PII_FIELDS = {
        "msisdn",
        "email",
        "full_name",
        "national_id",
    }
    
    def __init__(
        self,
        repository: Any,
        permission_handler: Optional[PermissionHandler] = None,
    ):
        """
        Initialize the account MCP server.
        
        Args:
            repository: Account repository for data access
            permission_handler: Permission handler
        """
        super().__init__(
            resource_name="accounts",
            permission_handler=permission_handler,
            default_sensitivity=DataSensitivity.CONFIDENTIAL,
        )
        self.repository = repository
    
    async def get(
        self,
        context: MCPContext,
        account_id: str,
        include_balance: bool = True,
    ) -> Dict[str, Any]:
        """
        Get account by ID.
        
        Args:
            context: MCP context
            account_id: Account identifier
            include_balance: Whether to include current balance
            
        Returns:
            Account data dictionary
            
        Raises:
            MCPAccessDenied: If context lacks permission
            MCPResourceNotFound: If account not found
        """
        await self._check_permission(context, "read", account_id)
        
        try:
            account = await self.repository.get_account(account_id)
            if not account:
                self._handle_not_found(account_id)
            
            # Get balance if requested
            if include_balance:
                balance = await self.repository.get_balance(account_id)
                account["current_balance"] = balance
            
            # Filter sensitive fields
            filtered = self._filter_fields(context, account)
            
            # Anonymize PII
            filtered = self._anonymize_pii(context, filtered)
            
            self._log_access(context, "get", record_count=1, details={"account_id": account_id})
            
            return filtered
            
        except MCPResourceNotFound:
            raise
        except Exception as e:
            self._log_error(context, "get", str(e), {"account_id": account_id})
            raise
    
    async def query(
        self,
        context: MCPContext,
        filters: Optional[Dict[str, Any]] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> List[Dict[str, Any]]:
        """
        Query accounts with filters.
        
        Args:
            context: MCP context
            filters: Query filters
            limit: Maximum results
            offset: Pagination offset
            
        Returns:
            List of account data
        """
        await self._check_permission(context, "read")
        
        # Enforce limit for AI access
        limit = min(limit, 1000)
        
        try:
            accounts = await self.repository.query_accounts(
                filters=filters,
                limit=limit,
                offset=offset,
            )
            
            # Filter fields for all accounts
            filtered = self._filter_fields_list(context, accounts)
            
            # Anonymize PII
            filtered = [self._anonymize_pii(context, acc) for acc in filtered]
            
            self._log_access(
                context,
                "query",
                record_count=len(filtered),
                details={"filters": filters, "limit": limit},
            )
            
            return filtered
            
        except Exception as e:
            self._log_error(context, "query", str(e), {"filters": filters})
            raise
    
    async def get_balance_history(
        self,
        context: MCPContext,
        account_id: str,
        days: int = 30,
        granularity: str = "daily",
    ) -> List[Dict[str, Any]]:
        """
        Get account balance history.
        
        Args:
            context: MCP context
            account_id: Account identifier
            days: Number of days to retrieve
            granularity: Data granularity (hourly, daily, weekly)
            
        Returns:
            List of balance snapshots
        """
        await self._check_permission(context, "read", account_id)
        
        # Limit history for AI access
        days = min(days, 365)
        
        try:
            history = await self.repository.get_balance_history(
                account_id=account_id,
                days=days,
                granularity=granularity,
            )
            
            self._log_access(
                context,
                "get_balance_history",
                record_count=len(history),
                details={"account_id": account_id, "days": days},
            )
            
            return history
            
        except Exception as e:
            self._log_error(context, "get_balance_history", str(e), {"account_id": account_id})
            raise
    
    async def get_transaction_summary(
        self,
        context: MCPContext,
        account_id: str,
        days: int = 30,
    ) -> Dict[str, Any]:
        """
        Get transaction summary for an account.
        
        Args:
            context: MCP context
            account_id: Account identifier
            days: Number of days to summarize
            
        Returns:
            Transaction summary
        """
        await self._check_permission(context, "read", account_id)
        
        try:
            summary = await self.repository.get_transaction_summary(
                account_id=account_id,
                days=days,
            )
            
            self._log_access(
                context,
                "get_transaction_summary",
                record_count=1,
                details={"account_id": account_id, "days": days},
            )
            
            return summary
            
        except Exception as e:
            self._log_error(context, "get_transaction_summary", str(e), {"account_id": account_id})
            raise
    
    async def get_kyc_status(
        self,
        context: MCPContext,
        account_id: str,
    ) -> Dict[str, Any]:
        """
        Get KYC/KYB status for an account.
        
        Args:
            context: MCP context
            account_id: Account identifier
            
        Returns:
            KYC status information
        """
        await self._check_permission(context, "read", account_id)
        
        try:
            kyc = await self.repository.get_kyc_status(account_id)
            
            self._log_access(
                context,
                "get_kyc_status",
                record_count=1,
                details={"account_id": account_id},
            )
            
            return kyc
            
        except Exception as e:
            self._log_error(context, "get_kyc_status", str(e), {"account_id": account_id})
            raise
    
    async def search(
        self,
        context: MCPContext,
        query: str,
        search_fields: Optional[List[str]] = None,
        limit: int = 10,
    ) -> List[Dict[str, Any]]:
        """
        Search accounts by query string.
        
        Args:
            context: MCP context
            query: Search query
            search_fields: Fields to search (default: account_id, name)
            limit: Maximum results
            
        Returns:
            List of matching accounts
        """
        await self._check_permission(context, "read")
        
        # Only admin can search across all accounts
        if "admin" not in context.permissions:
            # Restrict to own account
            if context.account_id:
                account = await self.get(context, context.account_id)
                return [account] if account else []
            return []
        
        try:
            results = await self.repository.search_accounts(
                query=query,
                fields=search_fields or ["account_id", "account_name"],
                limit=limit,
            )
            
            filtered = self._filter_fields_list(context, results)
            filtered = [self._anonymize_pii(context, acc) for acc in filtered]
            
            self._log_access(
                context,
                "search",
                record_count=len(filtered),
                details={"query": query},
            )
            
            return filtered
            
        except Exception as e:
            self._log_error(context, "search", str(e), {"query": query})
            raise
    
    def _anonymize_pii(
        self,
        context: MCPContext,
        data: Dict[str, Any],
    ) -> Dict[str, Any]:
        """
        Anonymize PII fields in data.
        
        Args:
            context: MCP context
            data: Data dictionary
            
        Returns:
            Data with PII anonymized
        """
        result = data.copy()
        
        # Check if context can see full PII
        if "read:full_pii" in context.permissions:
            return result
        
        # Anonymize PII fields
        for field in self.PII_FIELDS:
            if field in result:
                value = result[field]
                if isinstance(value, str):
                    # Mask the value
                    if len(value) > 4:
                        result[field] = "***" + value[-4:]
                    else:
                        result[field] = "***"
        
        return result
    
    async def health_check(self) -> Dict[str, Any]:
        """
        Perform health check.
        
        Returns:
            Health status
        """
        try:
            # Try a simple query
            await self.repository.health_check()
            return {
                "status": "healthy",
                "resource": self.resource_name,
                "query_count": self._query_count,
                "error_count": self._error_count,
            }
        except Exception as e:
            return {
                "status": "unhealthy",
                "resource": self.resource_name,
                "error": str(e),
            }
