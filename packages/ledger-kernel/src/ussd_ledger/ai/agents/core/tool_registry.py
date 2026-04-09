"""
Tool Registry for AI Agents

Manages available tools/actions for AI agents.
Provides tool discovery, validation, and execution.

Author: Eng. llunzwe
"""

import asyncio
import inspect
import logging
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Type
from enum import Enum

logger = logging.getLogger(__name__)


class ToolCategory(Enum):
    """Categories of tools."""
    DATA_ACCESS = "data_access"
    ANALYSIS = "analysis"
    COMMUNICATION = "communication"
    TRANSACTION = "transaction"
    SYSTEM = "system"


@dataclass
class Tool:
    """A tool available to agents."""
    name: str
    description: str
    function: Callable
    category: ToolCategory
    parameters: Dict[str, Any] = field(default_factory=dict)
    required_permissions: List[str] = field(default_factory=list)
    is_async: bool = False
    examples: List[str] = field(default_factory=list)
    
    async def execute(self, **kwargs) -> Any:
        """Execute the tool."""
        if self.is_async:
            return await self.function(**kwargs)
        else:
            return self.function(**kwargs)


class ToolRegistry:
    """
    Registry of tools available to AI agents.
    
    Manages tool registration, discovery, and execution.
    
    Example:
        ```python
        registry = ToolRegistry()
        
        # Register tool
        registry.register(
            name="get_balance",
            description="Get account balance",
            function=get_balance_func,
            category=ToolCategory.DATA_ACCESS,
            parameters={"account_id": "string"},
            required_permissions=["read:accounts"]
        )
        
        # Execute tool
        result = await registry.execute("get_balance", account_id="acc_123")
        ```
    """
    
    def __init__(self):
        """Initialize tool registry."""
        self._tools: Dict[str, Tool] = {}
        self._categories: Dict[ToolCategory, List[str]] = {
            cat: [] for cat in ToolCategory
        }
    
    def register(
        self,
        name: str,
        description: str,
        function: Callable,
        category: ToolCategory = ToolCategory.SYSTEM,
        parameters: Optional[Dict[str, Any]] = None,
        required_permissions: Optional[List[str]] = None,
        examples: Optional[List[str]] = None,
    ) -> Tool:
        """
        Register a tool.
        
        Args:
            name: Tool name
            description: Tool description
            function: Tool function
            category: Tool category
            parameters: Parameter schema
            required_permissions: Required permissions
            examples: Usage examples
            
        Returns:
            Registered tool
        """
        # Check if async
        is_async = asyncio.iscoroutinefunction(function)
        
        tool = Tool(
            name=name,
            description=description,
            function=function,
            category=category,
            parameters=parameters or {},
            required_permissions=required_permissions or [],
            is_async=is_async,
            examples=examples or [],
        )
        
        self._tools[name] = tool
        self._categories[category].append(name)
        
        logger.debug(f"Registered tool: {name}")
        return tool
    
    def unregister(self, name: str) -> bool:
        """
        Unregister a tool.
        
        Args:
            name: Tool name
            
        Returns:
            True if removed
        """
        if name not in self._tools:
            return False
        
        tool = self._tools.pop(name)
        self._categories[tool.category].remove(name)
        
        return True
    
    def get(self, name: str) -> Optional[Tool]:
        """
        Get a tool by name.
        
        Args:
            name: Tool name
            
        Returns:
            Tool or None
        """
        return self._tools.get(name)
    
    def list_tools(
        self,
        category: Optional[ToolCategory] = None,
    ) -> List[Dict[str, Any]]:
        """
        List available tools.
        
        Args:
            category: Optional category filter
            
        Returns:
            List of tool descriptions
        """
        tools = []
        
        if category:
            names = self._categories.get(category, [])
        else:
            names = self._tools.keys()
        
        for name in names:
            tool = self._tools.get(name)
            if tool:
                tools.append({
                    "name": tool.name,
                    "description": tool.description,
                    "category": tool.category.value,
                    "parameters": tool.parameters,
                    "required_permissions": tool.required_permissions,
                    "examples": tool.examples,
                })
        
        return tools
    
    async def execute(
        self,
        name: str,
        context: Optional[Dict[str, Any]] = None,
        **kwargs,
    ) -> Any:
        """
        Execute a tool.
        
        Args:
            name: Tool name
            context: Execution context
            **kwargs: Tool parameters
            
        Returns:
            Tool result
        """
        tool = self._tools.get(name)
        if not tool:
            raise ValueError(f"Tool not found: {name}")
        
        # Check permissions if context provided
        if context and tool.required_permissions:
            user_permissions = context.get("permissions", [])
            if not all(p in user_permissions for p in tool.required_permissions):
                raise PermissionError(f"Missing permissions for tool: {name}")
        
        try:
            result = await tool.execute(**kwargs)
            return {
                "success": True,
                "result": result,
                "tool": name,
            }
        except Exception as e:
            logger.error(f"Tool execution failed: {name} - {e}")
            return {
                "success": False,
                "error": str(e),
                "tool": name,
            }
    
    def get_tool_descriptions(self) -> str:
        """
        Get formatted tool descriptions for LLM context.
        
        Returns:
            Formatted descriptions
        """
        descriptions = []
        
        for tool in self._tools.values():
            desc = f"Tool: {tool.name}\n"
            desc += f"Description: {tool.description}\n"
            desc += f"Parameters: {tool.parameters}\n"
            if tool.examples:
                desc += f"Examples: {tool.examples}\n"
            descriptions.append(desc)
        
        return "\n---\n".join(descriptions)
    
    def validate_parameters(
        self,
        tool_name: str,
        parameters: Dict[str, Any],
    ) -> List[str]:
        """
        Validate parameters for a tool.
        
        Args:
            tool_name: Tool name
            parameters: Parameters to validate
            
        Returns:
            List of validation errors
        """
        tool = self._tools.get(tool_name)
        if not tool:
            return [f"Tool not found: {tool_name}"]
        
        errors = []
        
        # Check required parameters
        for param_name, param_info in tool.parameters.items():
            if param_info.get("required", False) and param_name not in parameters:
                errors.append(f"Missing required parameter: {param_name}")
        
        return errors
    
    def create_standard_tools(self, mcp_client: Any) -> None:
        """
        Create standard tools using MCP client.
        
        Args:
            mcp_client: MCP client for data access
        """
        # Data access tools
        self.register(
            name="get_account",
            description="Get account information",
            function=mcp_client.account.get if mcp_client.account else lambda **kwargs: {},
            category=ToolCategory.DATA_ACCESS,
            parameters={
                "account_id": {"type": "string", "required": True},
                "context": {"type": "object", "required": True},
            },
            required_permissions=["read:accounts"],
        )
        
        self.register(
            name="get_transactions",
            description="Get transaction history",
            function=mcp_client.transaction.get_by_account if mcp_client.transaction else lambda **kwargs: [],
            category=ToolCategory.DATA_ACCESS,
            parameters={
                "account_id": {"type": "string", "required": True},
                "days": {"type": "integer", "required": False, "default": 30},
                "context": {"type": "object", "required": True},
            },
            required_permissions=["read:transactions"],
        )
        
        self.register(
            name="get_risk_score",
            description="Get fraud risk score",
            function=mcp_client.fraud.get_risk_score if mcp_client.fraud else lambda **kwargs: {},
            category=ToolCategory.ANALYSIS,
            parameters={
                "account_id": {"type": "string", "required": True},
                "context": {"type": "object", "required": True},
            },
            required_permissions=["read:fraud"],
        )
        
        # Analysis tools
        self.register(
            name="analyze_transactions",
            description="Analyze transaction patterns",
            function=self._analyze_transactions,
            category=ToolCategory.ANALYSIS,
            parameters={
                "transactions": {"type": "array", "required": True},
            },
        )
        
        # Communication tools
        self.register(
            name="send_notification",
            description="Send notification to user",
            function=self._send_notification,
            category=ToolCategory.COMMUNICATION,
            parameters={
                "account_id": {"type": "string", "required": True},
                "message": {"type": "string", "required": True},
            },
            required_permissions=["write:notifications"],
        )
    
    async def _analyze_transactions(
        self,
        transactions: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        """Analyze transaction patterns."""
        if not transactions:
            return {"error": "No transactions provided"}
        
        amounts = [t.get("amount", 0) for t in transactions]
        total = sum(amounts)
        avg = total / len(amounts) if amounts else 0
        
        # Count by type
        by_type = {}
        for t in transactions:
            tx_type = t.get("transaction_type", "unknown")
            by_type[tx_type] = by_type.get(tx_type, 0) + 1
        
        return {
            "total_transactions": len(transactions),
            "total_amount": total,
            "average_amount": avg,
            "min_amount": min(amounts) if amounts else 0,
            "max_amount": max(amounts) if amounts else 0,
            "by_type": by_type,
        }
    
    async def _send_notification(
        self,
        account_id: str,
        message: str,
    ) -> Dict[str, Any]:
        """Send notification (placeholder)."""
        logger.info(f"Notification to {account_id}: {message}")
        return {"sent": True, "account_id": account_id}


from collections import defaultdict
