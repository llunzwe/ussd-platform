"""
Customer Support Agent

AI agent for handling customer support queries autonomously.
Uses RAG and MCP servers to provide accurate responses.

Author: Eng. llunzwe
"""

import logging
from typing import Any, Dict, List, Optional
from dataclasses import dataclass

from ...rag.orchestrator.rag_pipeline import RAGPipeline
from ...mcp.client.mcp_client import MCPClient

logger = logging.getLogger(__name__)


@dataclass
class SupportResponse:
    """Customer support response."""
    response: str
    resolved: bool
    escalation_needed: bool
    actions_taken: List[str]
    confidence: float
    sources: List[str]


class CustomerSupportAgent:
    """
    AI agent for customer support.
    
    Handles user queries by:
    - Retrieving relevant information (RAG)
    - Accessing account data (MCP)
    - Generating helpful responses
    - Escalating when needed
    
    Example:
        ```python
        agent = CustomerSupportAgent(rag_pipeline, mcp_client)
        
        result = await agent.handle_query(
            query="Why was my transaction declined?",
            account_id="acc_123",
            session_context={...}
        )
        ```
    """
    
    def __init__(
        self,
        rag_pipeline: RAGPipeline,
        mcp_client: MCPClient,
        escalation_threshold: float = 0.5,
    ):
        """
        Initialize support agent.
        
        Args:
            rag_pipeline: RAG pipeline for knowledge retrieval
            mcp_client: MCP client for data access
            escalation_threshold: Confidence threshold for escalation
        """
        self.rag_pipeline = rag_pipeline
        self.mcp_client = mcp_client
        self.escalation_threshold = escalation_threshold
        
        # Query categories that need escalation
        ESCALATION_KEYWORDS = [
            "fraud", "hacked", "stolen", "unauthorized",
            "complaint", "lawyer", "legal", "sue",
        ]
    
    async def handle_query(
        self,
        query: str,
        account_id: Optional[str] = None,
        session_context: Optional[Dict[str, Any]] = None,
    ) -> SupportResponse:
        """
        Handle a customer query.
        
        Args:
            query: User query
            account_id: Optional account ID
            session_context: Session context
            
        Returns:
            Support response
        """
        actions_taken = []
        
        # Check for escalation keywords
        if self._needs_escalation(query):
            return SupportResponse(
                response="I'm connecting you to a human agent who can better assist with this matter.",
                resolved=False,
                escalation_needed=True,
                actions_taken=["detected_escalation_keyword"],
                confidence=1.0,
                sources=[],
            )
        
        # Get relevant information
        rag_result = await self.rag_pipeline.run(
            query=query,
            account_id=account_id,
            style="friendly",
        )
        
        actions_taken.append("retrieved_knowledge")
        
        # Check confidence
        if rag_result.confidence < self.escalation_threshold:
            return SupportResponse(
                response="I'm not sure about that. Let me connect you with a specialist.",
                resolved=False,
                escalation_needed=True,
                actions_taken=actions_taken + ["low_confidence"],
                confidence=rag_result.confidence,
                sources=[s.get("id") for s in rag_result.sources],
            )
        
        # Check if additional data is needed
        if account_id and self._needs_account_data(query):
            try:
                # Get account context via MCP
                account_data = await self.mcp_client.account.get(
                    context=session_context.get("mcp_context"),
                    account_id=account_id,
                )
                actions_taken.append("retrieved_account_data")
            except Exception as e:
                logger.warning(f"Failed to get account data: {e}")
        
        # Determine if resolved
        resolved = rag_result.confidence > 0.8
        
        return SupportResponse(
            response=rag_result.response,
            resolved=resolved,
            escalation_needed=not resolved,
            actions_taken=actions_taken,
            confidence=rag_result.confidence,
            sources=[s.get("id") for s in rag_result.sources],
        )
    
    async def troubleshoot(
        self,
        issue: str,
        account_id: str,
        session_id: Optional[str] = None,
    ) -> SupportResponse:
        """
        Troubleshoot an issue.
        
        Args:
            issue: Issue description
            account_id: Account ID
            session_id: Session ID
            
        Returns:
            Troubleshooting response
        """
        # Get troubleshooting guides via RAG
        rag_result = await self.rag_pipeline.run(
            query=f"How to fix: {issue}",
            account_id=account_id,
        )
        
        # Get recent session events if available
        if session_id and self.mcp_client.session:
            try:
                events = await self.mcp_client.session.get_events(
                    context={},
                    session_id=session_id,
                    limit=10,
                )
                # Analyze events for error patterns
            except Exception as e:
                logger.warning(f"Failed to get session events: {e}")
        
        return SupportResponse(
            response=rag_result.response,
            resolved=rag_result.confidence > 0.75,
            escalation_needed=rag_result.confidence <= 0.75,
            actions_taken=["retrieved_troubleshooting_guides"],
            confidence=rag_result.confidence,
            sources=[s.get("id") for s in rag_result.sources],
        )
    
    def _needs_escalation(self, query: str) -> bool:
        """Check if query needs human escalation."""
        query_lower = query.lower()
        keywords = ["fraud", "hacked", "stolen", "unauthorized", "complaint", "legal", "sue"]
        return any(kw in query_lower for kw in keywords)
    
    def _needs_account_data(self, query: str) -> bool:
        """Check if query needs account-specific data."""
        keywords = ["my", "account", "balance", "transaction", "payment"]
        return any(kw in query.lower() for kw in keywords)
