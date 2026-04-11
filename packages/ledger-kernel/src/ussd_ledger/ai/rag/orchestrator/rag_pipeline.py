"""
RAG Pipeline for USSD platform.

Orchestrates the end-to-end RAG (Retrieval-Augmented Generation) process
for policy questions and support queries.
"""

import logging
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional

from ..embedders.query_embedder import QueryEmbedder
from ..retrievers.policy_retriever import PolicyRetriever
from ..retrievers.support_retriever import SupportRetriever
from ..generators.response_generator import ResponseGenerator, GenerationConfig, ResponseStyle

logger = logging.getLogger(__name__)


class QueryType(Enum):
    """Types of queries the RAG system can handle."""
    POLICY_QUESTION = "policy_question"
    SUPPORT_QUESTION = "support_question"
    GENERAL = "general"


@dataclass
class RAGResult:
    """
    Result of a RAG pipeline execution.
    
    Attributes:
        query: Original query
        response: Generated response
        query_type: Type of query
        sources: List of source documents
        confidence: Confidence score
        latency_ms: Total latency
        metadata: Additional metadata
    """
    query: str
    response: str
    query_type: QueryType
    sources: List[Dict[str, Any]] = field(default_factory=list)
    confidence: float = 0.0
    latency_ms: float = 0.0
    metadata: Dict[str, Any] = field(default_factory=dict)
    error: Optional[str] = None
    
    @property
    def success(self) -> bool:
        """Check if RAG execution was successful."""
        return self.error is None


class RAGPipeline:
    """
    End-to-end RAG pipeline orchestrator.
    
    Coordinates query understanding, retrieval, and generation
    to provide accurate, context-aware responses.
    """
    
    def __init__(
        self,
        query_embedder: QueryEmbedder,
        response_generator: ResponseGenerator,
        policy_retriever: Optional[PolicyRetriever] = None,
        support_retriever: Optional[SupportRetriever] = None,
    ):
        """
        Initialize RAG pipeline.
        
        Args:
            query_embedder: Query embedding service
            response_generator: Response generation service
            policy_retriever: Policy retrieval service
            support_retriever: Support retrieval service
        """
        self.query_embedder = query_embedder
        self.response_generator = response_generator
        self.policy_retriever = policy_retriever
        self.support_retriever = support_retriever
        
        self._retrieval_stats = {
            "total_queries": 0,
            "successful_queries": 0,
            "failed_queries": 0,
            "avg_latency_ms": 0.0,
        }
    
    async def run(
        self,
        query: str,
        session_id: Optional[str] = None,
        query_type: Optional[QueryType] = None,
        top_k: int = 5,
        style: ResponseStyle = ResponseStyle.FRIENDLY,
        max_response_length: Optional[int] = None,
    ) -> RAGResult:
        """
        Execute the RAG pipeline.
        
        Args:
            query: User query
            session_id: Optional session ID
            query_type: Optional explicit query type
            top_k: Number of documents to retrieve
            style: Response style
            max_response_length: Maximum response length
            
        Returns:
            RAGResult with response and metadata
        """
        import time
        start_time = time.time()
        
        try:
            # Step 1: Determine query type
            if not query_type:
                query_type = self._classify_query(query)
            
            # Step 2: Retrieve relevant context
            context = await self._retrieve_context(
                query=query,
                query_type=query_type,
                top_k=top_k,
            )
            
            # Step 3: Generate response
            config = GenerationConfig(
                style=style,
                max_tokens=max_response_length or 500,
            )
            
            generation_result = await self.response_generator.generate(
                query=query,
                context=context,
                config=config,
            )
            
            # Calculate latency
            latency_ms = (time.time() - start_time) * 1000
            
            # Update stats
            self._update_stats(latency_ms, success=True)
            
            return RAGResult(
                query=query,
                response=generation_result["response"],
                query_type=query_type,
                sources=generation_result.get("sources", []),
                confidence=generation_result.get("confidence", 0.0),
                latency_ms=latency_ms,
                metadata={
                    "session_id": session_id,
                    "query_type": query_type.value,
                },
            )
            
        except Exception as e:
            logger.error(f"RAG pipeline error: {e}")
            latency_ms = (time.time() - start_time) * 1000
            self._update_stats(latency_ms, success=False)
            
            return RAGResult(
                query=query,
                response="I'm sorry, I couldn't process your request.",
                query_type=query_type or QueryType.GENERAL,
                error=str(e),
                latency_ms=latency_ms,
            )
    
    def _classify_query(self, query: str) -> QueryType:
        """
        Classify query type based on keywords.
        
        Args:
            query: User query
            
        Returns:
            QueryType classification
        """
        query_lower = query.lower()
        
        # Policy keywords
        policy_keywords = [
            "policy", "fee", "charge", "terms", "conditions",
            "limit", "restriction", "rule", "requirement"
        ]
        
        # Support keywords
        support_keywords = [
            "help", "support", "troubleshoot", "problem", "issue",
            "error", "not working", "failed", "how to"
        ]
        
        # Check for policy keywords
        if any(kw in query_lower for kw in policy_keywords):
            return QueryType.POLICY_QUESTION
        
        # Check for support keywords
        if any(kw in query_lower for kw in support_keywords):
            return QueryType.SUPPORT_QUESTION
        
        return QueryType.GENERAL
    
    async def _retrieve_context(
        self,
        query: str,
        query_type: QueryType,
        top_k: int = 5,
    ) -> List[Dict[str, Any]]:
        """
        Retrieve relevant context based on query type.
        
        Args:
            query: User query
            query_type: Type of query
            top_k: Number of documents to retrieve
            
        Returns:
            List of relevant context documents
        """
        context = []
        
        if query_type == QueryType.POLICY_QUESTION and self.policy_retriever:
            results = await self.policy_retriever.retrieve(query, top_k=top_k)
            context.extend(results)
        
        elif query_type == QueryType.SUPPORT_QUESTION and self.support_retriever:
            results = await self.support_retriever.retrieve(query, top_k=top_k)
            context.extend(results)
        
        else:
            # For general queries, try all retrievers
            if self.policy_retriever:
                results = await self.policy_retriever.retrieve(query, top_k=top_k // 2)
                context.extend(results)
            
            if self.support_retriever:
                results = await self.support_retriever.retrieve(query, top_k=top_k // 2)
                context.extend(results)
        
        return context
    
    def _update_stats(self, latency_ms: float, success: bool) -> None:
        """Update retrieval statistics."""
        self._retrieval_stats["total_queries"] += 1
        
        if success:
            self._retrieval_stats["successful_queries"] += 1
        else:
            self._retrieval_stats["failed_queries"] += 1
        
        # Update average latency
        total = self._retrieval_stats["total_queries"]
        current_avg = self._retrieval_stats["avg_latency_ms"]
        self._retrieval_stats["avg_latency_ms"] = (
            (current_avg * (total - 1) + latency_ms) / total
        )
    
    def get_stats(self) -> Dict[str, Any]:
        """Get retrieval statistics."""
        return self._retrieval_stats.copy()
