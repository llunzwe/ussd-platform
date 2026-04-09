"""
Support Retriever

Retrieves support knowledge base for RAG queries.
Supports FAQ, troubleshooting, and how-to articles.

Author: Eng. llunzwe
"""

import logging
from typing import Any, Dict, List, Optional

from ..embedders.query_embedder import QueryEmbedder
from ..vector_stores.pgvector_store import PGVectorStore

logger = logging.getLogger(__name__)


class SupportRetriever:
    """
    Retrieves support knowledge for RAG queries.
    
    Features:
    - FAQ retrieval
    - Troubleshooting guides
    - How-to articles
    - Solution ranking
    
    Example:
        ```python
        retriever = SupportRetriever(vector_store, query_embedder)
        
        # Get support articles
        results = await retriever.retrieve(
            query="How do I reset my PIN?",
            category="account_management"
        )
        ```
    """
    
    def __init__(
        self,
        vector_store: PGVectorStore,
        query_embedder: QueryEmbedder,
    ):
        """Initialize support retriever."""
        self.vector_store = vector_store
        self.query_embedder = query_embedder
    
    async def retrieve(
        self,
        query: str,
        category: Optional[str] = None,
        article_type: Optional[str] = None,
        top_k: int = 5,
    ) -> List[Dict[str, Any]]:
        """
        Retrieve support articles.
        
        Args:
            query: Search query
            category: Category filter
            article_type: Article type filter
            top_k: Number of results
            
        Returns:
            List of matching articles
        """
        # Build filters
        filters = {}
        if category:
            filters["category"] = category
        if article_type:
            filters["article_type"] = article_type
        
        # Embed query
        query_embedding = await self.query_embedder.embed(query)
        
        # Search
        results = await self.vector_store.similarity_search(
            query_embedding=query_embedding,
            top_k=top_k,
            filters=filters if filters else None,
            min_similarity=0.65,
        )
        
        # Format results
        return [
            {
                "id": doc.id,
                "title": doc.metadata.get("title", "Unknown"),
                "content": doc.text,
                "category": doc.metadata.get("category", "general"),
                "article_type": doc.metadata.get("article_type", "article"),
                "helpful_count": doc.metadata.get("helpful_count", 0),
                "view_count": doc.metadata.get("view_count", 0),
                "similarity_score": doc.score,
            }
            for doc in results
        ]
    
    async def get_faq(
        self,
        query: str,
        top_k: int = 3,
    ) -> List[Dict[str, Any]]:
        """
        Get FAQ entries matching query.
        
        Args:
            query: FAQ query
            top_k: Number of results
            
        Returns:
            FAQ entries
        """
        return await self.retrieve(
            query=query,
            article_type="faq",
            top_k=top_k,
        )
    
    async def get_troubleshooting(
        self,
        issue: str,
        product: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """
        Get troubleshooting guides.
        
        Args:
            issue: Issue description
            product: Product name
            
        Returns:
            Troubleshooting steps
        """
        filters = {"article_type": "troubleshooting"}
        if product:
            filters["product"] = product
        
        query_embedding = await self.query_embedder.embed(issue)
        
        results = await self.vector_store.similarity_search(
            query_embedding=query_embedding,
            top_k=3,
            filters=filters,
        )
        
        return [
            {
                "title": doc.metadata.get("title"),
                "issue": doc.metadata.get("issue"),
                "solution": doc.text,
                "steps": doc.metadata.get("steps", []),
                "difficulty": doc.metadata.get("difficulty", "medium"),
            }
            for doc in results
        ]
    
    async def get_how_to(
        self,
        task: str,
    ) -> List[Dict[str, Any]]:
        """
        Get how-to guides.
        
        Args:
            task: Task description
            
        Returns:
            How-to guides
        """
        return await self.retrieve(
            query=task,
            article_type="how_to",
            top_k=3,
        )
