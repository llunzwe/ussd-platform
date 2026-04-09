"""
Policy Retriever

Retrieves policy documents for RAG queries.
Supports searching terms, fees, and compliance documents.

Author: Eng. llunzwe
"""

import logging
from typing import Any, Dict, List, Optional

from ..embedders.query_embedder import QueryEmbedder
from ..vector_stores.pgvector_store import PGVectorStore

logger = logging.getLogger(__name__)


class PolicyRetriever:
    """
    Retrieves policy documents for RAG queries.
    
    Features:
    - Semantic search over policies
    - Document type filtering
    - Version-aware retrieval
    
    Example:
        ```python
        retriever = PolicyRetriever(vector_store, query_embedder)
        
        # Retrieve policies
        results = await retriever.retrieve(
            query="What are the transfer fees?",
            doc_type="fee_schedule"
        )
        ```
    """
    
    def __init__(
        self,
        vector_store: PGVectorStore,
        query_embedder: QueryEmbedder,
    ):
        """Initialize policy retriever."""
        self.vector_store = vector_store
        self.query_embedder = query_embedder
    
    async def retrieve(
        self,
        query: str,
        doc_type: Optional[str] = None,
        top_k: int = 5,
    ) -> List[Dict[str, Any]]:
        """
        Retrieve policy documents.
        
        Args:
            query: Search query
            doc_type: Document type filter
            top_k: Number of results
            
        Returns:
            List of matching policies
        """
        # Build filters
        filters = {}
        if doc_type:
            filters["doc_type"] = doc_type
        
        # Embed query
        query_embedding = await self.query_embedder.embed(query)
        
        # Search
        results = await self.vector_store.similarity_search(
            query_embedding=query_embedding,
            top_k=top_k,
            filters=filters if filters else None,
            min_similarity=0.6,
        )
        
        # Format results
        return [
            {
                "id": doc.id,
                "text": doc.text,
                "title": doc.metadata.get("title", "Unknown"),
                "doc_type": doc.metadata.get("doc_type", "general"),
                "version": doc.metadata.get("version"),
                "last_updated": doc.metadata.get("last_updated"),
                "similarity_score": doc.score,
            }
            for doc in results
        ]
    
    async def get_fee_information(
        self,
        query: str,
        transaction_type: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """
        Get fee-related information.
        
        Args:
            query: Fee query
            transaction_type: Specific transaction type
            
        Returns:
            Fee information
        """
        filters = {"doc_type": "fee_schedule"}
        if transaction_type:
            filters["transaction_type"] = transaction_type
        
        query_embedding = await self.query_embedder.embed(query)
        
        results = await self.vector_store.similarity_search(
            query_embedding=query_embedding,
            top_k=3,
            filters=filters,
        )
        
        return [
            {
                "fee_type": doc.metadata.get("fee_type", "general"),
                "description": doc.text,
                "amount": doc.metadata.get("amount"),
                "percentage": doc.metadata.get("percentage"),
                "applies_to": doc.metadata.get("applies_to"),
            }
            for doc in results
        ]
    
    async def get_terms_for_product(
        self,
        product: str,
        section: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """
        Get terms and conditions for a product.
        
        Args:
            product: Product name
            section: Specific section
            
        Returns:
            Relevant terms
        """
        query = f"{product} terms and conditions"
        if section:
            query += f" {section}"
        
        return await self.retrieve(
            query=query,
            doc_type="terms_and_conditions",
            top_k=5,
        )
