"""
Transaction Retriever

Retrieves transaction data for RAG queries.
Supports semantic and keyword search over transaction history.

Author: Eng. llunzwe
"""

import logging
from typing import Any, Dict, List, Optional
from datetime import datetime, timedelta

from ..embedders.query_embedder import QueryEmbedder
from ..vector_stores.pgvector_store import PGVectorStore, VectorDocument

logger = logging.getLogger(__name__)


class TransactionRetriever:
    """
    Retrieves transaction data for RAG queries.
    
    Features:
    - Semantic search over transactions
    - Keyword-based filtering
    - Time-range filtering
    - Aggregated insights
    
    Example:
        ```python
        retriever = TransactionRetriever(vector_store, query_embedder)
        
        # Retrieve transactions
        results = await retriever.retrieve(
            query="How much did I spend on airtime?",
            account_id="acc_123",
            top_k=5
        )
        ```
    """
    
    def __init__(
        self,
        vector_store: PGVectorStore,
        query_embedder: QueryEmbedder,
        repository: Optional[Any] = None,
    ):
        """
        Initialize transaction retriever.
        
        Args:
            vector_store: Vector store for embeddings
            query_embedder: Query embedder
            repository: Optional transaction repository for fallback
        """
        self.vector_store = vector_store
        self.query_embedder = query_embedder
        self.repository = repository
    
    async def retrieve(
        self,
        query: str,
        account_id: str,
        top_k: int = 5,
        days: Optional[int] = None,
        transaction_type: Optional[str] = None,
        min_amount: Optional[float] = None,
        max_amount: Optional[float] = None,
    ) -> List[Dict[str, Any]]:
        """
        Retrieve transactions matching query.
        
        Args:
            query: Search query
            account_id: Account ID
            top_k: Number of results
            days: Filter by days back
            transaction_type: Filter by transaction type
            min_amount: Minimum amount filter
            max_amount: Maximum amount filter
            
        Returns:
            List of matching transactions with scores
        """
        # Build filters
        filters = {"account_id": account_id}
        
        if transaction_type:
            filters["transaction_type"] = transaction_type
        
        # Embed query
        query_embedding = await self.query_embedder.embed(query)
        
        # Search vector store
        results = await self.vector_store.similarity_search(
            query_embedding=query_embedding,
            top_k=top_k * 2,  # Get more results for filtering
            filters=filters,
            min_similarity=0.7,
        )
        
        # Apply additional filters
        filtered_results = self._apply_filters(
            results,
            days=days,
            min_amount=min_amount,
            max_amount=max_amount,
        )
        
        # Format and return
        return self._format_results(filtered_results[:top_k])
    
    async def retrieve_with_aggregation(
        self,
        query: str,
        account_id: str,
        days: int = 30,
    ) -> Dict[str, Any]:
        """
        Retrieve transactions with aggregated insights.
        
        Args:
            query: Search query
            account_id: Account ID
            days: Time window
            
        Returns:
            Transactions with aggregation summary
        """
        # Get transactions
        transactions = await self.retrieve(
            query=query,
            account_id=account_id,
            top_k=50,
            days=days,
        )
        
        # Calculate aggregations
        total_amount = sum(t.get("amount", 0) for t in transactions)
        avg_amount = total_amount / len(transactions) if transactions else 0
        
        # Group by type
        by_type = {}
        for t in transactions:
            tx_type = t.get("transaction_type", "unknown")
            by_type[tx_type] = by_type.get(tx_type, 0) + t.get("amount", 0)
        
        return {
            "transactions": transactions,
            "summary": {
                "total_count": len(transactions),
                "total_amount": total_amount,
                "average_amount": avg_amount,
                "by_type": by_type,
                "period_days": days,
            },
        }
    
    async def get_category_spending(
        self,
        account_id: str,
        category: str,
        days: int = 30,
    ) -> Dict[str, Any]:
        """
        Get spending for a specific category.
        
        Args:
            account_id: Account ID
            category: Spending category
            days: Time window
            
        Returns:
            Category spending details
        """
        query = f"Show me {category} transactions and spending"
        
        return await self.retrieve_with_aggregation(
            query=query,
            account_id=account_id,
            days=days,
        )
    
    async def get_merchant_transactions(
        self,
        account_id: str,
        merchant: str,
        days: int = 90,
    ) -> List[Dict[str, Any]]:
        """
        Get transactions for a specific merchant.
        
        Args:
            account_id: Account ID
            merchant: Merchant name
            days: Time window
            
        Returns:
            List of merchant transactions
        """
        query = f"Transactions with {merchant}"
        
        results = await self.retrieve(
            query=query,
            account_id=account_id,
            top_k=20,
            days=days,
        )
        
        return results
    
    def _apply_filters(
        self,
        results: List[VectorDocument],
        days: Optional[int] = None,
        min_amount: Optional[float] = None,
        max_amount: Optional[float] = None,
    ) -> List[VectorDocument]:
        """
        Apply additional filters to results.
        
        Args:
            results: Vector search results
            days: Days filter
            min_amount: Minimum amount
            max_amount: Maximum amount
            
        Returns:
            Filtered results
        """
        filtered = results
        
        if days:
            cutoff = (datetime.utcnow() - timedelta(days=days)).isoformat()
            filtered = [
                r for r in filtered
                if r.metadata.get("timestamp", "") >= cutoff
            ]
        
        if min_amount is not None:
            filtered = [
                r for r in filtered
                if r.metadata.get("amount", 0) >= min_amount
            ]
        
        if max_amount is not None:
            filtered = [
                r for r in filtered
                if r.metadata.get("amount", 0) <= max_amount
            ]
        
        return filtered
    
    def _format_results(self, results: List[VectorDocument]) -> List[Dict[str, Any]]:
        """
        Format retrieval results.
        
        Args:
            results: Vector documents
            
        Returns:
            Formatted results
        """
        formatted = []
        
        for doc in results:
            formatted.append({
                "id": doc.id,
                "text": doc.text,
                "metadata": doc.metadata,
                "similarity_score": doc.score,
            })
        
        return formatted
