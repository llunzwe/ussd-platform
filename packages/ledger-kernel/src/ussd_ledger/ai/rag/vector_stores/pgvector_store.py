"""
PostgreSQL pgvector Store

Vector storage implementation using PostgreSQL with pgvector extension.
Supports efficient similarity search and metadata filtering.

Author: Eng. llunzwe
"""

import json
import logging
from typing import Any, Dict, List, Optional, Tuple
from dataclasses import dataclass

logger = logging.getLogger(__name__)


@dataclass
class VectorDocument:
    """A document with vector embedding."""
    id: str
    text: str
    embedding: List[float]
    metadata: Dict[str, Any]
    score: Optional[float] = None


class PGVectorStore:
    """
    Vector store using PostgreSQL pgvector extension.
    
    Features:
    - Efficient similarity search with IVFFlat/HNSW indexes
    - Metadata filtering
    - Hybrid search (vector + text)
    - Batch operations
    
    Example:
        ```python
        store = PGVectorStore(db_connection, embedding_dimension=1536)
        
        # Add documents
        await store.add_documents([
            VectorDocument(id="1", text="...", embedding=[...], metadata={})
        ])
        
        # Search
        results = await store.similarity_search(
            query_embedding=[...],
            top_k=5,
            filters={"account_id": "acc_123"}
        )
        ```
    """
    
    def __init__(
        self,
        db_connection: Any,
        table_name: str = "vector_documents",
        embedding_dimension: int = 1536,
        distance_metric: str = "cosine",  # cosine, l2, inner_product
    ):
        """
        Initialize vector store.
        
        Args:
            db_connection: Database connection
            table_name: Table name for vector storage
            embedding_dimension: Dimension of embeddings
            distance_metric: Distance metric for similarity
        """
        self.db = db_connection
        self.table_name = table_name
        self.embedding_dimension = embedding_dimension
        self.distance_metric = distance_metric
        self._initialized = False
    
    async def initialize(self) -> None:
        """Initialize the vector store (create table and indexes)."""
        if self._initialized:
            return
        
        # Create table
        create_table_sql = f"""
        CREATE TABLE IF NOT EXISTS {self.table_name} (
            id VARCHAR(255) PRIMARY KEY,
            text TEXT NOT NULL,
            embedding vector({self.embedding_dimension}),
            metadata JSONB DEFAULT '{{}}',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        """
        
        # Create index
        index_sql = f"""
        CREATE INDEX IF NOT EXISTS idx_{self.table_name}_embedding 
        ON {self.table_name} 
        USING ivfflat (embedding {self._get_vector_operator()})
        WITH (lists = 100);
        """
        
        # Execute
        async with self.db.acquire() as conn:
            await conn.execute(create_table_sql)
            await conn.execute(index_sql)
        
        self._initialized = True
        logger.info(f"Initialized vector store: {self.table_name}")
    
    async def add_document(self, document: VectorDocument) -> bool:
        """
        Add a single document.
        
        Args:
            document: Document to add
            
        Returns:
            True if successful
        """
        await self.initialize()
        
        sql = f"""
        INSERT INTO {self.table_name} (id, text, embedding, metadata)
        VALUES ($1, $2, $3, $4)
        ON CONFLICT (id) DO UPDATE SET
            text = EXCLUDED.text,
            embedding = EXCLUDED.embedding,
            metadata = EXCLUDED.metadata;
        """
        
        try:
            async with self.db.acquire() as conn:
                await conn.execute(
                    sql,
                    document.id,
                    document.text,
                    document.embedding,
                    json.dumps(document.metadata),
                )
            return True
        except Exception as e:
            logger.error(f"Failed to add document: {e}")
            return False
    
    async def add_documents(self, documents: List[VectorDocument]) -> int:
        """
        Add multiple documents in batch.
        
        Args:
            documents: List of documents to add
            
        Returns:
            Number of documents added
        """
        await self.initialize()
        
        count = 0
        for doc in documents:
            if await self.add_document(doc):
                count += 1
        
        return count
    
    async def similarity_search(
        self,
        query_embedding: List[float],
        top_k: int = 5,
        filters: Optional[Dict[str, Any]] = None,
        min_similarity: float = 0.0,
    ) -> List[VectorDocument]:
        """
        Perform similarity search.
        
        Args:
            query_embedding: Query embedding vector
            top_k: Number of results to return
            filters: Metadata filters
            min_similarity: Minimum similarity score
            
        Returns:
            List of matching documents with similarity scores
        """
        await self.initialize()
        
        # Build query
        operator = self._get_vector_operator()
        
        sql = f"""
        SELECT id, text, embedding, metadata,
               1 - (embedding {operator} $1::vector) as similarity
        FROM {self.table_name}
        WHERE 1 - (embedding {operator} $1::vector) >= $2
        """
        
        params = [query_embedding, min_similarity]
        
        # Add metadata filters using parameterized JSONB operators
        # SECURITY: Use jsonb_extract_path_text with parameters to prevent SQL injection
        if filters:
            for key, value in filters.items():
                # Validate key format (alphanumeric and underscores only)
                if not key.replace('_', '').isalnum():
                    raise ValueError(f"Invalid filter key: {key}")
                # Use the @> operator with jsonb for safe parameterized queries
                sql += f" AND metadata @> ${len(params) + 1}::jsonb"
                params.append(json.dumps({key: value}))
        
        sql += f" ORDER BY embedding {operator} $1::vector LIMIT ${len(params) + 1}"
        params.append(top_k)
        
        # Execute
        async with self.db.acquire() as conn:
            rows = await conn.fetch(sql, *params)
        
        results = []
        for row in rows:
            results.append(VectorDocument(
                id=row["id"],
                text=row["text"],
                embedding=row["embedding"],
                metadata=row["metadata"],
                score=row["similarity"],
            ))
        
        return results
    
    async def delete_document(self, document_id: str) -> bool:
        """
        Delete a document.
        
        Args:
            document_id: Document ID to delete
            
        Returns:
            True if successful
        """
        sql = f"DELETE FROM {self.table_name} WHERE id = $1"
        
        try:
            async with self.db.acquire() as conn:
                result = await conn.execute(sql, document_id)
                return "DELETE 1" in result
        except Exception as e:
            logger.error(f"Failed to delete document: {e}")
            return False
    
    async def get_document(self, document_id: str) -> Optional[VectorDocument]:
        """
        Get a document by ID.
        
        Args:
            document_id: Document ID
            
        Returns:
            Document or None
        """
        sql = f"""
        SELECT id, text, embedding, metadata
        FROM {self.table_name}
        WHERE id = $1
        """
        
        async with self.db.acquire() as conn:
            row = await conn.fetchrow(sql, document_id)
        
        if row:
            return VectorDocument(
                id=row["id"],
                text=row["text"],
                embedding=row["embedding"],
                metadata=row["metadata"],
            )
        return None
    
    def _get_vector_operator(self) -> str:
        """Get the vector operator for the distance metric."""
        operators = {
            "cosine": "<=>",      # Cosine distance
            "l2": "<->",         # Euclidean distance
            "inner_product": "<#>",  # Negative inner product
        }
        return operators.get(self.distance_metric, "<=>")
    
    async def count(self, filters: Optional[Dict[str, Any]] = None) -> int:
        """Count documents."""
        sql = f"SELECT COUNT(*) FROM {self.table_name}"
        params = []
        
        if filters:
            conditions = []
            for key, value in filters.items():
                conditions.append(f"metadata->>'{key}' = ${len(params) + 1}")
                params.append(str(value))
            sql += " WHERE " + " AND ".join(conditions)
        
        async with self.db.acquire() as conn:
            row = await conn.fetchrow(sql, *params)
            return row[0] if row else 0
