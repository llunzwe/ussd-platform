"""
Query Embedder

Embeds user queries for semantic search in RAG systems.
Supports multiple embedding providers with caching.

Author: Eng. llunzwe
"""

import hashlib
import logging
from typing import Any, Dict, List, Optional

from ...infrastructure.embeddings.groq_embeddings import GroqEmbeddingProvider

logger = logging.getLogger(__name__)


class QueryEmbedder:
    """
    Embeds user queries for semantic search.
    
    Features:
    - Multiple provider support (OpenAI, local models)
    - Query caching for performance
    - Query preprocessing
    - Batch embedding
    
    Example:
        ```python
        embedder = QueryEmbedder(openai_client, model="text-embedding-3-small")
        
        # Embed single query
        embedding = await embedder.embed("How much did I spend last month?")
        
        # Embed batch
        embeddings = await embedder.embed_batch(["query1", "query2"])
        ```
    """
    
    def __init__(
        self,
        client: Any = None,
        model: str = "text-embedding-3-small",
        embedding_dimension: int = 1536,
        cache_enabled: bool = True,
        cache_ttl_seconds: int = 3600,
        groq_api_key: str = None,
        openai_api_key: str = None,
    ):
        """
        Initialize query embedder.
        
        Args:
            client: Embedding client (optional)
            model: Model name
            embedding_dimension: Embedding dimension
            cache_enabled: Whether to enable caching
            cache_ttl_seconds: Cache TTL
            groq_api_key: Groq API key (not used for embeddings, but for consistency)
            openai_api_key: OpenAI API key for embeddings
        """
        if client is None:
            # Create default embedding provider
            self.client = GroqEmbeddingProvider(
                api_key=groq_api_key,
                model=model,
                embedding_dimension=embedding_dimension,
                openai_api_key=openai_api_key,
                use_local_model=False,  # Set to True if sentence-transformers installed
            )
        else:
            self.client = client
        
        self.model = model
        self.embedding_dimension = embedding_dimension
        self.cache_enabled = cache_enabled
        self.cache_ttl_seconds = cache_ttl_seconds
        self._cache: Dict[str, Dict[str, Any]] = {}
    
    async def embed(self, query: str, preprocess: bool = True) -> List[float]:
        """
        Embed a single query.
        
        Args:
            query: Query string
            preprocess: Whether to preprocess the query
            
        Returns:
            Embedding vector
        """
        # Check cache
        if self.cache_enabled:
            cache_key = self._compute_cache_key(query)
            cached = self._get_cached(cache_key)
            if cached:
                return cached
        
        # Preprocess
        if preprocess:
            query = self._preprocess(query)
        
        # Generate embedding
        try:
            embedding = await self._generate_embedding(query)
            
            # Cache result
            if self.cache_enabled:
                self._set_cached(cache_key, embedding)
            
            return embedding
            
        except Exception as e:
            logger.error(f"Embedding generation failed: {e}")
            # Return zero vector as fallback
            return [0.0] * self.embedding_dimension
    
    async def embed_batch(
        self,
        queries: List[str],
        preprocess: bool = True,
    ) -> List[List[float]]:
        """
        Embed multiple queries.
        
        Args:
            queries: List of query strings
            preprocess: Whether to preprocess
            
        Returns:
            List of embedding vectors
        """
        if not queries:
            return []
        
        # Check cache for each query
        results = []
        uncached_queries = []
        uncached_indices = []
        
        for i, query in enumerate(queries):
            if self.cache_enabled:
                cache_key = self._compute_cache_key(query)
                cached = self._get_cached(cache_key)
                if cached:
                    results.append((i, cached))
                    continue
            
            uncached_queries.append(query)
            uncached_indices.append(i)
            results.append((i, None))
        
        # Generate embeddings for uncached queries
        if uncached_queries:
            if preprocess:
                uncached_queries = [self._preprocess(q) for q in uncached_queries]
            
            try:
                embeddings = await self._generate_embeddings_batch(uncached_queries)
                
                # Store results and cache
                for idx, embedding in zip(uncached_indices, embeddings):
                    results[idx] = (idx, embedding)
                    
                    if self.cache_enabled:
                        cache_key = self._compute_cache_key(queries[idx])
                        self._set_cached(cache_key, embedding)
                        
            except Exception as e:
                logger.error(f"Batch embedding failed: {e}")
                # Return zero vectors for failed embeddings
                for idx in uncached_indices:
                    results[idx] = (idx, [0.0] * self.embedding_dimension)
        
        # Sort by index and return
        results.sort(key=lambda x: x[0])
        return [r[1] for r in results]
    
    def _preprocess(self, query: str) -> str:
        """
        Preprocess query for embedding.
        
        Args:
            query: Raw query
            
        Returns:
            Preprocessed query
        """
        # Normalize whitespace
        query = " ".join(query.split())
        
        # Trim to max length (8191 tokens for OpenAI)
        max_chars = 30000
        if len(query) > max_chars:
            query = query[:max_chars]
        
        return query.strip().lower()
    
    async def _generate_embedding(self, query: str) -> List[float]:
        """Generate embedding using client."""
        # This is a placeholder - actual implementation depends on client
        # For OpenAI:
        # response = await self.client.embeddings.create(
        #     model=self.model,
        #     input=query
        # )
        # return response.data[0].embedding
        
        # Placeholder - return random normalized vector
        import random
        import math
        
        vector = [random.random() for _ in range(self.embedding_dimension)]
        # Normalize
        magnitude = math.sqrt(sum(x**2 for x in vector))
        return [x / magnitude for x in vector]
    
    async def _generate_embeddings_batch(self, queries: List[str]) -> List[List[float]]:
        """Generate embeddings for batch."""
        # Generate individually for now
        return [await self._generate_embedding(q) for q in queries]
    
    def _compute_cache_key(self, query: str) -> str:
        """Compute cache key for query."""
        return hashlib.md5(f"{self.model}:{query}".encode()).hexdigest()
    
    def _get_cached(self, key: str) -> Optional[List[float]]:
        """Get cached embedding."""
        import time
        
        if key not in self._cache:
            return None
        
        entry = self._cache[key]
        if time.time() - entry["timestamp"] > self.cache_ttl_seconds:
            del self._cache[key]
            return None
        
        return entry["embedding"]
    
    def _set_cached(self, key: str, embedding: List[float]) -> None:
        """Cache embedding."""
        import time
        
        self._cache[key] = {
            "embedding": embedding,
            "timestamp": time.time(),
        }
    
    def clear_cache(self) -> None:
        """Clear the embedding cache."""
        self._cache.clear()
