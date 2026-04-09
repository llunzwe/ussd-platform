"""
Groq-compatible Embedding Provider

Since Groq doesn't have a native embedding endpoint,
this implementation uses alternative approaches:
1. Local sentence-transformers models
2. OpenAI-compatible embedding API
3. Fallback to deterministic mock embeddings for testing

Author: Eng. llunzwe
"""

import hashlib
import logging
from typing import List, Optional

from .base import BaseEmbeddingProvider

logger = logging.getLogger(__name__)


class GroqEmbeddingProvider(BaseEmbeddingProvider):
    """
    Embedding provider that works with Groq infrastructure.
    
    Since Groq focuses on inference speed and doesn't provide embedding models,
    this implementation:
    1. Attempts to use local sentence-transformers models
    2. Falls back to OpenAI embedding API if key provided
    3. Uses deterministic hash-based embeddings for testing
    
    For production, recommend:
    - Using sentence-transformers with 'all-MiniLM-L6-v2' model
    - Or OpenAI's text-embedding-3-small
    
    Example:
        ```python
        # Production with local model
        provider = GroqEmbeddingProvider(
            model="all-MiniLM-L6-v2",
            embedding_dimension=384
        )
        
        # Or with OpenAI fallback
        provider = GroqEmbeddingProvider(
            openai_api_key="sk-..."
        )
        
        embeddings = await provider.embed(["Hello", "World"])
        ```
    """
    
    def __init__(
        self,
        api_key: str = None,
        model: str = "text-embedding-3-small",
        embedding_dimension: int = 1536,
        openai_api_key: str = None,
        use_local_model: bool = False,
        local_model_name: str = "all-MiniLM-L6-v2",
    ):
        """
        Initialize embedding provider.
        
        Args:
            api_key: Primary API key (Groq - not used for embeddings)
            model: Model identifier for OpenAI API
            embedding_dimension: Expected embedding dimension
            openai_api_key: OpenAI API key for embeddings (optional)
            use_local_model: Whether to use local sentence-transformers
            local_model_name: Name of local model to use
        """
        super().__init__(api_key, model, embedding_dimension)
        
        self.openai_api_key = openai_api_key
        self.use_local_model = use_local_model
        self.local_model_name = local_model_name
        self._local_model = None
        self._openai_session = None
        
        # Try to load local model if requested
        if use_local_model:
            self._load_local_model()
    
    def _load_local_model(self):
        """Load local sentence-transformers model."""
        try:
            from sentence_transformers import SentenceTransformer
            
            logger.info(f"Loading local embedding model: {self.local_model_name}")
            self._local_model = SentenceTransformer(self.local_model_name)
            self.embedding_dimension = self._local_model.get_sentence_embedding_dimension()
            logger.info(f"Loaded model with dimension {self.embedding_dimension}")
        
        except ImportError:
            logger.warning("sentence-transformers not installed. "
                          "Install with: pip install sentence-transformers")
            self.use_local_model = False
        
        except Exception as e:
            logger.error(f"Failed to load local model: {e}")
            self.use_local_model = False
    
    async def embed(self, texts: List[str]) -> List[List[float]]:
        """
        Generate embeddings for texts.
        
        Tries methods in order:
        1. Local sentence-transformers model
        2. OpenAI embedding API
        3. Deterministic hash-based fallback (for testing)
        
        Args:
            texts: List of texts to embed
            
        Returns:
            List of embedding vectors
        """
        if not texts:
            return []
        
        # Method 1: Local model
        if self.use_local_model and self._local_model:
            try:
                import numpy as np
                
                embeddings = self._local_model.encode(
                    texts,
                    convert_to_numpy=True,
                    normalize_embeddings=True
                )
                
                return embeddings.tolist()
            
            except Exception as e:
                logger.error(f"Local model embedding failed: {e}")
        
        # Method 2: OpenAI API
        if self.openai_api_key:
            try:
                return await self._embed_with_openai(texts)
            except Exception as e:
                logger.error(f"OpenAI embedding failed: {e}")
        
        # Method 3: Hash-based deterministic fallback
        logger.warning("Using hash-based fallback embeddings (not for production)")
        return self._hash_based_embeddings(texts)
    
    async def embed_single(self, text: str) -> List[float]:
        """
        Generate embedding for single text.
        
        Args:
            text: Text to embed
            
        Returns:
            Embedding vector
        """
        embeddings = await self.embed([text])
        return embeddings[0] if embeddings else [0.0] * self.embedding_dimension
    
    async def _embed_with_openai(self, texts: List[str]) -> List[List[float]]:
        """Embed using OpenAI API."""
        import aiohttp
        import json
        
        if not self._openai_session:
            self._openai_session = aiohttp.ClientSession(
                headers={
                    "Authorization": f"Bearer {self.openai_api_key}",
                    "Content-Type": "application/json",
                }
            )
        
        async with self._openai_session.post(
            "https://api.openai.com/v1/embeddings",
            json={
                "model": self.model,
                "input": texts,
            }
        ) as response:
            response.raise_for_status()
            data = await response.json()
            
            return [item["embedding"] for item in data["data"]]
    
    def _hash_based_embeddings(self, texts: List[str]) -> List[List[float]]:
        """
        Generate deterministic hash-based embeddings.
        
        WARNING: This is for testing only! Not suitable for production
        as it doesn't capture semantic meaning.
        """
        import random
        import math
        
        embeddings = []
        
        for text in texts:
            # Use hash as seed for deterministic "random" vector
            hash_val = int(hashlib.md5(text.encode()).hexdigest(), 16)
            random.seed(hash_val)
            
            # Generate normalized random vector
            vector = [random.uniform(-1, 1) for _ in range(self.embedding_dimension)]
            
            # Normalize to unit length
            magnitude = math.sqrt(sum(x**2 for x in vector))
            if magnitude > 0:
                vector = [x / magnitude for x in vector]
            
            embeddings.append(vector)
        
        return embeddings
    
    def get_dimension(self) -> int:
        """Get embedding dimension."""
        return self.embedding_dimension
    
    async def close(self):
        """Close HTTP session."""
        if self._openai_session:
            await self._openai_session.close()
    
    async def __aenter__(self):
        """Async context manager entry."""
        return self
    
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """Async context manager exit."""
        await self.close()
