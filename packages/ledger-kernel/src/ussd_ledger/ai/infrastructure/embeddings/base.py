"""
Base Embedding Provider Interface

Abstract base class for text embedding providers.
Supports multiple providers (OpenAI, sentence-transformers, etc.).

Author: Eng. llunzwe
"""

from abc import ABC, abstractmethod
from typing import List


class BaseEmbeddingProvider(ABC):
    """
    Abstract base class for embedding providers.
    
    Provides a unified interface for different embedding services,
    allowing seamless switching between providers.
    
    Example:
        ```python
        provider = GroqEmbeddingProvider(api_key="...")
        
        embeddings = await provider.embed([
            "Hello world",
            "Another text"
        ])
        
        # embeddings is a list of float vectors
        ```
    """
    
    def __init__(
        self,
        api_key: str = None,
        model: str = None,
        embedding_dimension: int = 1536,
    ):
        """
        Initialize embedding provider.
        
        Args:
            api_key: API key for the provider (if needed)
            model: Model identifier
            embedding_dimension: Expected embedding dimension
        """
        self.api_key = api_key
        self.model = model
        self.embedding_dimension = embedding_dimension
    
    @abstractmethod
    async def embed(self, texts: List[str]) -> List[List[float]]:
        """
        Generate embeddings for texts.
        
        Args:
            texts: List of texts to embed
            
        Returns:
            List of embedding vectors
        """
        raise NotImplementedError("Subclasses must implement embed()")
    
    @abstractmethod
    async def embed_single(self, text: str) -> List[float]:
        """
        Generate embedding for a single text.
        
        Args:
            text: Text to embed
            
        Returns:
            Embedding vector
        """
        raise NotImplementedError("Subclasses must implement embed_single()")
    
    @abstractmethod
    def get_dimension(self) -> int:
        """
        Get embedding dimension.
        
        Returns:
            Dimension of embedding vectors
        """
        raise NotImplementedError("Subclasses must implement get_dimension()")
