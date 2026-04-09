"""
Base LLM Provider Interface

Abstract base class for LLM provider integrations.
Supports multiple providers (Groq, OpenAI, Anthropic, local models).

Author: Eng. llunzwe
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, AsyncIterator, Dict, List, Optional


@dataclass
class LLMResponse:
    """Standardized LLM response."""
    text: str
    model: str
    usage: Dict[str, int]  # prompt_tokens, completion_tokens, total_tokens
    finish_reason: Optional[str] = None
    metadata: Dict[str, Any] = None


@dataclass
class LLMMessage:
    """Message for LLM conversation."""
    role: str  # system, user, assistant
    content: str


class BaseLLMProvider(ABC):
    """
    Abstract base class for LLM providers.
    
    Provides a unified interface for different LLM services,
    allowing seamless switching between providers.
    
    Example:
        ```python
        provider = GroqLLMProvider(api_key="...")
        response = await provider.complete(
            messages=[LLMMessage(role="user", content="Hello")],
            model="llama-3.1-70b"
        )
        ```
    """
    
    def __init__(
        self,
        api_key: str,
        base_url: Optional[str] = None,
        timeout: float = 30.0,
        max_retries: int = 3,
    ):
        """
        Initialize LLM provider.
        
        Args:
            api_key: API key for the provider
            base_url: Optional custom base URL
            timeout: Request timeout in seconds
            max_retries: Maximum number of retries
        """
        self.api_key = api_key
        self.base_url = base_url
        self.timeout = timeout
        self.max_retries = max_retries
    
    @abstractmethod
    async def complete(
        self,
        messages: List[LLMMessage],
        model: str,
        temperature: float = 0.7,
        max_tokens: Optional[int] = None,
        top_p: Optional[float] = None,
        stop_sequences: Optional[List[str]] = None,
    ) -> LLMResponse:
        """
        Generate completion from LLM.
        
        Args:
            messages: List of conversation messages
            model: Model identifier
            temperature: Sampling temperature (0-2)
            max_tokens: Maximum tokens to generate
            top_p: Nucleus sampling parameter
            stop_sequences: Sequences to stop generation
            
        Returns:
            LLMResponse with generated text and metadata
        """
        raise NotImplementedError("Subclasses must implement complete()")
    
    @abstractmethod
    async def complete_stream(
        self,
        messages: List[LLMMessage],
        model: str,
        temperature: float = 0.7,
        max_tokens: Optional[int] = None,
    ) -> AsyncIterator[str]:
        """
        Stream completion from LLM.
        
        Args:
            messages: List of conversation messages
            model: Model identifier
            temperature: Sampling temperature
            max_tokens: Maximum tokens to generate
            
        Yields:
            Text chunks as they are generated
        """
        raise NotImplementedError("Subclasses must implement complete_stream()")
        yield ""  # Make this a generator
    
    @abstractmethod
    async def health_check(self) -> Dict[str, Any]:
        """
        Check provider health/status.
        
        Returns:
            Health status dictionary
        """
        raise NotImplementedError("Subclasses must implement health_check()")
    
    @abstractmethod
    def list_available_models(self) -> List[str]:
        """
        List available models from provider.
        
        Returns:
            List of model identifiers
        """
        raise NotImplementedError("Subclasses must implement list_available_models()")
    
    def estimate_tokens(self, text: str) -> int:
        """
        Estimate token count for text.
        
        Simple estimation: ~4 characters per token.
        Override for more accurate provider-specific estimation.
        
        Args:
            text: Input text
            
        Returns:
            Estimated token count
        """
        return len(text) // 4
