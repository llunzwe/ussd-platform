"""
Groq LLM Provider

Integration with Groq API for high-performance LLM inference.
Supports Llama, Mixtral, and other open-source models.

Author: Eng. llunzwe
"""

import logging
from typing import Any, AsyncIterator, Dict, List, Optional

import aiohttp
import asyncio

from .base import BaseLLMProvider, LLMMessage, LLMResponse

logger = logging.getLogger(__name__)


class GroqLLMProvider(BaseLLMProvider):
    """
    Groq LLM provider implementation.
    
    Uses Groq's high-performance inference API with the following models:
    - llama-3.1-70b-versatile (default)
    - llama-3.1-8b-instant
    - mixtral-8x7b-32768
    - gemma-7b-it
    
    Example:
        ```python
        provider = GroqLLMProvider(api_key="gsk_...")
        
        response = await provider.complete(
            messages=[LLMMessage(role="user", content="Explain blockchain")],
            model="llama-3.1-70b-versatile",
            max_tokens=500
        )
        
        print(response.text)
        ```
    """
    
    DEFAULT_BASE_URL = "https://api.groq.com/openai/v1"
    
    AVAILABLE_MODELS = [
        "llama-3.1-70b-versatile",
        "llama-3.1-8b-instant",
        "mixtral-8x7b-32768",
        "gemma2-9b-it",
        "gemma-7b-it",
    ]
    
    DEFAULT_MODEL = "llama-3.1-70b-versatile"
    
    def __init__(
        self,
        api_key: str,
        base_url: Optional[str] = None,
        timeout: float = 30.0,
        max_retries: int = 3,
    ):
        """
        Initialize Groq provider.
        
        Args:
            api_key: Groq API key (starts with gsk_)
            base_url: Optional custom base URL
            timeout: Request timeout in seconds
            max_retries: Maximum number of retries
        """
        super().__init__(api_key, base_url or self.DEFAULT_BASE_URL, timeout, max_retries)
        
        if not api_key.startswith("gsk_"):
            logger.warning("Groq API key should start with 'gsk_'")
        
        self._session: Optional[aiohttp.ClientSession] = None
    
    async def _get_session(self) -> aiohttp.ClientSession:
        """Get or create aiohttp session."""
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession(
                headers={
                    "Authorization": f"Bearer {self.api_key}",
                    "Content-Type": "application/json",
                },
                timeout=aiohttp.ClientTimeout(total=self.timeout),
            )
        return self._session
    
    async def complete(
        self,
        messages: List[LLMMessage],
        model: str = None,
        temperature: float = 0.7,
        max_tokens: Optional[int] = None,
        top_p: Optional[float] = None,
        stop_sequences: Optional[List[str]] = None,
    ) -> LLMResponse:
        """
        Generate completion using Groq API.
        
        Args:
            messages: List of conversation messages
            model: Model identifier (defaults to llama-3.1-70b-versatile)
            temperature: Sampling temperature (0-2)
            max_tokens: Maximum tokens to generate
            top_p: Nucleus sampling parameter
            stop_sequences: Sequences to stop generation
            
        Returns:
            LLMResponse with generated text and metadata
            
        Raises:
            aiohttp.ClientError: If API request fails
            asyncio.TimeoutError: If request times out
        """
        model = model or self.DEFAULT_MODEL
        
        # Build request payload
        payload = {
            "model": model,
            "messages": [{"role": m.role, "content": m.content} for m in messages],
            "temperature": temperature,
        }
        
        if max_tokens:
            payload["max_tokens"] = max_tokens
        
        if top_p is not None:
            payload["top_p"] = top_p
        
        if stop_sequences:
            payload["stop"] = stop_sequences
        
        # Make request with retries
        for attempt in range(self.max_retries):
            try:
                session = await self._get_session()
                
                async with session.post(
                    f"{self.base_url}/chat/completions",
                    json=payload,
                ) as response:
                    if response.status == 200:
                        data = await response.json()
                        
                        return LLMResponse(
                            text=data["choices"][0]["message"]["content"],
                            model=data["model"],
                            usage=data.get("usage", {}),
                            finish_reason=data["choices"][0].get("finish_reason"),
                            metadata={
                                "system_fingerprint": data.get("system_fingerprint"),
                                "created": data.get("created"),
                            },
                        )
                    
                    elif response.status == 429:
                        # Rate limited - retry with exponential backoff
                        wait_time = 2 ** attempt
                        logger.warning(f"Rate limited, retrying in {wait_time}s...")
                        await asyncio.sleep(wait_time)
                        continue
                    
                    else:
                        error_text = await response.text()
                        logger.error(f"Groq API error: {response.status} - {error_text}")
                        response.raise_for_status()
            
            except asyncio.TimeoutError:
                logger.error(f"Request timeout (attempt {attempt + 1})")
                if attempt == self.max_retries - 1:
                    raise
                await asyncio.sleep(2 ** attempt)
            
            except Exception as e:
                logger.error(f"Request failed (attempt {attempt + 1}): {e}")
                if attempt == self.max_retries - 1:
                    raise
                await asyncio.sleep(2 ** attempt)
        
        raise Exception("Max retries exceeded")
    
    async def complete_stream(
        self,
        messages: List[LLMMessage],
        model: str = None,
        temperature: float = 0.7,
        max_tokens: Optional[int] = None,
    ) -> AsyncIterator[str]:
        """
        Stream completion from Groq API.
        
        Args:
            messages: List of conversation messages
            model: Model identifier
            temperature: Sampling temperature
            max_tokens: Maximum tokens to generate
            
        Yields:
            Text chunks as they are generated
        """
        model = model or self.DEFAULT_MODEL
        
        payload = {
            "model": model,
            "messages": [{"role": m.role, "content": m.content} for m in messages],
            "temperature": temperature,
            "stream": True,
        }
        
        if max_tokens:
            payload["max_tokens"] = max_tokens
        
        session = await self._get_session()
        
        async with session.post(
            f"{self.base_url}/chat/completions",
            json=payload,
        ) as response:
            response.raise_for_status()
            
            async for line in response.content:
                line = line.decode("utf-8").strip()
                
                if line.startswith("data: "):
                    data = line[6:]  # Remove "data: " prefix
                    
                    if data == "[DONE]":
                        break
                    
                    try:
                        import json
                        chunk = json.loads(data)
                        
                        if "choices" in chunk and chunk["choices"]:
                            delta = chunk["choices"][0].get("delta", {})
                            content = delta.get("content", "")
                            
                            if content:
                                yield content
                    
                    except json.JSONDecodeError:
                        continue
    
    async def health_check(self) -> Dict[str, Any]:
        """
        Check Groq API health.
        
        Returns:
            Health status dictionary
        """
        try:
            # Make a simple request to check API availability
            session = await self._get_session()
            
            async with session.get(
                f"{self.base_url}/models",
            ) as response:
                if response.status == 200:
                    data = await response.json()
                    return {
                        "status": "healthy",
                        "provider": "groq",
                        "available_models": len(data.get("data", [])),
                        "api_version": "v1",
                    }
                else:
                    return {
                        "status": "unhealthy",
                        "provider": "groq",
                        "error": f"HTTP {response.status}",
                    }
        
        except Exception as e:
            return {
                "status": "unhealthy",
                "provider": "groq",
                "error": str(e),
            }
    
    def list_available_models(self) -> List[str]:
        """
        List available Groq models.
        
        Returns:
            List of model identifiers
        """
        return self.AVAILABLE_MODELS.copy()
    
    async def close(self):
        """Close HTTP session."""
        if self._session and not self._session.closed:
            await self._session.close()
    
    async def __aenter__(self):
        """Async context manager entry."""
        return self
    
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """Async context manager exit."""
        await self.close()
