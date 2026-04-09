"""
================================================================================
MODULE: test_ai_infrastructure.py
PURPOSE: Integration Tests for AI Infrastructure Components
SCOPE: ISO 27001, PCI DSS 4.0, SOC 2 Type II
AUTHOR: USSD Platform Team
VERSION: 1.0.0
DATE: 2026-04-08
REVIEW CYCLE: Quarterly

TEST COVERAGE:
    - LLM Provider Integration (Groq API)
        * Basic text completion
        * Streaming responses
        * Health check verification
        * Model listing
    - Event Publisher Integration (Kafka with fallback)
        * Single event publishing
        * Batch event publishing
        * Event serialization
    - Embedding Provider Interface
    - Infrastructure Settings Loading
    - End-to-end RAG pipeline integration

REQUIREMENTS:
    - GROQ_API_KEY environment variable (optional - tests skip if missing)
    - Kafka broker (optional - falls back to in-memory mode)

DEPENDENCIES:
    - pytest-asyncio
    - GroqLLMProvider, KafkaEventPublisher, InfrastructureSettings

SECURITY CLASSIFICATION: Internal/Confidential
================================================================================
"""

import os
import pytest
import asyncio
from typing import List

# Skip all tests if no API key is available
groq_api_key = os.getenv("GROQ_API_KEY")
has_groq_key = bool(groq_api_key)

pytestmark = pytest.mark.asyncio


class TestLLMProvider:
    """Test LLM provider integration."""
    
    @pytest.mark.skipif(not has_groq_key, reason="No GROQ_API_KEY set")
    async def test_groq_basic_completion(self):
        """Test basic text completion with Groq."""
        from ussd_ledger.ai.infrastructure.llm_providers import GroqLLMProvider
        from ussd_ledger.ai.infrastructure.llm_providers.base import LLMMessage
        
        provider = GroqLLMProvider(
            api_key=groq_api_key,
            max_retries=2,
        )
        
        async with provider:
            response = await provider.complete(
                messages=[
                    LLMMessage(role="user", content="Say 'Hello from USSD Kernel' and nothing else.")
                ],
                temperature=0.1,
                max_tokens=50,
            )
        
        assert response.text
        assert len(response.text) > 0
        assert response.model in GroqLLMProvider.AVAILABLE_MODELS
        assert "total_tokens" in response.usage
        print(f"Response: {response.text}")
    
    @pytest.mark.skipif(not has_groq_key, reason="No GROQ_API_KEY set")
    async def test_groq_streaming(self):
        """Test streaming text completion."""
        from ussd_ledger.ai.infrastructure.llm_providers import GroqLLMProvider
        from ussd_ledger.ai.infrastructure.llm_providers.base import LLMMessage
        
        provider = GroqLLMProvider(api_key=groq_api_key)
        
        async with provider:
            chunks: List[str] = []
            async for chunk in provider.complete_stream(
                messages=[
                    LLMMessage(role="user", content="Count from 1 to 3 slowly.")
                ],
                temperature=0.1,
                max_tokens=100,
            ):
                chunks.append(chunk)
        
        assert len(chunks) > 0
        full_text = "".join(chunks)
        assert len(full_text) > 0
        print(f"Streamed: {full_text}")
    
    @pytest.mark.skipif(not has_groq_key, reason="No GROQ_API_KEY set")
    async def test_groq_health_check(self):
        """Test Groq API health check."""
        from ussd_ledger.ai.infrastructure.llm_providers import GroqLLMProvider
        
        provider = GroqLLMProvider(api_key=groq_api_key)
        
        async with provider:
            health = await provider.health_check()
        
        assert health["provider"] == "groq"
        assert "status" in health
        print(f"Health: {health}")
    
    async def test_groq_list_models(self):
        """Test listing available models."""
        from ussd_ledger.ai.infrastructure.llm_providers import GroqLLMProvider
        
        provider = GroqLLMProvider(api_key=groq_api_key or "dummy")
        models = provider.list_available_models()
        
        assert len(models) > 0
        assert "llama-3.1-70b-versatile" in models
        print(f"Available models: {models}")


class TestEventPublisher:
    """Test event publisher integration."""
    
    async def test_in_memory_publisher(self):
        """Test in-memory event publisher."""
        from ussd_ledger.ai.infrastructure.event_publisher import Event, KafkaEventPublisher
        
        publisher = KafkaEventPublisher(
            bootstrap_servers="localhost:9092",  # Will use mock mode
            client_id="test-client",
        )
        
        async with publisher:
            event = Event(
                event_type="test.event",
                aggregate_id="test-123",
                payload={"message": "Hello"},
            )
            
            success = await publisher.publish(event)
            assert success is True
    
    async def test_event_batch_publishing(self):
        """Test batch event publishing."""
        from ussd_ledger.ai.infrastructure.event_publisher import Event, KafkaEventPublisher
        
        publisher = KafkaEventPublisher()
        
        async with publisher:
            events = [
                Event(
                    event_type="test.batch",
                    aggregate_id=f"test-{i}",
                    payload={"index": i},
                )
                for i in range(10)
            ]
            
            count = await publisher.publish_batch(events)
            assert count == 10
    
    async def test_event_to_dict(self):
        """Test event serialization."""
        from ussd_ledger.ai.infrastructure.event_publisher import Event
        
        event = Event(
            event_type="test.serialize",
            aggregate_id="agg-123",
            aggregate_type="account",
            payload={"amount": 100},
            version="2.0",
        )
        
        data = event.to_dict()
        
        assert data["event_type"] == "test.serialize"
        assert data["aggregate_id"] == "agg-123"
        assert data["payload"]["amount"] == 100
        assert "timestamp" in data
        assert "event_id" in data


class TestEmbeddingProvider:
    """Test embedding provider integration."""
    
    async def test_base_embedding_provider_interface(self):
        """Test base embedding provider interface."""
        from ussd_ledger.ai.infrastructure.embeddings import BaseEmbeddingProvider
        
        # Base provider is abstract, just verify import works
        assert BaseEmbeddingProvider is not None


class TestInfrastructureIntegration:
    """Test combined infrastructure functionality."""
    
    async def test_settings_loading(self):
        """Test settings loading from environment."""
        from ussd_ledger.ai.infrastructure.config import get_settings, InfrastructureSettings
        
        settings = get_settings()
        
        assert isinstance(settings, InfrastructureSettings)
        assert settings.llm.provider in ["groq", "openai", "anthropic"]
        assert settings.embedding.provider in ["openai", "local"]
        assert settings.event_publisher.backend in ["kafka", "rabbitmq", "memory"]
        print(f"Settings loaded successfully")
    
    async def test_settings_from_env(self):
        """Test settings can be loaded from environment."""
        from ussd_ledger.ai.infrastructure.config import LLMSettings, EmbeddingSettings
        
        llm_settings = LLMSettings.from_env()
        embedding_settings = EmbeddingSettings.from_env()
        
        assert llm_settings.provider
        assert embedding_settings.dimension > 0
    
    @pytest.mark.skipif(not has_groq_key, reason="No GROQ_API_KEY set")
    async def test_rag_pipeline_integration(self):
        """Test full RAG pipeline with real LLM."""
        from ussd_ledger.ai.infrastructure.llm_providers import GroqLLMProvider
        from ussd_ledger.ai.infrastructure.llm_providers.base import LLMMessage
        
        provider = GroqLLMProvider(api_key=groq_api_key)
        
        context = [
            "USSD stands for Unstructured Supplementary Service Data.",
            "USSD is used for mobile banking and services.",
        ]
        
        prompt = f"""Answer the question based on the context below.

Context:
{chr(10).join(f"- {doc}" for doc in context)}

Question: What is USSD?

Answer:"""
        
        async with provider:
            response = await provider.complete(
                messages=[
                    LLMMessage(role="system", content="You are a helpful assistant."),
                    LLMMessage(role="user", content=prompt)
                ],
                temperature=0.1,
                max_tokens=200,
            )
        
        assert response.text
        assert len(response.text) > 0
        print(f"RAG response: {response.text[:200]}...")


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
