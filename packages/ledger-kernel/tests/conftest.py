"""
================================================================================
MODULE: conftest.py
PURPOSE: Pytest Configuration and Shared Fixtures for USSD Kernel Test Suite
SCOPE: ISO 27001, PCI DSS 4.0, SOC 2 Type II, GDPR
AUTHOR: USSD Platform Team
VERSION: 1.0.0
DATE: 2026-04-08
REVIEW CYCLE: Quarterly

DEPENDENCIES:
    - pytest >= 7.0.0
    - asyncio support for async test execution
    - unittest.mock for mocking infrastructure components

FIXTURES PROVIDED:
    - event_loop: Session-scoped event loop for async tests
    - mock_llm_provider: Mock LLM provider for AI component testing
    - mock_event_publisher: Mock event publisher for event-driven tests
    - sample_event: Sample Event instance for event publisher tests
    - sample_documents: Sample RetrievedDocument list for RAG tests

SECURITY CLASSIFICATION: Internal/Confidential
================================================================================
"""

import os
import pytest
import asyncio
from typing import Generator, AsyncGenerator


@pytest.fixture(scope="session")
def event_loop():
    """Create an instance of the default event loop for the test session."""
    loop = asyncio.get_event_loop_policy().new_event_loop()
    yield loop
    loop.close()


@pytest.fixture
async def mock_llm_provider():
    """Create a mock LLM provider for testing."""
    from unittest.mock import AsyncMock, MagicMock
    
    mock = MagicMock()
    mock.generate = AsyncMock(return_value=MagicMock(
        text="Mocked response",
        token_count=10,
        model_used="mock-model",
        confidence=0.95,
    ))
    mock.generate_stream = AsyncMock(return_value=async_iter(["Mocked ", "stream"]))
    
    return mock


@pytest.fixture
async def mock_event_publisher():
    """Create a mock event publisher for testing."""
    from unittest.mock import AsyncMock, MagicMock
    
    mock = MagicMock()
    mock.publish = AsyncMock(return_value=True)
    mock.publish_batch = AsyncMock(return_value=10)
    mock.connect = AsyncMock()
    mock.disconnect = AsyncMock()
    
    return mock


@pytest.fixture
def sample_event():
    """Create a sample event for testing."""
    from ussd_ledger.ai.infrastructure.event_publisher import Event
    
    return Event(
        event_type="test.sample",
        aggregate_id="test-123",
        payload={"message": "Hello", "value": 42},
        aggregate_type="test",
    )


@pytest.fixture
def sample_documents():
    """Create sample retrieved documents for testing."""
    from ussd_ledger.ai.rag.models import RetrievedDocument
    
    return [
        RetrievedDocument(
            id="doc-1",
            content="USSD is a communication protocol.",
            source="glossary",
            score=0.95,
            metadata={"category": "tech"},
        ),
        RetrievedDocument(
            id="doc-2",
            content="Mobile banking uses USSD codes.",
            source="docs",
            score=0.88,
            metadata={"category": "finance"},
        ),
    ]


async def async_iter(items):
    """Helper to create async iterator from list."""
    for item in items:
        yield item


# Configure pytest
os.environ.setdefault("PYTEST_CURRENT_TEST", "1")
