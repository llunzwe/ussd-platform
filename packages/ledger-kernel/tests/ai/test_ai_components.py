"""
================================================================================
MODULE: test_ai_components.py
PURPOSE: Comprehensive Test Suite for AI Components
SCOPE: ISO 27001, PCI DSS 4.0, GDPR Article 22 (Automated Decision Making)
AUTHOR: USSD Platform Team
VERSION: 1.0.0
DATE: 2026-04-08
REVIEW CYCLE: Quarterly

TEST COVERAGE:
    1. Base Model Components
        * ModelMetadata creation and validation
        * ModelVersion string representation
        * Version with build number
    2. NLU - Intent Classification
        * Check balance intent detection
        * Transfer money intent detection
        * Unknown input handling
    3. NLU - Entity Extraction
        * Amount extraction (numeric and 'k' suffix)
        * Phone number extraction
        * Relative date extraction
    4. NLU - Menu Router
        * Intent-based menu routing
        * Low confidence fallback
    5. MCP (Model Context Protocol)
        * MCPContext creation and permission checking
        * Context expiration handling
        * Audit trail logging
    6. MCP Context Manager
        * Context lifecycle (create, get, revoke)
        * Session-based context retrieval
    7. Permission Handler
        * Permission grant/deny logic
        * Permission set creation
        * Permission validation

AI/ML CONSIDERATIONS:
    - Intent confidence thresholds
    - Entity extraction accuracy
    - Context permission boundaries

DEPENDENCIES:
    - pytest-asyncio
    - ussd_ledger.ai.core.base_model
    - ussd_ledger.ai.nlu (intent_classifier, entity_extractor, menu_router)
    - ussd_ledger.ai.mcp.protocol (context_manager, permission_handler)

SECURITY CLASSIFICATION: Internal/Confidential
================================================================================
"""

import pytest
import asyncio
from datetime import datetime, timedelta
from unittest.mock import Mock, AsyncMock

# Import components to test
from ussd_ledger.ai.core.base_model import ModelMetadata, ModelVersion
from ussd_ledger.ai.nlu.intent_classifier import IntentClassifier
from ussd_ledger.ai.nlu.entity_extractor import EntityExtractor
from ussd_ledger.ai.nlu.menu_router import MenuRouter
from ussd_ledger.ai.mcp.protocol.context_manager import MCPContext, MCPContextManager
from ussd_ledger.ai.mcp.protocol.permission_handler import PermissionHandler


class TestBaseModel:
    """Tests for base model."""
    
    def test_model_metadata_creation(self):
        """
        Test creating model metadata.
        
        Verifies ModelMetadata dataclass initializes correctly with
        required and optional fields.
        """
        metadata = ModelMetadata(
            name="TestModel",
            description="Test model",
        )
        
        assert metadata.name == "TestModel"
        assert metadata.description == "Test model"
        assert metadata.model_id is not None
    
    def test_model_version_str(self):
        """Test version string representation."""
        version = ModelVersion(major=1, minor=2, patch=3)
        assert str(version) == "1.2.3"
    
    def test_model_version_with_build(self):
        """Test version with build number."""
        version = ModelVersion(major=1, minor=0, patch=0, build="abc123")
        assert str(version) == "1.0.0+abc123"


class TestIntentClassifier:
    """Tests for intent classifier."""
    
    @pytest.fixture
    def classifier(self):
        return IntentClassifier()
    
    @pytest.mark.asyncio
    async def test_check_balance_intent(self, classifier):
        """
        Test check balance intent detection.
        
        Scenario: User asks about their account balance.
        Expected: Intent classified as 'check_balance' with confidence > 0.5.
        
        Validates NLU understanding of balance inquiry variations.
        """
        result = await classifier.classify("What is my balance?")
        
        assert result.intent == "check_balance"
        assert result.confidence > 0.5
    
    @pytest.mark.asyncio
    async def test_transfer_money_intent(self, classifier):
        """Test transfer money intent detection."""
        result = await classifier.classify("I want to send money to John")
        
        assert result.intent == "transfer_money"
        assert result.confidence > 0.5
    
    @pytest.mark.asyncio
    async def test_unknown_intent(self, classifier):
        """Test handling of unknown input."""
        result = await classifier.classify("xyz123 nonsense")
        
        assert result.intent == "unknown"


class TestEntityExtractor:
    """Tests for entity extractor."""
    
    @pytest.fixture
    def extractor(self):
        return EntityExtractor()
    
    def test_extract_amount(self, extractor):
        """
        Test amount extraction from natural language.
        
        Scenario: User states "Send 5000 to John".
        Expected: Extract amount entity with value 5000.0.
        
        Critical for transaction processing accuracy.
        """
        text = "Send 5000 to John"
        entities = extractor.extract(text)
        
        amount_entities = [e for e in entities if e.type == "amount"]
        assert len(amount_entities) > 0
        assert amount_entities[0].value == 5000.0
    
    def test_extract_phone(self, extractor):
        """Test phone number extraction."""
        text = "Send to 0712345678"
        entities = extractor.extract(text)
        
        phone_entities = [e for e in entities if e.type == "phone"]
        assert len(phone_entities) > 0
    
    def test_extract_amount_with_k(self, extractor):
        """Test amount extraction with 'k' suffix."""
        text = "Send 5k to John"
        amount = extractor.extract_amount(text)
        
        assert amount == 5000.0
    
    def test_extract_date_relative(self, extractor):
        """Test relative date extraction."""
        text = "Show transactions from yesterday"
        entities = extractor.extract(text)
        
        date_entities = [e for e in entities if e.type == "date"]
        assert len(date_entities) > 0


class TestMenuRouter:
    """Tests for menu router."""
    
    @pytest.fixture
    def router(self):
        return MenuRouter()
    
    @pytest.mark.asyncio
    async def test_route_to_balance_menu(self, router):
        """Test routing to balance menu."""
        result = await router.route(
            text="Check my balance",
            current_menu="main",
        )
        
        assert result["destination"] == "balance_menu"
        assert result["action"] == "navigate"
    
    @pytest.mark.asyncio
    async def test_low_confidence_stay(self, router):
        """Test staying on current menu for low confidence."""
        result = await router.route(
            text="xyz123",
            current_menu="main",
        )
        
        assert result["action"] == "stay"
        assert result["destination"] == "main"


class TestMCPContext:
    """Tests for MCP (Model Context Protocol) context management."""
    
    def test_context_creation(self):
        """
        Test creating MCP context.
        
        Security Context: Initializes user session with permission scope.
        Validates proper context initialization for AI model interactions.
        """
        context = MCPContext(
            user_id="user_123",
            account_id="acc_456",
            permissions=["read:accounts"],
        )
        
        assert context.user_id == "user_123"
        assert context.account_id == "acc_456"
        assert "read:accounts" in context.permissions
    
    def test_context_permission_check(self):
        """Test permission checking."""
        context = MCPContext(
            permissions=["read:accounts", "read:transactions"],
        )
        
        assert context.has_permission("read:accounts") is True
        assert context.has_permission("write:accounts") is False
    
    def test_context_expiration(self):
        """Test context expiration."""
        context = MCPContext(
            expires_at=datetime.utcnow() - timedelta(hours=1),
        )
        
        assert context.is_expired is True
    
    def test_context_audit_logging(self):
        """Test audit logging."""
        context = MCPContext()
        context.log_access("query", "accounts", 5)
        
        assert len(context.audit_trail) == 1
        assert context.audit_trail[0]["operation"] == "query"


class TestMCPContextManager:
    """Tests for MCP context manager."""
    
    @pytest.fixture
    def manager(self):
        return MCPContextManager()
    
    def test_create_context(self, manager):
        """Test context creation."""
        context = manager.create_context(
            user_id="user_123",
            permissions=["read:accounts"],
        )
        
        assert context.context_id is not None
        assert context.user_id == "user_123"
        assert context.context_id in manager._contexts
    
    def test_get_context(self, manager):
        """Test retrieving context."""
        created = manager.create_context(user_id="user_123")
        retrieved = manager.get_context(created.context_id)
        
        assert retrieved is not None
        assert retrieved.context_id == created.context_id
    
    def test_revoke_context(self, manager):
        """Test context revocation."""
        context = manager.create_context(user_id="user_123")
        
        result = manager.revoke_context(context.context_id)
        
        assert result is True
        assert manager.get_context(context.context_id) is None
    
    def test_get_context_by_session(self, manager):
        """Test retrieving context by session ID."""
        context = manager.create_context(
            user_id="user_123",
            session_id="sess_456",
        )
        
        retrieved = manager.get_context_by_session("sess_456")
        
        assert retrieved is not None
        assert retrieved.context_id == context.context_id


class TestPermissionHandler:
    """Tests for permission handler."""
    
    @pytest.fixture
    def handler(self):
        return PermissionHandler()
    
    def test_check_permission_granted(self, handler):
        """Test granted permission."""
        context = MCPContext(permissions=["read:accounts"])
        
        result = handler.check_permission(
            context=context,
            action="read",
            resource="accounts",
        )
        
        assert result is True
    
    def test_check_permission_denied(self, handler):
        """Test denied permission."""
        context = MCPContext(permissions=["read:accounts"])
        
        result = handler.check_permission(
            context=context,
            action="write",
            resource="accounts",
        )
        
        assert result is False
    
    def test_create_permission_set(self, handler):
        """Test permission set creation."""
        permissions = handler.create_permission_set("viewer")
        
        assert "read:accounts" in permissions
        assert "read:transactions" in permissions
    
    def test_validate_permissions(self, handler):
        """Test permission validation."""
        permissions = ["read:accounts", "invalid_permission", "admin"]
        invalid = handler.validate_permissions(permissions)
        
        # "invalid_permission" should be flagged
        assert "invalid_permission" in invalid


# Mark all async tests
pytestmark = pytest.mark.asyncio


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
