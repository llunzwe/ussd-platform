"""
Conversational Service

High-level service for conversational AI interactions.
Combines NLU, RAG, and response generation.

Author: Eng. llunzwe
"""

from typing import Any, Dict, List, Optional

from ..nlu.intent_classifier import IntentClassifier
from ..nlu.entity_extractor import EntityExtractor
from ..nlu.menu_router import MenuRouter
from ..rag.orchestrator.rag_pipeline import RAGPipeline


class ConversationalService:
    """
    High-level conversational AI service.
    
    Orchestrates NLU, RAG, and routing for natural
    language interactions in USSD.
    
    Example:
        ```python
        service = ConversationalService(
            intent_classifier=intent_classifier,
            rag_pipeline=rag_pipeline,
            menu_router=menu_router,
        )
        
        response = await service.process_input(
            text="How much did I spend last week?",
            account_id="acc_123",
            session_context={...}
        )
        ```
    """
    
    def __init__(
        self,
        intent_classifier: IntentClassifier,
        entity_extractor: EntityExtractor,
        rag_pipeline: RAGPipeline,
        menu_router: MenuRouter,
    ):
        """Initialize conversational service."""
        self.intent_classifier = intent_classifier
        self.entity_extractor = entity_extractor
        self.rag_pipeline = rag_pipeline
        self.menu_router = menu_router
    
    async def process_input(
        self,
        text: str,
        account_id: Optional[str] = None,
        session_context: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Process natural language input.
        
        Args:
            text: User input
            account_id: Optional account ID
            session_context: Session context
            
        Returns:
            Processing result with response and routing
        """
        # Classify intent
        intent_result = await self.intent_classifier.classify(
            text=text,
            context=session_context,
        )
        
        # Extract entities
        entities = self.entity_extractor.extract(text)
        
        # Route to appropriate menu
        routing = await self.menu_router.route_by_intent(
            intent_result=intent_result,
            current_menu=session_context.get("current_menu", "main") if session_context else "main",
        )
        
        # Generate response via RAG
        rag_result = await self.rag_pipeline.run(
            query=text,
            account_id=account_id,
            style="friendly",
        )
        
        return {
            "intent": intent_result.intent,
            "intent_confidence": intent_result.confidence,
            "entities": [
                {"type": e.type, "value": e.value}
                for e in entities
            ],
            "routing": routing,
            "response": rag_result.response,
            "sources": rag_result.sources,
            "confidence": rag_result.confidence,
        }
    
    async def process_with_menu_selection(
        self,
        text: str,
        available_menus: List[str],
        account_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Process input with menu selection.
        
        Args:
            text: User input
            available_menus: List of available menus
            account_id: Account ID
            
        Returns:
            Result with selected menu
        """
        result = await self.process_input(text, account_id)
        
        # Check if routed menu is available
        routed_menu = result["routing"].get("destination")
        if routed_menu and routed_menu not in available_menus:
            result["routing"]["destination"] = "main"
            result["routing"]["action"] = "stay"
        
        return result
