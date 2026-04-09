"""
AI-Enhanced USSD Application

Extends the base USSD Application with AI capabilities.
Provides hooks and integration points for AI features.

Author: Eng. llunzwe
"""

import logging
from typing import Any, Callable, Dict, List, Optional
from dataclasses import dataclass, field

from .app import USSDApplication, ApplicationManifest, SessionContext
from ..ai.nlu.intent_classifier import IntentClassifier
from ..ai.nlu.entity_extractor import EntityExtractor
from ..ai.nlu.menu_router import MenuRouter
from ..ai.ml.fraud.risk_scorer import RiskScorer
from ..ai.ml.personalization.menu_personalizer import MenuPersonalizer
from ..ai.ml.personalization.recommendation_engine import RecommendationEngine
from ..ai.rag.orchestrator.rag_pipeline import RAGPipeline
from ..ai.agents.core.agent_runtime import AgentRuntime
from ..ai.interface.conversational_service import ConversationalService

logger = logging.getLogger(__name__)


@dataclass
class AIHooks:
    """Hooks for AI integration."""
    on_intent_detected: Optional[Callable] = None
    on_fraud_scored: Optional[Callable] = None
    on_prediction_made: Optional[Callable] = None
    on_recommendation_generated: Optional[Callable] = None
    on_agent_action: Optional[Callable] = None
    on_menu_personalized: Optional[Callable] = None


class AIEnhancedUSSDApplication(USSDApplication):
    """
    USSD Application with built-in AI capabilities.
    
    Provides:
    - Intent classification from user input
    - Fraud detection and scoring
    - Menu personalization
    - Smart recommendations
    - RAG-based responses
    - AI agent integration
    
    Example:
        ```python
        app = AIEnhancedUSSDApplication(
            manifest=manifest,
            repository=repository,
            ai_components=ai_components,
        )
        
        # Process input with AI
        response = await app.process_with_ai(
            session=session,
            user_input="I want to send money"
        )
        ```
    """
    
    def __init__(
        self,
        manifest: ApplicationManifest,
        repository: Any,
        ai_components: Optional[Dict[str, Any]] = None,
        enable_ai: bool = True,
    ):
        """
        Initialize AI-enhanced application.
        
        Args:
            manifest: Application manifest
            repository: Data repository
            ai_components: AI component instances
            enable_ai: Whether to enable AI features
        """
        super().__init__(manifest, repository)
        
        self.enable_ai = enable_ai
        self.ai_hooks = AIHooks()
        
        # AI Components
        self._init_ai_components(ai_components or {})
        
        # Conversational service
        if self.nlu_engine and self.rag_system:
            self.conversational_service = ConversationalService(
                intent_classifier=self.nlu_engine,
                entity_extractor=self.entity_extractor,
                rag_pipeline=self.rag_system,
                menu_router=self.menu_router,
            )
        else:
            self.conversational_service = None
    
    def _init_ai_components(self, components: Dict[str, Any]) -> None:
        """Initialize AI components."""
        # NLU Components
        self.nlu_engine = components.get("nlu_engine") or IntentClassifier()
        self.entity_extractor = components.get("entity_extractor") or EntityExtractor()
        self.menu_router = components.get("menu_router") or MenuRouter(
            intent_classifier=self.nlu_engine
        )
        
        # ML Components
        self.fraud_detector = components.get("fraud_detector")
        self.menu_personalizer = components.get("menu_personalizer")
        self.recommendation_engine = components.get("recommendation_engine")
        
        # RAG System
        self.rag_system = components.get("rag_system")
        
        # Agent Runtime
        self.agent_runtime = components.get("agent_runtime")
    
    async def process_with_ai(
        self,
        session: SessionContext,
        user_input: str,
    ) -> Dict[str, Any]:
        """
        Process user input with AI enhancement.
        
        Args:
            session: Session context
            user_input: User input text
            
        Returns:
            Processing result
        """
        if not self.enable_ai:
            # Fallback to standard processing
            return await self.handle_input(session, user_input)
        
        result = {
            "original_input": user_input,
            "ai_enhanced": True,
            "menu_actions": [],
            "response": None,
            "alerts": [],
        }
        
        # Step 1: Intent Classification
        intent_result = await self.nlu_engine.classify(
            text=user_input,
            context={"session_id": session.session_id},
        )
        
        result["intent"] = intent_result.intent
        result["intent_confidence"] = intent_result.confidence
        
        # Trigger hook
        if self.ai_hooks.on_intent_detected:
            await self._call_hook(
                self.ai_hooks.on_intent_detected,
                session, intent_result
            )
        
        # Step 2: Entity Extraction
        entities = self.entity_extractor.extract(user_input)
        result["extracted_entities"] = [
            {"type": e.type, "value": e.value} for e in entities
        ]
        
        # Step 3: Fraud Check (if transaction-related)
        if self.fraud_detector and intent_result.intent in ["transfer_money", "pay_bill"]:
            risk_score = await self._check_fraud(session, user_input, intent_result)
            result["fraud_score"] = risk_score
            
            if risk_score.get("score", 0) > 80:
                result["alerts"].append({
                    "type": "fraud",
                    "severity": "high",
                    "message": "Transaction flagged for review",
                })
        
        # Step 4: Smart Routing
        routing = await self.menu_router.route_by_intent(
            intent_result=intent_result,
            current_menu=session.current_menu,
        )
        
        result["routing"] = routing
        
        # Step 5: Menu Personalization
        if self.menu_personalizer and routing.get("destination"):
            personalized = await self.menu_personalizer.personalize(
                account_id=session.account_id,
                default_menu=self._get_menu_items(routing["destination"]),
            )
            result["personalized_menu"] = [
                {"id": m.menu_id, "name": m.menu_name, "priority": m.priority}
                for m in personalized
            ]
        
        # Step 6: Get Recommendations
        if self.recommendation_engine:
            recommendations = await self.recommendation_engine.get_recommendations(
                account_id=session.account_id,
                context={"current_menu": session.current_menu},
                limit=2,
            )
            result["recommendations"] = [
                {"title": r.title, "description": r.description, "action": r.action}
                for r in recommendations
            ]
        
        # Step 7: Generate AI Response (if needed)
        if self.rag_system and intent_result.confidence < 0.7:
            # Low confidence - use RAG for help
            rag_result = await self.rag_system.run(
                query=user_input,
                account_id=session.account_id,
                style="concise",
                max_response_length=100,
            )
            result["ai_response"] = rag_result.response
        
        return result
    
    async def handle_conversational_query(
        self,
        session: SessionContext,
        query: str,
    ) -> str:
        """
        Handle conversational query with RAG.
        
        Args:
            session: Session context
            query: User query
            
        Returns:
            AI-generated response
        """
        if not self.rag_system:
            return "I'm not sure how to help with that."
        
        result = await self.rag_system.run(
            query=query,
            account_id=session.account_id,
            session_id=session.session_id,
            style="friendly",
            max_response_length=160,  # USSD limit
        )
        
        return result.response
    
    async def get_personalized_menu(
        self,
        account_id: str,
        menu_name: str,
    ) -> List[Dict[str, Any]]:
        """
        Get personalized menu ordering.
        
        Args:
            account_id: Account ID
            menu_name: Menu name
            
        Returns:
            Personalized menu items
        """
        if not self.menu_personalizer:
            # Return default menu
            return self._get_menu_items(menu_name)
        
        default_items = self._get_menu_items(menu_name)
        
        personalized = await self.menu_personalizer.personalize(
            account_id=account_id,
            default_menu=default_items,
        )
        
        return [
            {
                "id": m.menu_id,
                "name": m.menu_name,
                "priority": m.priority,
                "confidence": m.confidence,
            }
            for m in personalized
        ]
    
    async def check_transaction_risk(
        self,
        session: SessionContext,
        transaction: Dict[str, Any],
    ) -> Dict[str, Any]:
        """
        Check transaction risk before processing.
        
        Args:
            session: Session context
            transaction: Transaction data
            
        Returns:
            Risk assessment
        """
        if not self.fraud_detector:
            return {"score": 0, "allowed": True}
        
        risk = await self.fraud_detector.score_transaction(
            account_id=session.account_id,
            amount=transaction.get("amount", 0),
            transaction_type=transaction.get("type", "unknown"),
            device_fingerprint=session.device_fingerprint,
        )
        
        return {
            "score": risk.score,
            "level": risk.level,
            "allowed": risk.recommendation != "block",
            "recommendation": risk.recommendation,
            "factors": risk.factors,
        }
    
    def register_ai_hook(
        self,
        hook_name: str,
        callback: Callable,
    ) -> None:
        """
        Register an AI hook.
        
        Args:
            hook_name: Name of hook
            callback: Callback function
        """
        if hasattr(self.ai_hooks, hook_name):
            setattr(self.ai_hooks, hook_name, callback)
            logger.info(f"Registered AI hook: {hook_name}")
        else:
            raise ValueError(f"Unknown hook: {hook_name}")
    
    async def _check_fraud(
        self,
        session: SessionContext,
        user_input: str,
        intent_result: Any,
    ) -> Dict[str, Any]:
        """Check for fraud indicators."""
        # Extract amount from entities
        amount = None
        for entity in intent_result.entities:
            if entity.get("type") == "amount":
                amount = entity.get("value")
                break
        
        if amount and self.fraud_detector:
            risk = await self.fraud_detector.score_transaction(
                account_id=session.account_id,
                amount=amount,
                transaction_type=intent_result.intent,
                device_fingerprint=session.device_fingerprint,
            )
            
            # Trigger hook
            if self.ai_hooks.on_fraud_scored:
                await self._call_hook(
                    self.ai_hooks.on_fraud_scored,
                    session, risk
                )
            
            return {
                "score": risk.score,
                "level": risk.level,
                "factors": risk.factors,
            }
        
        return {"score": 0, "level": "low"}
    
    async def _call_hook(self, hook: Callable, *args) -> None:
        """Call a hook function."""
        try:
            if asyncio.iscoroutinefunction(hook):
                await hook(*args)
            else:
                hook(*args)
        except Exception as e:
            logger.error(f"Hook error: {e}")
    
    def _get_menu_items(self, menu_name: str) -> List[str]:
        """Get default menu items."""
        menus = {
            "main": ["balance", "transfer", "history", "airtime", "bills", "settings"],
            "transfer": ["to_contact", "to_bank", "to_mobile", "international"],
            "history": ["recent", "by_date", "by_type", "statements"],
        }
        return menus.get(menu_name, [])


import asyncio
