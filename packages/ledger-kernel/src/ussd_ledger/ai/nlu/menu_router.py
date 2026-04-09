"""
Menu Router

Routes user input to appropriate menu based on intent.
Supports AI-powered and rule-based routing.

Author: Eng. llunzwe
"""

from typing import Any, Dict, List, Optional

from .intent_classifier import IntentClassifier, IntentClassificationResult


class MenuRouter:
    """
    Routes user intent to appropriate menu.
    
    Maps intents to menu destinations with confidence thresholds.
    
    Example:
        ```python
        router = MenuRouter()
        router.register_mapping("check_balance", "balance_menu")
        router.register_mapping("transfer_money", "transfer_menu")
        
        destination = await router.route(
            intent_result=intent_result,
            current_menu="main"
        )
        ```
    """
    
    # Intent to menu mappings
    DEFAULT_MAPPINGS = {
        "check_balance": "balance_menu",
        "transfer_money": "transfer_menu",
        "transaction_history": "history_menu",
        "buy_airtime": "airtime_menu",
        "pay_bill": "bill_payment_menu",
        "change_pin": "pin_menu",
        "help": "help_menu",
    }
    
    def __init__(
        self,
        intent_classifier: Optional[IntentClassifier] = None,
        confidence_threshold: float = 0.75,
    ):
        """
        Initialize menu router.
        
        Args:
            intent_classifier: Intent classifier
            confidence_threshold: Minimum confidence for routing
        """
        self.intent_classifier = intent_classifier or IntentClassifier()
        self.confidence_threshold = confidence_threshold
        self.mappings = self.DEFAULT_MAPPINGS.copy()
    
    def register_mapping(self, intent: str, menu: str) -> None:
        """Register intent-to-menu mapping."""
        self.mappings[intent] = menu
    
    async def route(
        self,
        text: str,
        current_menu: str = "main",
        context: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Route user input to menu.
        
        Args:
            text: User input
            current_menu: Current menu
            context: Optional context
            
        Returns:
            Routing result with destination and confidence
        """
        # Classify intent
        intent_result = await self.intent_classifier.classify(text, context)
        
        # Check confidence
        if intent_result.confidence < self.confidence_threshold:
            return {
                "destination": current_menu,
                "action": "stay",
                "confidence": intent_result.confidence,
                "reason": "low_confidence",
            }
        
        # Get menu mapping
        destination = self.mappings.get(intent_result.intent)
        
        if destination:
            return {
                "destination": destination,
                "action": "navigate",
                "intent": intent_result.intent,
                "confidence": intent_result.confidence,
                "entities": intent_result.entities,
            }
        
        # No mapping found
        return {
            "destination": current_menu,
            "action": "stay",
            "confidence": intent_result.confidence,
            "reason": "no_mapping",
        }
    
    async def route_by_intent(
        self,
        intent_result: IntentClassificationResult,
        current_menu: str = "main",
    ) -> Dict[str, Any]:
        """Route by pre-classified intent."""
        if intent_result.confidence < self.confidence_threshold:
            return {
                "destination": current_menu,
                "action": "stay",
                "confidence": intent_result.confidence,
            }
        
        destination = self.mappings.get(intent_result.intent)
        
        if destination:
            return {
                "destination": destination,
                "action": "navigate",
                "intent": intent_result.intent,
                "confidence": intent_result.confidence,
                "entities": intent_result.entities,
            }
        
        return {
            "destination": current_menu,
            "action": "stay",
            "confidence": intent_result.confidence,
        }
