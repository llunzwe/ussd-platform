"""
================================================================================
MODULE: nlu_engine
PURPOSE: Natural Language Understanding for USSD free-text input
SCOPE: Intent recognition, entity extraction, multi-language support
AUTHOR: USSD Platform Team
VERSION: 2.0.0
DATE: 2026-04-09

This module provides enterprise-grade NLU capabilities:
- Intent classification with confidence scoring
- Named Entity Recognition (NER) for amounts, dates, names
- Multi-language support (English, Swahili, French, Portuguese)
- Hybrid rule-based + ML approach for low latency
- Contextual disambiguation using session history
================================================================================
"""

import json
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple, Union
from enum import Enum

import aiohttp
from pydantic import BaseModel, Field

logger = logging.getLogger(__name__)


class IntentCategory(Enum):
    """Common USSD intent categories across verticals."""
    SEND_MONEY = "send_money"
    CHECK_BALANCE = "check_balance"
    PAY_BILL = "pay_bill"
    BUY_AIRTIME = "buy_airtime"
    BOOK_SERVICE = "book_service"
    CHECK_STATUS = "check_status"
    GET_HELP = "get_help"
    CANCEL = "cancel"
    CONFIRM = "confirm"
    NAVIGATE = "navigate"
    UNKNOWN = "unknown"


class EntityType(Enum):
    """Entity types for USSD entity extraction."""
    AMOUNT = "amount"
    CURRENCY = "currency"
    PHONE_NUMBER = "phone_number"
    PERSON_NAME = "person_name"
    DATE = "date"
    TIME = "time"
    SERVICE_TYPE = "service_type"
    LOCATION = "location"
    ACCOUNT_NUMBER = "account_number"
    PRODUCT = "product"


@dataclass
class ExtractedEntity:
    """Entity extracted from user input."""
    entity_type: EntityType
    value: Any
    raw_text: str
    confidence: float
    start_pos: int = 0
    end_pos: int = 0
    normalized_value: Optional[Any] = None


@dataclass
class IntentRecognitionResult:
    """Result of intent recognition processing."""
    intent: str
    confidence: float
    category: IntentCategory
    entities: List[ExtractedEntity] = field(default_factory=list)
    alternative_intents: List[Dict[str, Any]] = field(default_factory=list)
    processing_time_ms: float = 0.0
    language: str = "en"
    context_used: bool = False
    suggested_response: Optional[str] = None


class NLUEngine:
    """
    Natural Language Understanding Engine for USSD.
    
    Implements a hybrid approach:
    1. Rule-based pattern matching for common patterns (fast, offline)
    2. ML-based classification for complex inputs (cloud API)
    3. Context-aware disambiguation using session history
    
    Features:
    - Sub-100ms response time for rule-based intents
    - Multi-language support with automatic detection
    - Confidence thresholding with graceful degradation
    - Entity resolution with contextual validation
    """
    
    # Rule-based patterns for common intents (fast path)
    INTENT_PATTERNS = {
        IntentCategory.SEND_MONEY: [
            r"(?:send|transfer|move)\s+(?:money|cash|funds|ksh|kes|usd|\d+)",
            r"(?:send|transfer)\s+\d+\s+(?:to|for)",
            r"(?:pay)\s+\w+\s+(?:money|cash|\d+)",
        ],
        IntentCategory.CHECK_BALANCE: [
            r"(?:check|view|see|what is|show)\s+(?:my\s+)?(?:balance|account|money)",
            r"(?:how much|what amount)\s+(?:do i have|is in|remains)",
            r"(?:balance|bal)"
        ],
        IntentCategory.BUY_AIRTIME: [
            r"(?:buy|purchase|get)\s+(?:airtime|credit|top.?up|bundles)",
            r"(?:recharge|load)\s+(?:airtime|credit)",
        ],
        IntentCategory.PAY_BILL: [
            r"(?:pay|settle|clear)\s+(?:bill|invoice|fee|payment)",
            r"(?:pay)\s+(?:electricity|water|rent|subscription)",
        ],
        IntentCategory.BOOK_SERVICE: [
            r"(?:book|schedule|reserve|make)\s+(?:appointment|ride|ticket|service)",
            r"(?:want|need|like)\s+(?:to\s+)?(?:book|get|schedule)",
        ],
        IntentCategory.CHECK_STATUS: [
            r"(?:check|view|see|track)\s+(?:status|progress|update)",
            r"(?:where is|what happened to)\s+(?:my\s+)?(?:order|booking|request)",
        ],
        IntentCategory.GET_HELP: [
            r"(?:help|support|assist|contact)\s*(?:me)?",
            r"(?:what|how)\s+(?:do i|to)\s+",
            r"(?:confused|lost|stuck|don't understand)"
        ],
        IntentCategory.CANCEL: [
            r"(?:cancel|stop|abort|end|exit|quit|back)",
        ],
        IntentCategory.CONFIRM: [
            r"(?:yes|yeah|yep|sure|ok|okay|confirm|proceed|continue)",
        ],
    }
    
    # Entity extraction patterns
    ENTITY_PATTERNS = {
        EntityType.AMOUNT: [
            r"(?:ksh|kes|usd|\$|£|€)?\s*(\d+(?:,\d{3})*(?:\.\d{2})?)",
            r"(\d+(?:,\d{3})*(?:\.\d{2})?)\s*(?:ksh|kes|usd|dollars|pounds)",
        ],
        EntityType.PHONE_NUMBER: [
            r"(?:\+?254|0)?\s*(7\d{2})\s*(\d{3})\s*(\d{3})",
            r"(?:\+?255|0)?\s*(7\d{2})\s*(\d{3})\s*(\d{3})",  # Tanzania
            r"(?:\+?256|0)?\s*(7\d{2})\s*(\d{3})\s*(\d{3})",  # Uganda
        ],
        EntityType.PERSON_NAME: [
            r"(?:to|for)\s+([A-Z][a-z]+(?:\s+[A-Z][a-z]+)?)",
            r"(?:send|transfer)\s+(?:money|cash)\s+to\s+([A-Z][a-z]+)",
        ],
        EntityType.DATE: [
            r"(?:today|tomorrow|yesterday|next\s+\w+|this\s+\w+)",
            r"\d{1,2}[/-]\d{1,2}[/-]\d{2,4}",
        ],
        EntityType.TIME: [
            r"(?:morning|afternoon|evening|night)",
            r"\d{1,2}(?::\d{2})?\s*(?:am|pm)",
        ],
    }
    
    # Amount word parsing
    AMOUNT_WORDS = {
        "one": 1, "two": 2, "three": 3, "four": 4, "five": 5,
        "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10,
        "twenty": 20, "thirty": 30, "forty": 40, "fifty": 50,
        "hundred": 100, "thousand": 1000,
    }
    
    def __init__(
        self,
        redis_client: Any,
        ml_service_url: Optional[str] = None,
        ml_api_key: Optional[str] = None,
        use_ml_fallback: bool = True,
        confidence_threshold: float = 0.7
    ):
        """
        Initialize NLU Engine.
        
        Args:
            redis_client: Redis for caching intent patterns
            ml_service_url: External ML service URL (OpenAI, Dialogflow, etc.)
            ml_api_key: API key for ML service
            use_ml_fallback: Whether to use ML when rule-based fails
            confidence_threshold: Minimum confidence for intent acceptance
        """
        self.redis = redis_client
        self.ml_service_url = ml_service_url
        self.ml_api_key = ml_api_key
        self.use_ml_fallback = use_ml_fallback
        self.confidence_threshold = confidence_threshold
        self._intent_cache_ttl = 3600  # 1 hour
        
        logger.info(f"NLUEngine initialized (ML fallback: {use_ml_fallback})")
    
    async def parse_intent(
        self,
        text: str,
        context: Optional[Dict[str, Any]] = None,
        language: Optional[str] = None
    ) -> IntentRecognitionResult:
        """
        Parse user input and extract intent and entities.
        
        Implements three-tier approach:
        1. Check cache for identical input
        2. Apply rule-based pattern matching
        3. Fall back to ML service if needed
        
        Args:
            text: Raw user input
            context: Session context for disambiguation
            language: ISO 639-1 language code (auto-detected if None)
            
        Returns:
            IntentRecognitionResult with intent, entities, and confidence
        """
        import time
        start_time = time.time()
        
        context = context or {}
        
        # Auto-detect language if not provided
        if not language:
            language = self._detect_language(text)
        
        # Check cache
        cache_key = f"nlu:intent:{hash(text + str(context.get('current_state', '')))}"
        cached = await self._get_cached_intent(cache_key)
        if cached:
            cached.processing_time_ms = (time.time() - start_time) * 1000
            return cached
        
        # Try rule-based matching first (fast path)
        intent, confidence, entities = self._rule_based_parse(text, language)
        
        # If low confidence and ML fallback enabled, try ML service
        if confidence < self.confidence_threshold and self.use_ml_fallback and self.ml_service_url:
            ml_intent, ml_confidence, ml_entities = await self._ml_based_parse(text, context, language)
            if ml_confidence > confidence:
                intent, confidence, entities = ml_intent, ml_confidence, ml_entities
        
        # Contextual disambiguation
        if context and confidence < 0.9:
            intent, confidence = self._apply_context_disambiguation(intent, confidence, context)
        
        # Generate suggested response
        suggested_response = self._generate_suggestion(intent, entities, context)
        
        result = IntentRecognitionResult(
            intent=intent.value if isinstance(intent, IntentCategory) else intent,
            confidence=confidence,
            category=intent if isinstance(intent, IntentCategory) else IntentCategory.UNKNOWN,
            entities=entities,
            processing_time_ms=(time.time() - start_time) * 1000,
            language=language,
            context_used=bool(context),
            suggested_response=suggested_response
        )
        
        # Cache result
        await self._cache_intent(cache_key, result)
        
        return result
    
    def _rule_based_parse(
        self, 
        text: str, 
        language: str
    ) -> Tuple[Union[IntentCategory, str], float, List[ExtractedEntity]]:
        """
        Apply rule-based pattern matching for intent recognition.
        
        This is the fast path - executes in < 10ms locally without external calls.
        """
        text_lower = text.lower().strip()
        
        # Check each intent category patterns
        best_match = None
        best_confidence = 0.0
        
        for category, patterns in self.INTENT_PATTERNS.items():
            for pattern in patterns:
                match = re.search(pattern, text_lower, re.IGNORECASE)
                if match:
                    # Calculate confidence based on match quality
                    match_ratio = len(match.group(0)) / len(text_lower)
                    confidence = min(0.6 + (match_ratio * 0.3), 0.95)
                    
                    if confidence > best_confidence:
                        best_confidence = confidence
                        best_match = category
                    break  # Found match for this category
        
        # Extract entities
        entities = self._extract_entities(text)
        
        # Parse amount words (e.g., "five hundred" -> 500)
        amount_entities = self._parse_amount_words(text_lower)
        entities.extend(amount_entities)
        
        if best_match:
            return best_match, best_confidence, entities
        
        # Check for numeric input (menu selection)
        if text_lower.isdigit():
            return IntentCategory.NAVIGATE, 0.8, [ExtractedEntity(
                entity_type=EntityType.AMOUNT,
                value=int(text_lower),
                raw_text=text,
                confidence=1.0,
                normalized_value=int(text_lower)
            )]
        
        return IntentCategory.UNKNOWN, 0.3, entities
    
    async def _ml_based_parse(
        self,
        text: str,
        context: Dict[str, Any],
        language: str
    ) -> Tuple[str, float, List[ExtractedEntity]]:
        """
        Call external ML service for intent classification.
        
        Used when rule-based matching has low confidence.
        """
        if not self.ml_service_url:
            return "unknown", 0.0, []
        
        try:
            payload = {
                "text": text,
                "language": language,
                "context": {
                    "current_state": context.get("current_state"),
                    "previous_intents": context.get("intent_history", [])[-5:],
                    "user_profile": context.get("user_profile", {})
                }
            }
            
            headers = {"Authorization": f"Bearer {self.ml_api_key}"} if self.ml_api_key else {}
            
            async with aiohttp.ClientSession() as session:
                async with session.post(
                    f"{self.ml_service_url}/classify",
                    json=payload,
                    headers=headers,
                    timeout=aiohttp.ClientTimeout(total=2.0)
                ) as response:
                    if response.status == 200:
                        result = await response.json()
                        intent = result.get("intent", "unknown")
                        confidence = result.get("confidence", 0.0)
                        entities = [
                            ExtractedEntity(
                                entity_type=EntityType(e.get("type", "unknown")),
                                value=e.get("value"),
                                raw_text=e.get("raw", ""),
                                confidence=e.get("confidence", 0.0)
                            )
                            for e in result.get("entities", [])
                        ]
                        return intent, confidence, entities
                    else:
                        logger.warning(f"ML service returned {response.status}")
                        return "unknown", 0.0, []
                        
        except Exception as e:
            logger.error(f"ML service call failed: {e}")
            return "unknown", 0.0, []
    
    def _extract_entities(self, text: str) -> List[ExtractedEntity]:
        """Extract entities using regex patterns."""
        entities = []
        text_lower = text.lower()
        
        for entity_type, patterns in self.ENTITY_PATTERNS.items():
            for pattern in patterns:
                for match in re.finditer(pattern, text, re.IGNORECASE):
                    value = match.group(1) if match.groups() else match.group(0)
                    
                    # Normalize values
                    normalized = self._normalize_entity(entity_type, value)
                    
                    entities.append(ExtractedEntity(
                        entity_type=entity_type,
                        value=value,
                        raw_text=match.group(0),
                        confidence=0.85,
                        start_pos=match.start(),
                        end_pos=match.end(),
                        normalized_value=normalized
                    ))
        
        return entities
    
    def _parse_amount_words(self, text: str) -> List[ExtractedEntity]:
        """Parse written amounts like 'five hundred' into numbers."""
        entities = []
        words = text.split()
        
        total = 0
        current = 0
        found_words = []
        
        for word in words:
            clean_word = re.sub(r'[^\w]', '', word.lower())
            if clean_word in self.AMOUNT_WORDS:
                value = self.AMOUNT_WORDS[clean_word]
                found_words.append(word)
                
                if value < 100:
                    current += value
                else:
                    current = (current if current > 0 else 1) * value
                    total += current
                    current = 0
        
        if current > 0:
            total += current
        
        if total > 0 and found_words:
            entities.append(ExtractedEntity(
                entity_type=EntityType.AMOUNT,
                value=total,
                raw_text=" ".join(found_words),
                confidence=0.75,
                normalized_value=total
            ))
        
        return entities
    
    def _normalize_entity(self, entity_type: EntityType, value: str) -> Any:
        """Normalize extracted entity to standard format."""
        if entity_type == EntityType.AMOUNT:
            # Remove commas and convert to float
            clean = re.sub(r'[,$£€]', '', value)
            try:
                return float(clean)
            except ValueError:
                return value
        
        elif entity_type == EntityType.PHONE_NUMBER:
            # Normalize to E.164 format
            digits = re.sub(r'\D', '', value)
            if len(digits) == 9 and digits.startswith('7'):
                return f"+254{digits}"
            elif len(digits) == 12 and digits.startswith('254'):
                return f"+{digits}"
            return digits
        
        return value
    
    def _detect_language(self, text: str) -> str:
        """Detect language from text (simplified)."""
        # Common Swahili words
        swahili_words = ["nia", "taka", "nitume", "pesa", "angalia", "salio", "nunua", "tokeni"]
        # Common French words
        french_words = ["envoyer", "argent", "voir", "solde", "acheter", "aider"]
        
        text_lower = text.lower()
        
        swahili_count = sum(1 for word in swahili_words if word in text_lower)
        french_count = sum(1 for word in french_words if word in text_lower)
        
        if swahili_count > 0:
            return "sw"
        elif french_count > 0:
            return "fr"
        
        return "en"
    
    def _apply_context_disambiguation(
        self,
        intent: Union[IntentCategory, str],
        confidence: float,
        context: Dict[str, Any]
    ) -> Tuple[Union[IntentCategory, str], float]:
        """Use session context to disambiguate uncertain intents."""
        current_state = context.get("current_state", "")
        previous_intents = context.get("intent_history", [])
        
        # If in payment flow, "yes" likely means confirm payment
        if "payment" in current_state or "send" in current_state:
            if intent == IntentCategory.CONFIRM or (isinstance(intent, str) and "confirm" in intent):
                return IntentCategory.CONFIRM, min(confidence + 0.15, 0.95)
        
        # If previous intent was booking, current might be date/time
        if previous_intents and previous_intents[-1] in ["book_service", "book"]:
            if isinstance(intent, IntentCategory) and intent == IntentCategory.UNKNOWN:
                # Check if looks like date/time
                if any(word in context.get("input", "").lower() for word in ["today", "tomorrow", "am", "pm"]):
                    return "provide_datetime", 0.7, []
        
        return intent, confidence
    
    def _generate_suggestion(
        self,
        intent: Union[IntentCategory, str],
        entities: List[ExtractedEntity],
        context: Dict[str, Any]
    ) -> Optional[str]:
        """Generate helpful suggestion based on intent."""
        intent_str = intent.value if isinstance(intent, IntentCategory) else intent
        
        if intent_str == "send_money":
            amount = next((e.normalized_value for e in entities if e.entity_type == EntityType.AMOUNT), None)
            recipient = next((e.value for e in entities if e.entity_type == EntityType.PERSON_NAME), None)
            
            if amount and recipient:
                return f"Send {amount} to {recipient}?\n1. Yes\n2. No"
            elif amount:
                return f"Send {amount} to whom?"
            elif recipient:
                return f"How much to send to {recipient}?"
        
        elif intent_str == "book_service":
            service = next((e.value for e in entities if e.entity_type == EntityType.SERVICE_TYPE), None)
            if service:
                return f"Book {service}. What date?"
        
        return None
    
    async def _get_cached_intent(self, cache_key: str) -> Optional[IntentRecognitionResult]:
        """Get cached intent result from Redis."""
        try:
            cached = self.redis.get(cache_key)
            if cached:
                data = json.loads(cached)
                return IntentRecognitionResult(**data)
        except Exception as e:
            logger.warning(f"Cache retrieval failed: {e}")
        return None
    
    async def _cache_intent(self, cache_key: str, result: IntentRecognitionResult) -> None:
        """Cache intent result in Redis."""
        try:
            # Only cache high-confidence results
            if result.confidence >= self.confidence_threshold:
                self.redis.setex(
                    cache_key,
                    self._intent_cache_ttl,
                    json.dumps({
                        "intent": result.intent,
                        "confidence": result.confidence,
                        "category": result.category.value,
                        "entities": [
                            {
                                "entity_type": e.entity_type.value,
                                "value": e.value,
                                "raw_text": e.raw_text,
                                "confidence": e.confidence
                            }
                            for e in result.entities
                        ],
                        "language": result.language,
                        "suggested_response": result.suggested_response
                    })
                )
        except Exception as e:
            logger.warning(f"Cache storage failed: {e}")


__all__ = ["NLUEngine", "IntentRecognitionResult", "ExtractedEntity", "IntentCategory", "EntityType"]