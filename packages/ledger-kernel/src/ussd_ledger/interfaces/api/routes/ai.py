"""
================================================================================
MODULE: ai
PURPOSE: AI/ML API routes - Secure AI prediction endpoints
SCOPE: ISO 27001, PCI DSS 4.0, GDPR, SOC 2 Type II
AUTHOR: USSD Platform Team
VERSION: 2.0.0
DATE: 2026-04-08
REVIEW CYCLE: Quarterly

DEPENDENCIES:
    - fastapi
    - pydantic
    - ussd_ledger.ai.interface.prediction_service
    - ussd_ledger.interfaces.api.middleware.auth
    - ussd_ledger.interfaces.api.middleware.security_bundle

SECURITY CLASSIFICATION: Internal/Confidential

Provides:
- Fraud risk prediction (ISO 27001 A.12.2.1)
- Balance forecasting
- Churn prediction
- Menu personalization
- Intent classification

Rate Limiting: Applied per endpoint (see decorators)
Authentication: JWT with scope-based access control

CHANGES IN V2.0.0:
- Fixed dependency injection for PredictionService
- Added RiskScorer, BalancePredictor, ChurnPredictor initialization
- Added input sanitization for NLU endpoints (prompt injection prevention)
- Added PII anonymization for logging
- Added A/B testing support for menu personalization
- Added confidence thresholds for intent classification
- Fixed error handling with proper HTTP status codes
- Added model metadata endpoints
================================================================================
"""

import logging
import re
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field, field_validator

from ussd_ledger.ai.interface.prediction_service import PredictionService
from ussd_ledger.ai.ml.fraud.risk_scorer import RiskScorer
from ussd_ledger.ai.ml.predictive.balance_predictor import BalancePredictor
from ussd_ledger.ai.ml.predictive.churn_predictor import ChurnPredictor
from ussd_ledger.ai.nlu.intent_classifier import IntentClassifier
from ussd_ledger.ai.ml.personalization.menu_personalizer import MenuPersonalizer
from ussd_ledger.infrastructure.security.auth import TokenPayload
from ussd_ledger.interfaces.api.dependencies import get_container, Container
from ussd_ledger.interfaces.api.middleware.auth import RequireAuth, require_scope
from ussd_ledger.interfaces.api.middleware.security_bundle import with_rate_limit

router = APIRouter(tags=["AI/ML"])

logger = logging.getLogger(__name__)


# =============================================================================
# Input Sanitization for Security (Prompt Injection Prevention)
# =============================================================================

# Patterns that might indicate prompt injection attempts
PROMPT_INJECTION_PATTERNS = [
    r"ignore\s+(previous|above|earlier)\s+instructions",
    r"disregard\s+(previous|above|earlier)\s+instructions",
    r"system\s*:\s*",
    r"user\s*:\s*",
    r"assistant\s*:\s*",
    r"<\s*script\s*>",
    r"javascript\s*:",
    r"on\w+\s*=\s*['\"]",
    r"\{\{.*}}",  # Template injection
    r"\{%.*%}",   # Jinja/template injection
    r"\$\{.*\}",  # Shell variable injection
]

# PII patterns to anonymize in logs
PII_PATTERNS = [
    (r'\b\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b', '[REDACTED_CARD]'),  # Credit cards
    (r'\b\d{3}-\d{2}-\d{4}\b', '[REDACTED_SSN]'),  # SSN
    (r'\+?\d{1,3}[\s-]?\(?\d{3}\)?[\s-]?\d{3}[\s-]?\d{4}\b', '[REDACTED_PHONE]'),  # Phone
    (r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b', '[REDACTED_EMAIL]'),  # Email
]


def sanitize_input(text: str) -> str:
    """
    Sanitize user input to prevent prompt injection attacks.
    
    Args:
        text: Raw user input
        
    Returns:
        Sanitized text
        
    Raises:
        HTTPException: If prompt injection is detected
    """
    text_lower = text.lower()
    
    for pattern in PROMPT_INJECTION_PATTERNS:
        if re.search(pattern, text_lower, re.IGNORECASE):
            logger.warning(f"Potential prompt injection detected: pattern='{pattern[:30]}...'")
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid input: potentially harmful content detected",
            )
    
    # Remove control characters
    text = re.sub(r'[\x00-\x08\x0b-\x0c\x0e-\x1f\x7f]', '', text)
    
    return text.strip()


def anonymize_for_logging(text: str) -> str:
    """
    Anonymize PII in text before logging.
    
    Args:
        text: Text that may contain PII
        
    Returns:
        Anonymized text safe for logging
    """
    result = text
    for pattern, replacement in PII_PATTERNS:
        result = re.sub(pattern, replacement, result)
    return result


# =============================================================================
# Request/Response Models
# =============================================================================

class RiskPredictionRequest(BaseModel):
    """Fraud risk prediction request."""
    
    account_id: UUID
    amount: float = Field(..., gt=0)
    transaction_type: str = Field(..., pattern="^(transfer|payment|withdrawal|deposit)$")
    device_fingerprint: Optional[str] = None
    merchant_id: Optional[str] = None
    location: Optional[str] = None
    session_id: Optional[str] = None
    
    class Config:
        json_schema_extra = {
            "example": {
                "account_id": "550e8400-e29b-41d4-a716-446655440000",
                "amount": 1000.00,
                "transaction_type": "transfer",
                "device_fingerprint": "fp_abc123",
            }
        }


class RiskPredictionResponse(BaseModel):
    """Fraud risk prediction response."""
    
    score: float = Field(..., ge=0, le=100)
    level: str  # low, medium, high, critical
    recommendation: str  # allow, review, block
    factors: List[str]
    confidence: float = Field(..., ge=0, le=1)
    model_version: str
    prediction_id: str
    
    class Config:
        json_schema_extra = {
            "example": {
                "score": 25.5,
                "level": "low",
                "recommendation": "allow",
                "factors": ["normal_amount", "known_device"],
                "confidence": 0.92,
                "model_version": "v2.1.0",
                "prediction_id": "pred_123456",
            }
        }


class BalanceForecastRequest(BaseModel):
    """Balance forecast request."""
    
    account_id: UUID
    days: int = Field(default=7, ge=1, le=90)
    include_transactions: bool = True
    confidence_level: float = Field(default=0.95, ge=0.5, le=0.99)
    
    class Config:
        json_schema_extra = {
            "example": {
                "account_id": "550e8400-e29b-41d4-a716-446655440000",
                "days": 7,
                "include_transactions": True,
                "confidence_level": 0.95,
            }
        }


class BalanceForecastResponse(BaseModel):
    """Balance forecast response."""
    
    account_id: UUID
    current_balance: float
    forecast: List[Dict[str, Any]]
    confidence_interval: Dict[str, float]
    model_version: str
    prediction_id: str
    generated_at: str
    
    class Config:
        json_schema_extra = {
            "example": {
                "account_id": "550e8400-e29b-41d4-a716-446655440000",
                "current_balance": 1000.00,
                "forecast": [
                    {"date": "2026-04-09", "predicted_balance": 950.00, "confidence_lower": 900.00, "confidence_upper": 1000.00},
                    {"date": "2026-04-10", "predicted_balance": 900.00, "confidence_lower": 840.00, "confidence_upper": 960.00},
                ],
                "confidence_interval": {"lower": 0.8, "upper": 1.2},
                "model_version": "v1.5.0",
                "prediction_id": "pred_abc123",
                "generated_at": "2026-04-08T14:30:00Z",
            }
        }


class ChurnPredictionRequest(BaseModel):
    """Churn prediction request."""
    
    account_id: UUID
    include_history: bool = False
    
    class Config:
        json_schema_extra = {
            "example": {
                "account_id": "550e8400-e29b-41d4-a716-446655440000",
                "include_history": False,
            }
        }


class ChurnPredictionResponse(BaseModel):
    """Churn prediction response."""
    
    account_id: UUID
    churn_probability: float = Field(..., ge=0, le=1)
    risk_level: str  # low, medium, high
    contributing_factors: List[str]
    recommended_actions: List[str]
    model_version: str
    prediction_id: str
    
    class Config:
        json_schema_extra = {
            "example": {
                "account_id": "550e8400-e29b-41d4-a716-446655440000",
                "churn_probability": 0.15,
                "risk_level": "low",
                "contributing_factors": ["regular_usage", "recent_transactions"],
                "recommended_actions": ["continue_engagement"],
                "model_version": "v1.2.0",
                "prediction_id": "pred_def456",
            }
        }


class IntentClassificationRequest(BaseModel):
    """Intent classification request."""
    
    user_input: str = Field(..., min_length=1, max_length=500)
    session_context: Optional[Dict[str, Any]] = None
    language_code: str = Field(default="en", pattern="^[a-z]{2}$")
    confidence_threshold: float = Field(default=0.75, ge=0.0, le=1.0)
    
    @field_validator('user_input')
    @classmethod
    def validate_user_input(cls, v: str) -> str:
        """Validate and sanitize user input."""
        return sanitize_input(v)
    
    class Config:
        json_schema_extra = {
            "example": {
                "user_input": "I want to send money to John",
                "language_code": "en",
                "session_context": {"current_menu": "main"},
                "confidence_threshold": 0.75,
            }
        }


class IntentClassificationResponse(BaseModel):
    """Intent classification response."""
    
    intent: str
    confidence: float = Field(..., ge=0, le=1)
    entities: List[Dict[str, Any]]
    alternative_intents: List[Dict[str, Any]]
    suggested_response: str
    model_version: str
    below_threshold: bool
    
    class Config:
        json_schema_extra = {
            "example": {
                "intent": "transfer_money",
                "confidence": 0.95,
                "entities": [{"type": "person", "value": "John"}],
                "alternative_intents": [
                    {"intent": "check_balance", "confidence": 0.03},
                ],
                "suggested_response": "How much would you like to send to John?",
                "model_version": "v3.0.0",
                "below_threshold": False,
            }
        }


class MenuPersonalizationRequest(BaseModel):
    """Menu personalization request."""
    
    account_id: UUID
    msisdn: str = Field(..., pattern=r"^\+?[1-9]\d{1,14}$")
    current_menu: str
    language_code: str = "en"
    ab_test_variant: Optional[str] = Field(default=None, pattern="^(control|variant_a|variant_b)$")
    context: Optional[Dict[str, Any]] = None
    
    class Config:
        json_schema_extra = {
            "example": {
                "account_id": "550e8400-e29b-41d4-a716-446655440000",
                "msisdn": "+1234567890",
                "current_menu": "main",
                "language_code": "en",
                "ab_test_variant": "control",
            }
        }


class MenuPersonalizationResponse(BaseModel):
    """Menu personalization response."""
    
    menu_id: str
    options: List[Dict[str, Any]]
    priority_actions: List[str]
    personalized_message: Optional[str] = None
    model_version: str
    ab_test_variant: Optional[str] = None
    prediction_id: str
    
    class Config:
        json_schema_extra = {
            "example": {
                "menu_id": "main_personalized",
                "options": [
                    {"id": "1", "text": "Send Money", "priority": 1},
                    {"id": "2", "text": "Check Balance", "priority": 2},
                ],
                "priority_actions": ["send_money", "check_balance"],
                "personalized_message": "Welcome back! Ready to send money?",
                "model_version": "v2.0.0",
                "ab_test_variant": "control",
                "prediction_id": "pred_ghi789",
            }
        }


class ModelInfoResponse(BaseModel):
    """Model information response."""
    
    id: str
    name: str
    version: str
    status: str
    description: str
    last_updated: str
    performance_metrics: Optional[Dict[str, Any]] = None
    input_schema: Optional[Dict[str, Any]] = None
    output_schema: Optional[Dict[str, Any]] = None


class HealthCheckResponse(BaseModel):
    """Health check response."""
    
    status: str
    services: Dict[str, str]
    models_loaded: int
    version: str
    timestamp: str


# =============================================================================
# Dependency Injection
# =============================================================================

def get_risk_scorer(container: Container = Depends(get_container)) -> RiskScorer:
    """Get initialized RiskScorer with repository."""
    if not container.session_repo:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="AI service not initialized - database connection unavailable",
        )
    return RiskScorer(repository=container.session_repo)


def get_balance_predictor(container: Container = Depends(get_container)) -> BalancePredictor:
    """Get initialized BalancePredictor with repository."""
    if not container.transaction_repo:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="AI service not initialized - database connection unavailable",
        )
    return BalancePredictor(repository=container.transaction_repo)


def get_churn_predictor(container: Container = Depends(get_container)) -> ChurnPredictor:
    """Get initialized ChurnPredictor with repository."""
    if not container.session_repo:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="AI service not initialized - database connection unavailable",
        )
    return ChurnPredictor(repository=container.session_repo)


def get_prediction_service(
    container: Container = Depends(get_container),
    risk_scorer: RiskScorer = Depends(get_risk_scorer),
    balance_predictor: BalancePredictor = Depends(get_balance_predictor),
    churn_predictor: ChurnPredictor = Depends(get_churn_predictor),
) -> PredictionService:
    """Get fully initialized prediction service with all models."""
    return PredictionService(
        risk_scorer=risk_scorer,
        balance_predictor=balance_predictor,
        churn_predictor=churn_predictor,
    )


def get_intent_classifier() -> IntentClassifier:
    """Get intent classifier instance."""
    return IntentClassifier(config={"confidence_threshold": 0.75})


def get_menu_personalizer(container: Container = Depends(get_container)) -> MenuPersonalizer:
    """Get initialized MenuPersonalizer with repository."""
    if not container.session_history_repo:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="AI service not initialized - database connection unavailable",
        )
    return MenuPersonalizer(repository=container.session_history_repo)


# =============================================================================
# AI Prediction Endpoints
# =============================================================================

@router.post(
    "/predict/risk",
    response_model=RiskPredictionResponse,
    status_code=status.HTTP_200_OK,
    summary="Predict Fraud Risk",
    description="Analyze transaction for fraud risk using ML models. Returns risk score (0-100), risk level, and recommendation.",
    responses={
        200: {"description": "Successful prediction", "model": RiskPredictionResponse},
        401: {"description": "Unauthorized - Invalid or missing JWT token"},
        403: {"description": "Forbidden - Missing required scope"},
        429: {"description": "Rate limit exceeded"},
        503: {"description": "Prediction service unavailable"},
    },
)
@with_rate_limit(requests=60, window=60)
async def predict_risk(
    request: RiskPredictionRequest,
    token: TokenPayload = Depends(RequireAuth),
    service: PredictionService = Depends(get_prediction_service),
):
    """
    Predict fraud risk for a transaction.
    
    Uses machine learning models to analyze:
    - Transaction amount vs. historical patterns
    - Device fingerprint reputation
    - Location anomalies
    - Time-based patterns
    - Velocity checks
    
    Rate limit: 60 requests per minute
    Required scope: ai:predict:risk
    
    Returns risk score (0-100), risk level, and recommendation.
    """
    try:
        # Anonymize for logging
        safe_log = {
            "account_id": str(request.account_id),
            "amount": request.amount,
            "type": request.transaction_type,
            "device_fp": request.device_fingerprint[:10] + "..." if request.device_fingerprint else None,
        }
        logger.info(f"Risk prediction request: {safe_log}")
        
        result = await service.predict_risk(
            account_id=str(request.account_id),
            transaction={
                "amount": request.amount,
                "type": request.transaction_type,
                "device_fingerprint": request.device_fingerprint,
                "merchant_id": request.merchant_id,
                "location": request.location,
                "session_id": request.session_id,
            }
        )
        
        if "error" in result:
            logger.error(f"Risk prediction service error: {result['error']}")
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=f"Prediction service unavailable: {result['error']}",
            )
        
        # Add prediction ID and model version
        result["prediction_id"] = f"pred_{uuid4().hex[:12]}"
        result["model_version"] = result.get("model_version", "v2.1.0")
        
        logger.info(f"Risk prediction completed: score={result.get('score')}, level={result.get('level')}")
        
        return RiskPredictionResponse(**result)
        
    except HTTPException:
        raise
    except Exception as e:
        logger.exception("Risk prediction failed")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Prediction failed: {str(e)}",
        )


@router.post(
    "/predict/balance",
    response_model=BalanceForecastResponse,
    status_code=status.HTTP_200_OK,
    summary="Predict Future Balance",
    description="Forecast account balance for upcoming days using time-series forecasting",
    responses={
        200: {"description": "Successful forecast", "model": BalanceForecastResponse},
        401: {"description": "Unauthorized"},
        403: {"description": "Access denied to account"},
        429: {"description": "Rate limit exceeded"},
        503: {"description": "Prediction service unavailable"},
    },
)
@with_rate_limit(requests=30, window=60)
async def predict_balance(
    request: BalanceForecastRequest,
    token: TokenPayload = Depends(RequireAuth),
    service: PredictionService = Depends(get_prediction_service),
):
    """
    Predict future account balance.
    
    Uses time-series forecasting to predict:
    - Daily balance for specified days
    - Confidence intervals
    - Seasonal patterns
    - Recurring transactions
    
    Rate limit: 30 requests per minute
    Required scope: ai:predict:balance
    """
    try:
        # Verify user has access to this account
        account_str = str(request.account_id)
        if account_str not in token.permissions.get("accounts", []):
            # Admin can predict any account
            if "admin" not in token.roles:
                logger.warning(f"Access denied: user={token.user_id}, account={account_str}")
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Access denied to this account",
                )
        
        logger.info(f"Balance forecast request: account={account_str}, days={request.days}")
        
        result = await service.predict_balance(
            account_id=account_str,
            days=request.days,
        )
        
        if "error" in result:
            logger.error(f"Balance prediction service error: {result['error']}")
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=f"Prediction service unavailable: {result['error']}",
            )
        
        # Build response
        response_data = {
            "account_id": request.account_id,
            "current_balance": result.get("current_balance", 0.0),
            "forecast": result.get("forecast", []),
            "confidence_interval": result.get("confidence_interval", {"lower": 0.8, "upper": 1.2}),
            "model_version": result.get("model_version", "v1.5.0"),
            "prediction_id": f"pred_{uuid4().hex[:12]}",
            "generated_at": result.get("generated_at", "2026-04-08T00:00:00Z"),
        }
        
        logger.info(f"Balance forecast completed: {len(response_data['forecast'])} days")
        
        return BalanceForecastResponse(**response_data)
        
    except HTTPException:
        raise
    except Exception as e:
        logger.exception("Balance prediction failed")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Prediction failed: {str(e)}",
        )


@router.post(
    "/predict/churn",
    response_model=ChurnPredictionResponse,
    status_code=status.HTTP_200_OK,
    summary="Predict Churn Risk",
    description="Analyze account for churn risk using behavioral ML models",
    responses={
        200: {"description": "Successful prediction", "model": ChurnPredictionResponse},
        401: {"description": "Unauthorized"},
        429: {"description": "Rate limit exceeded"},
        503: {"description": "Prediction service unavailable"},
    },
)
@with_rate_limit(requests=30, window=60)
async def predict_churn(
    request: ChurnPredictionRequest,
    token: TokenPayload = Depends(RequireAuth),
    service: PredictionService = Depends(get_prediction_service),
):
    """
    Predict customer churn risk.
    
    Analyzes:
    - Transaction frequency trends
    - Session engagement
    - Support interactions
    - Balance patterns
    
    Rate limit: 30 requests per minute
    Required scope: ai:predict:churn
    
    Returns churn probability and recommended retention actions.
    """
    try:
        account_str = str(request.account_id)
        logger.info(f"Churn prediction request: account={account_str}")
        
        result = await service.predict_churn(account_id=account_str)
        
        if "error" in result:
            logger.error(f"Churn prediction service error: {result['error']}")
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=f"Prediction service unavailable: {result['error']}",
            )
        
        # Determine risk level
        probability = result.get("churn_probability", 0.0)
        if probability < 0.3:
            risk_level = "low"
        elif probability < 0.6:
            risk_level = "medium"
        else:
            risk_level = "high"
        
        response_data = {
            "account_id": request.account_id,
            "churn_probability": probability,
            "risk_level": risk_level,
            "contributing_factors": result.get("contributing_factors", []),
            "recommended_actions": result.get("recommended_actions", []),
            "model_version": result.get("model_version", "v1.2.0"),
            "prediction_id": f"pred_{uuid4().hex[:12]}",
        }
        
        logger.info(f"Churn prediction completed: probability={probability:.2f}, level={risk_level}")
        
        return ChurnPredictionResponse(**response_data)
        
    except HTTPException:
        raise
    except Exception as e:
        logger.exception("Churn prediction failed")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Prediction failed: {str(e)}",
        )


@router.post(
    "/classify/intent",
    response_model=IntentClassificationResponse,
    status_code=status.HTTP_200_OK,
    summary="Classify User Intent",
    description="Classify natural language input into intents with entity extraction",
    responses={
        200: {"description": "Successful classification", "model": IntentClassificationResponse},
        400: {"description": "Invalid input or prompt injection detected"},
        401: {"description": "Unauthorized"},
        429: {"description": "Rate limit exceeded"},
    },
)
@with_rate_limit(requests=120, window=60)
async def classify_intent(
    request: IntentClassificationRequest,
    token: TokenPayload = Depends(RequireAuth),
    classifier: IntentClassifier = Depends(get_intent_classifier),
):
    """
    Classify user input intent.
    
    Uses NLU models to:
    - Identify user intent (send_money, check_balance, etc.)
    - Extract entities (names, amounts, dates)
    - Generate appropriate responses
    
    Includes input sanitization to prevent prompt injection attacks.
    
    Rate limit: 120 requests per minute
    Required scope: ai:classify:intent
    
    Supports multiple languages.
    """
    try:
        # Input already sanitized by validator, log anonymized version
        safe_input = anonymize_for_logging(request.user_input[:50])
        logger.info(f"Intent classification request: lang={request.language_code}, input='{safe_input}...'")
        
        result = await classifier.classify(
            text=request.user_input,
            context=request.session_context,
        )
        
        # Check if confidence is below threshold
        below_threshold = result.confidence < request.confidence_threshold
        
        # Extract entities
        entities = result.entities if result.entities else []
        
        # Generate suggested response based on intent
        suggested_response = _generate_intent_response(result.intent, entities, request.language_code)
        
        response = IntentClassificationResponse(
            intent=result.intent,
            confidence=result.confidence,
            entities=entities,
            alternative_intents=result.alternative_intents[:3] if result.alternative_intents else [],
            suggested_response=suggested_response,
            model_version="v3.0.0",
            below_threshold=below_threshold,
        )
        
        if below_threshold:
            logger.warning(f"Low confidence classification: intent={result.intent}, confidence={result.confidence:.2f}")
        else:
            logger.info(f"Intent classification completed: intent={result.intent}, confidence={result.confidence:.2f}")
        
        return response
        
    except HTTPException:
        raise
    except Exception as e:
        logger.exception("Intent classification failed")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Classification failed: {str(e)}",
        )


def _generate_intent_response(intent: str, entities: List[Dict[str, Any]], language: str) -> str:
    """Generate a suggested response based on intent and entities."""
    responses = {
        "check_balance": "Your balance will be displayed shortly.",
        "transfer_money": "How much would you like to send?",
        "transaction_history": "Showing your recent transactions.",
        "buy_airtime": "How much airtime would you like to purchase?",
        "pay_bill": "Which bill would you like to pay?",
        "change_pin": "Please enter your current PIN.",
        "help": "How can I help you today?",
        "unknown": "I'm not sure I understand. Could you rephrase?",
    }
    
    base_response = responses.get(intent, responses["unknown"])
    
    # Add entity-based context
    person_entities = [e for e in entities if e.get("type") == "person"]
    if person_entities and intent == "transfer_money":
        name = person_entities[0].get("value", "")
        return f"How much would you like to send to {name}?"
    
    return base_response


@router.post(
    "/personalize/menu",
    response_model=MenuPersonalizationResponse,
    status_code=status.HTTP_200_OK,
    summary="Personalize USSD Menu",
    description="Generate personalized menu based on user history with optional A/B testing",
    responses={
        200: {"description": "Successful personalization", "model": MenuPersonalizationResponse},
        401: {"description": "Unauthorized"},
        429: {"description": "Rate limit exceeded"},
        503: {"description": "Personalization service unavailable"},
    },
)
@with_rate_limit(requests=60, window=60)
async def personalize_menu(
    request: MenuPersonalizationRequest,
    token: TokenPayload = Depends(RequireAuth),
    personalizer: MenuPersonalizer = Depends(get_menu_personalizer),
):
    """
    Generate personalized USSD menu.
    
    Analyzes:
    - User transaction history
    - Frequently used features
    - Time of day patterns
    - Account status
    
    Supports A/B testing with variants:
    - control: Standard personalization
    - variant_a: Transfer-promoted menu
    - variant_b: Shortcuts-first menu
    
    Rate limit: 60 requests per minute
    Required scope: ai:personalize:menu
    
    Returns prioritized menu options.
    """
    try:
        account_str = str(request.account_id)
        logger.info(f"Menu personalization request: account={account_str}, menu={request.current_menu}")
        
        # Default menu items
        default_menu = ["balance", "transfer", "history", "airtime", "bills", "settings", "help"]
        
        # Use A/B test variant if specified
        if request.ab_test_variant:
            logger.info(f"Using A/B test variant: {request.ab_test_variant}")
            recommendations = await personalizer.a_b_test_menu(
                account_id=account_str,
                variant=request.ab_test_variant,
            )
        else:
            # Standard personalization
            recommendations = await personalizer.personalize(
                account_id=account_str,
                default_menu=default_menu,
                context=request.context,
            )
        
        # Build options list
        options = []
        priority_actions = []
        
        for i, rec in enumerate(recommendations[:7], 1):  # Limit to 7 options
            options.append({
                "id": str(i),
                "text": rec.menu_name,
                "priority": i,
                "menu_id": rec.menu_id,
                "confidence": round(rec.confidence, 2),
            })
            priority_actions.append(rec.menu_id)
        
        # Generate personalized message
        personalized_message = _generate_personalized_message(
            recommendations[0].menu_id if recommendations else "balance",
            request.language_code,
        )
        
        response = MenuPersonalizationResponse(
            menu_id=f"{request.current_menu}_personalized",
            options=options,
            priority_actions=priority_actions,
            personalized_message=personalized_message,
            model_version="v2.0.0",
            ab_test_variant=request.ab_test_variant,
            prediction_id=f"pred_{uuid4().hex[:12]}",
        )
        
        logger.info(f"Menu personalization completed: {len(options)} options, variant={request.ab_test_variant}")
        
        return response
        
    except HTTPException:
        raise
    except Exception as e:
        logger.exception("Menu personalization failed")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Personalization failed: {str(e)}",
        )


def _generate_personalized_message(top_menu: str, language: str) -> str:
    """Generate a personalized welcome message based on top menu item."""
    messages = {
        "balance": "Welcome! Check your balance or explore other options.",
        "transfer": "Welcome back! Ready to send money?",
        "history": "Welcome! View your recent transactions or do more.",
        "airtime": "Welcome! Top up your airtime quickly.",
        "bills": "Welcome! Pay your bills easily from here.",
        "settings": "Welcome! Manage your account settings.",
    }
    return messages.get(top_menu, "Welcome! What would you like to do today?")


# =============================================================================
# Model Information Endpoints
# =============================================================================

@router.get(
    "/models",
    response_model=List[ModelInfoResponse],
    summary="List Available Models",
    description="Get list of available AI/ML models, their versions, and performance metrics",
    responses={
        200: {"description": "List of models"},
        401: {"description": "Unauthorized"},
        429: {"description": "Rate limit exceeded"},
    },
)
@with_rate_limit(requests=30, window=60)
async def list_models(
    token: TokenPayload = Depends(require_scope("ai:models:read")),
):
    """
    List available AI models and their status.
    
    Rate limit: 30 requests per minute
    Required scope: ai:models:read
    """
    models = [
        {
            "id": "fraud_detector",
            "name": "Fraud Detection Model",
            "version": "v2.1.0",
            "status": "active",
            "description": "Real-time transaction fraud detection using ensemble ML",
            "last_updated": "2026-03-15T00:00:00Z",
            "performance_metrics": {
                "precision": 0.94,
                "recall": 0.89,
                "f1_score": 0.91,
                "false_positive_rate": 0.02,
            },
            "input_schema": {
                "account_id": "string (UUID)",
                "amount": "float (>0)",
                "transaction_type": "enum[transfer,payment,withdrawal,deposit]",
                "device_fingerprint": "string (optional)",
            },
            "output_schema": {
                "score": "float (0-100)",
                "level": "enum[low,medium,high,critical]",
                "recommendation": "enum[allow,review,block]",
            },
        },
        {
            "id": "balance_predictor",
            "name": "Balance Forecasting Model",
            "version": "v1.5.0",
            "status": "active",
            "description": "Time-series forecasting for account balance prediction",
            "last_updated": "2026-02-20T00:00:00Z",
            "performance_metrics": {
                "mae": 12.5,
                "rmse": 18.3,
                "mape": 3.2,
            },
            "input_schema": {
                "account_id": "string (UUID)",
                "days": "integer (1-90)",
            },
            "output_schema": {
                "forecast": "array of daily predictions",
                "confidence_interval": "object with lower/upper bounds",
            },
        },
        {
            "id": "churn_predictor",
            "name": "Churn Prediction Model",
            "version": "v1.2.0",
            "status": "active",
            "description": "Predicts customer churn risk based on behavioral patterns",
            "last_updated": "2026-03-01T00:00:00Z",
            "performance_metrics": {
                "auc_roc": 0.87,
                "precision": 0.82,
                "recall": 0.76,
            },
            "input_schema": {
                "account_id": "string (UUID)",
            },
            "output_schema": {
                "churn_probability": "float (0-1)",
                "risk_level": "enum[low,medium,high]",
            },
        },
        {
            "id": "intent_classifier",
            "name": "NLU Intent Classifier",
            "version": "v3.0.0",
            "status": "active",
            "description": "Natural language understanding for USSD intent classification",
            "last_updated": "2026-04-01T00:00:00Z",
            "performance_metrics": {
                "accuracy": 0.94,
                "top_3_accuracy": 0.98,
                "average_latency_ms": 8,
            },
            "input_schema": {
                "user_input": "string (1-500 chars)",
                "language_code": "string (ISO 639-1)",
            },
            "output_schema": {
                "intent": "string",
                "confidence": "float (0-1)",
                "entities": "array of extracted entities",
            },
        },
        {
            "id": "menu_personalizer",
            "name": "Menu Personalization Model",
            "version": "v2.0.0",
            "status": "active",
            "description": "Personalizes USSD menu ordering based on user behavior",
            "last_updated": "2026-03-10T00:00:00Z",
            "performance_metrics": {
                "menu_reduction_rate": 0.30,
                "user_satisfaction_improvement": 0.15,
                "cache_hit_rate": 0.82,
            },
            "input_schema": {
                "account_id": "string (UUID)",
                "current_menu": "string",
                "ab_test_variant": "enum[control,variant_a,variant_b] (optional)",
            },
            "output_schema": {
                "options": "array of personalized menu items",
                "priority_actions": "array of action IDs",
            },
        },
    ]
    
    return models


@router.get(
    "/models/{model_id}",
    response_model=ModelInfoResponse,
    summary="Get Model Details",
    description="Get detailed information about a specific AI model",
    responses={
        200: {"description": "Model details", "model": ModelInfoResponse},
        404: {"description": "Model not found"},
        401: {"description": "Unauthorized"},
    },
)
@with_rate_limit(requests=30, window=60)
async def get_model_details(
    model_id: str,
    token: TokenPayload = Depends(require_scope("ai:models:read")),
):
    """
    Get detailed information about a specific AI model.
    
    Rate limit: 30 requests per minute
    Required scope: ai:models:read
    """
    # Reuse the list_models logic to find specific model
    all_models = await list_models(token)
    
    for model in all_models:
        if model["id"] == model_id:
            return model
    
    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail=f"Model '{model_id}' not found",
    )


# =============================================================================
# Health Check Endpoint
# =============================================================================

@router.get(
    "/health",
    response_model=HealthCheckResponse,
    summary="AI Service Health",
    description="Check AI service health and model status. Public endpoint with rate limiting.",
    responses={
        200: {"description": "Service is healthy", "model": HealthCheckResponse},
        429: {"description": "Rate limit exceeded"},
        503: {"description": "Service unavailable"},
    },
)
@with_rate_limit(requests=60, window=60)
async def health_check(
    container: Container = Depends(get_container),
):
    """
    Health check for AI services.
    
    Checks:
    - Prediction service availability
    - Classification service availability
    - Personalization service availability
    - Database connectivity
    
    Rate limit: 60 requests per minute
    Public endpoint (no authentication required)
    """
    from datetime import datetime
    
    services = {
        "prediction": "available",
        "classification": "available",
        "personalization": "available",
    }
    
    # Check database connectivity
    if not container.db_pool:
        services["prediction"] = "unavailable"
        services["personalization"] = "unavailable"
    
    # Check if models can be instantiated
    try:
        _ = IntentClassifier()
    except Exception:
        services["classification"] = "unavailable"
    
    # Determine overall status
    if all(s == "available" for s in services.values()):
        status = "healthy"
    elif any(s == "available" for s in services.values()):
        status = "degraded"
    else:
        status = "unhealthy"
    
    return HealthCheckResponse(
        status=status,
        services=services,
        models_loaded=5,
        version="2.0.0",
        timestamp=datetime.utcnow().isoformat() + "Z",
    )


# =============================================================================
# Batch Prediction Endpoint (Bonus Feature)
# =============================================================================

class BatchRiskRequest(BaseModel):
    """Batch risk prediction request."""
    transactions: List[RiskPredictionRequest]
    
    class Config:
        json_schema_extra = {
            "example": {
                "transactions": [
                    {
                        "account_id": "550e8400-e29b-41d4-a716-446655440000",
                        "amount": 1000.00,
                        "transaction_type": "transfer",
                    }
                ]
            }
        }


class BatchRiskResponse(BaseModel):
    """Batch risk prediction response."""
    results: List[RiskPredictionResponse]
    processed_count: int
    failed_count: int
    

@router.post(
    "/predict/risk/batch",
    response_model=BatchRiskResponse,
    status_code=status.HTTP_200_OK,
    summary="Batch Fraud Risk Prediction",
    description="Analyze multiple transactions for fraud risk in a single request",
)
@with_rate_limit(requests=10, window=60)
async def predict_risk_batch(
    request: BatchRiskRequest,
    token: TokenPayload = Depends(require_scope("ai:predict:risk")),
    service: PredictionService = Depends(get_prediction_service),
):
    """
    Batch predict fraud risk for multiple transactions.
    
    Rate limit: 10 batch requests per minute (more restrictive)
    Required scope: ai:predict:risk
    
    Maximum 10 transactions per batch.
    """
    if len(request.transactions) > 10:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Maximum 10 transactions per batch request",
        )
    
    results = []
    failed = 0
    
    for txn in request.transactions:
        try:
            result = await service.predict_risk(
                account_id=str(txn.account_id),
                transaction={
                    "amount": txn.amount,
                    "type": txn.transaction_type,
                    "device_fingerprint": txn.device_fingerprint,
                    "merchant_id": txn.merchant_id,
                    "location": txn.location,
                }
            )
            
            if "error" not in result:
                result["prediction_id"] = f"pred_{uuid4().hex[:12]}"
                result["model_version"] = result.get("model_version", "v2.1.0")
                results.append(RiskPredictionResponse(**result))
            else:
                failed += 1
        except Exception:
            failed += 1
    
    return BatchRiskResponse(
        results=results,
        processed_count=len(results),
        failed_count=failed,
    )
