"""
Prediction Service

High-level service for ML predictions.
Provides unified interface for all predictive models.

Author: Eng. llunzwe
"""

from typing import Any, Dict, List, Optional

from ..ml.fraud.risk_scorer import RiskScorer
from ..ml.predictive.balance_predictor import BalancePredictor
from ..ml.predictive.churn_predictor import ChurnPredictor


class PredictionService:
    """
    High-level prediction service.
    
    Provides unified access to all ML prediction models.
    
    Example:
        ```python
        service = PredictionService(
            risk_scorer=risk_scorer,
            balance_predictor=balance_predictor,
        )
        
        # Get risk score
        risk = await service.predict_risk(
            account_id="acc_123",
            transaction={...}
        )
        
        # Get balance forecast
        forecast = await service.predict_balance(
            account_id="acc_123",
            days=7
        )
        ```
    """
    
    def __init__(
        self,
        risk_scorer: Optional[RiskScorer] = None,
        balance_predictor: Optional[BalancePredictor] = None,
        churn_predictor: Optional[ChurnPredictor] = None,
    ):
        """Initialize prediction service."""
        self.risk_scorer = risk_scorer
        self.balance_predictor = balance_predictor
        self.churn_predictor = churn_predictor
    
    async def predict_risk(
        self,
        account_id: str,
        transaction: Dict[str, Any],
    ) -> Dict[str, Any]:
        """
        Predict fraud risk.
        
        Args:
            account_id: Account ID
            transaction: Transaction data
            
        Returns:
            Risk prediction
        """
        if not self.risk_scorer:
            return {"error": "Risk scorer not available"}
        
        score = await self.risk_scorer.score_transaction(
            account_id=account_id,
            amount=transaction.get("amount", 0),
            transaction_type=transaction.get("type", "unknown"),
            device_fingerprint=transaction.get("device_fingerprint"),
        )
        
        return {
            "score": score.score,
            "level": score.level,
            "recommendation": score.recommendation,
            "factors": score.factors,
            "confidence": score.confidence,
        }
    
    async def predict_balance(
        self,
        account_id: str,
        days: int = 7,
    ) -> Dict[str, Any]:
        """
        Predict future balance.
        
        Args:
            account_id: Account ID
            days: Forecast horizon
            
        Returns:
            Balance forecast
        """
        if not self.balance_predictor:
            return {"error": "Balance predictor not available"}
        
        forecast = await self.balance_predictor.predict(
            account_id=account_id,
            days=days,
        )
        
        return forecast
    
    async def predict_churn(
        self, account_id: str) -> Dict[str, Any]:
        """Predict churn risk."""
        if not self.churn_predictor:
            return {"error": "Churn predictor not available"}
        
        prediction = await self.churn_predictor.predict(account_id)
        return prediction
