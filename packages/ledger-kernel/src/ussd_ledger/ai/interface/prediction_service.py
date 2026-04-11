"""
Prediction Service

High-level service for ML predictions.
Provides unified interface for predictive models.

Author: Eng. llunzwe
"""

from typing import Any, Dict, Optional

from ..ml.predictive.churn_predictor import ChurnPredictor


class PredictionService:
    """
    High-level prediction service.
    
    Provides unified access to ML prediction models.
    """
    
    def __init__(
        self,
        churn_predictor: Optional[ChurnPredictor] = None,
    ):
        """Initialize prediction service."""
        self.churn_predictor = churn_predictor
    
    async def predict_churn(
        self,
        user_id: str,
        days: int = 30,
    ) -> Dict[str, Any]:
        """
        Predict user churn risk.
        
        Args:
            user_id: User ID
            days: Prediction horizon
            
        Returns:
            Churn prediction
        """
        if not self.churn_predictor:
            return {"error": "Churn predictor not available"}
        
        prediction = await self.churn_predictor.predict(
            user_id=user_id,
            days=days,
        )
        
        return {
            "churn_probability": prediction.probability,
            "risk_level": prediction.risk_level,
            "confidence": prediction.confidence,
            "factors": prediction.factors,
        }
