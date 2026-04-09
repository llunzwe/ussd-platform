"""
================================================================================
MODULE: predictive_engine
PURPOSE: Predictive analytics for menu optimization and user behavior
SCOPE: Smart menu reordering, next-action prediction, churn prevention
AUTHOR: USSD Platform Team
VERSION: 2.0.0
DATE: 2026-04-09

Features:
- Personalized menu ordering based on user history
- Next-action prediction with pre-fetching
- Churn prediction and prevention
- Dynamic shortcuts generation
- Time and location-aware recommendations
- A/B testing for menu variations
================================================================================
"""

import json
import logging
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple

try:
    import numpy as np
except ImportError:
    np = None

logger = logging.getLogger(__name__)


class PredictiveEngine:
    """
    Predictive analytics engine for USSD personalization.
    
    Uses lightweight statistical models and collaborative filtering
    to predict user behavior and optimize menu presentation.
    """
    
    def __init__(self, redis_client: Any):
        self.redis = redis_client
        logger.info("PredictiveEngine initialized")
    
    async def optimize_menu(
        self,
        user_id: str,
        menu_options: List[Dict[str, Any]],
        context: Optional[Dict[str, Any]] = None
    ) -> List[Dict[str, Any]]:
        """
        Reorder menu options based on user preferences and predictions.
        
        Args:
            user_id: User identifier
            menu_options: List of menu options with id, text, etc.
            context: Session context (time, location, etc.)
            
        Returns:
            Reordered menu options with scores
        """
        context = context or {}
        
        # Get user preferences
        user_prefs = await self._get_user_preferences(user_id)
        
        # Score each option
        scored_options = []
        for option in menu_options:
            score = await self._score_menu_option(option, user_id, user_prefs, context)
            scored_options.append({**option, "score": score})
        
        # Sort by score descending
        scored_options.sort(key=lambda x: x["score"], reverse=True)
        
        # Re-number options
        for i, option in enumerate(scored_options, 1):
            option["option_number"] = str(i)
        
        return scored_options
    
    async def predict_next_action(
        self,
        user_id: str,
        current_state: str,
        context: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        Predict user's next likely action.
        
        Returns:
            Dict with predicted_action, confidence, alternatives
        """
        # Get user state transition history
        transitions = await self._get_user_transitions(user_id)
        
        # Count transitions from current state
        state_counts = defaultdict(int)
        for trans in transitions:
            if trans["from_state"] == current_state:
                state_counts[trans["to_state"]] += 1
        
        if not state_counts:
            return {
                "predicted_action": None,
                "confidence": 0.0,
                "alternatives": []
            }
        
        # Calculate probabilities
        total = sum(state_counts.values())
        probabilities = {
            state: count / total 
            for state, count in state_counts.items()
        }
        
        # Get top predictions
        sorted_states = sorted(probabilities.items(), key=lambda x: x[1], reverse=True)
        
        return {
            "predicted_action": sorted_states[0][0],
            "confidence": sorted_states[0][1],
            "alternatives": [
                {"action": state, "probability": prob}
                for state, prob in sorted_states[1:4]
            ]
        }
    
    async def generate_shortcuts(
        self,
        user_id: str,
        max_shortcuts: int = 2
    ) -> List[Dict[str, Any]]:
        """
        Generate personalized shortcuts for quick actions.
        
        Returns:
            List of shortcut suggestions
        """
        shortcuts = []
        
        # Get frequent actions
        frequent_actions = await self._get_frequent_actions(user_id)
        
        for action in frequent_actions[:max_shortcuts]:
            shortcuts.append({
                "key": "0" if len(shortcuts) == 0 else "00",
                "text": f"Repeat: {action['label']}",
                "action": action["target"],
                "pre_filled_context": action.get("context", {})
            })
        
        return shortcuts
    
    async def predict_churn_risk(self, user_id: str) -> Dict[str, Any]:
        """
        Predict likelihood of user churning.
        
        Returns:
            Dict with risk_score, risk_level, factors
        """
        # Get user activity metrics
        metrics = await self._get_user_activity_metrics(user_id)
        
        risk_factors = []
        risk_score = 0.0
        
        # Factor 1: Days since last session
        if metrics["days_since_last_session"] > 30:
            risk_score += 0.3
            risk_factors.append("No session in 30+ days")
        elif metrics["days_since_last_session"] > 14:
            risk_score += 0.15
            risk_factors.append("No session in 14+ days")
        
        # Factor 2: Session completion rate
        if metrics["completion_rate"] < 0.3:
            risk_score += 0.25
            risk_factors.append("Low completion rate")
        
        # Factor 3: Error rate
        if metrics["error_rate"] > 0.5:
            risk_score += 0.2
            risk_factors.append("High error rate")
        
        # Factor 4: Declining frequency
        if metrics["session_trend"] == "declining":
            risk_score += 0.15
            risk_factors.append("Declining usage trend")
        
        return {
            "risk_score": min(risk_score, 1.0),
            "risk_level": "high" if risk_score > 0.6 else "medium" if risk_score > 0.3 else "low",
            "factors": risk_factors,
            "recommended_action": "re_engagement_campaign" if risk_score > 0.5 else "monitor"
        }
    
    async def _get_user_preferences(self, user_id: str) -> Dict[str, Any]:
        """Load user menu preferences from Redis."""
        try:
            data = self.redis.get(f"predict:preferences:{user_id}")
            if data:
                return json.loads(data)
        except Exception as e:
            logger.warning(f"Failed to load preferences: {e}")
        return {}
    
    async def _score_menu_option(
        self,
        option: Dict[str, Any],
        user_id: str,
        user_prefs: Dict[str, Any],
        context: Dict[str, Any]
    ) -> float:
        """Calculate relevance score for a menu option."""
        score = 0.5  # Base score
        option_id = option.get("id", "")
        
        # Preference score (40%)
        pref_score = user_prefs.get(option_id, 0)
        score += pref_score * 0.4
        
        # Recency score (30%) - more recent = higher
        last_used = user_prefs.get(f"{option_id}_last_used")
        if last_used:
            days_ago = (datetime.utcnow() - datetime.fromisoformat(last_used)).days
            recency_score = max(0, 1 - (days_ago / 30))  # Decay over 30 days
            score += recency_score * 0.3
        
        # Time-based score (20%)
        current_hour = datetime.utcnow().hour
        time_pref = user_prefs.get(f"{option_id}_preferred_hours", [])
        if time_pref and current_hour in time_pref:
            score += 0.2
        
        # Popularity score (10%) - across all users
        global_popularity = await self._get_global_popularity(option_id)
        score += global_popularity * 0.1
        
        return round(score, 3)
    
    async def _get_global_popularity(self, option_id: str) -> float:
        """Get global popularity score for an option."""
        try:
            count = self.redis.zscore("predict:global:option_popularity", option_id)
            if count:
                # Normalize to 0-1 range
                max_count = self.redis.zrevrange("predict:global:option_popularity", 0, 0, withscores=True)
                if max_count:
                    return min(count / max_count[0][1], 1.0)
        except Exception:
            pass
        return 0.5
    
    async def _get_user_transitions(self, user_id: str) -> List[Dict[str, str]]:
        """Get user's state transition history."""
        try:
            data = self.redis.lrange(f"predict:transitions:{user_id}", 0, 99)
            return [json.loads(d) for d in data]
        except Exception:
            return []
    
    async def _get_frequent_actions(self, user_id: str) -> List[Dict[str, Any]]:
        """Get user's most frequent actions."""
        try:
            # Get from sorted set
            actions = self.redis.zrevrange(f"predict:actions:{user_id}", 0, 4, withscores=True)
            return [
                {"target": a[0].decode() if isinstance(a[0], bytes) else a[0], "count": a[1]}
                for a in actions
            ]
        except Exception:
            return []
    
    async def _get_user_activity_metrics(self, user_id: str) -> Dict[str, Any]:
        """Calculate user activity metrics."""
        try:
            sessions_data = self.redis.get(f"predict:metrics:{user_id}")
            if sessions_data:
                return json.loads(sessions_data)
        except Exception:
            pass
        
        return {
            "days_since_last_session": 999,
            "completion_rate": 0.0,
            "error_rate": 0.0,
            "session_trend": "unknown"
        }


__all__ = ["PredictiveEngine"]