"""
================================================================================
MODULE: fraud_detector
PURPOSE: Real-time fraud detection and anomaly detection for USSD sessions
SCOPE: Behavioral analysis, transaction risk scoring, anomaly detection
AUTHOR: USSD Platform Team
VERSION: 2.0.0
DATE: 2026-04-09

Features:
- Behavioral biometrics (typing speed, navigation patterns)
- Transaction anomaly detection (amount, timing, recipient patterns)
- Device/location anomaly detection
- Session hijacking detection
- Real-time risk scoring with adaptive thresholds
- Integration with state machine for dynamic authentication
================================================================================
"""

import json
import logging
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple

try:
    import numpy as np
except ImportError:
    np = None  # numpy not available, use fallback calculations
from pydantic import BaseModel, Field

logger = logging.getLogger(__name__)


class RiskLevel(Enum):
    """Risk classification levels."""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class FraudType(Enum):
    """Types of fraud/anomaly detected."""
    VELOCITY_ANOMALY = "velocity_anomaly"
    AMOUNT_ANOMALY = "amount_anomaly"
    LOCATION_ANOMALY = "location_anomaly"
    DEVICE_ANOMALY = "device_anomaly"
    BEHAVIORAL_ANOMALY = "behavioral_anomaly"
    SESSION_HIJACKING = "session_hijacking"
    ACCOUNT_TAKEOVER = "account_takeover"
    SUSPICIOUS_PATTERN = "suspicious_pattern"


@dataclass
class RiskFactor:
    """Individual risk factor contribution."""
    fraud_type: FraudType
    description: str
    score: float  # 0.0 to 1.0
    confidence: float
    evidence: Dict[str, Any] = field(default_factory=dict)


@dataclass
class FraudAssessmentResult:
    """Complete fraud assessment result."""
    session_id: str
    user_id: str
    overall_risk_score: float  # 0.0 to 1.0
    risk_level: RiskLevel
    risk_factors: List[RiskFactor]
    recommended_action: str
    requires_2fa: bool
    block_transaction: bool
    processing_time_ms: float
    timestamp: datetime = field(default_factory=datetime.utcnow)


class UserBehaviorProfile:
    """Behavioral profile for a user."""
    
    def __init__(self, user_id: str):
        self.user_id = user_id
        self.typical_amounts: List[float] = []
        self.typical_recipients: set = set()
        self.typical_times: List[int] = []  # Hour of day
        self.typical_locations: set = set()
        self.avg_session_duration: float = 60.0
        self.avg_typing_speed: float = 0.0
        self.common_navigation_patterns: List[List[str]] = []
        self.created_at = datetime.utcnow()
        self.updated_at = datetime.utcnow()
    
    def update_from_session(self, session_data: Dict[str, Any]) -> None:
        """Update profile with new session data."""
        # Update typical amounts
        if "amounts" in session_data:
            self.typical_amounts.extend(session_data["amounts"])
            self.typical_amounts = self.typical_amounts[-100:]  # Keep last 100
        
        # Update recipients
        if "recipients" in session_data:
            self.typical_recipients.update(session_data["recipients"])
        
        # Update time patterns
        if "session_hour" in session_data:
            self.typical_times.append(session_data["session_hour"])
            self.typical_times = self.typical_times[-50:]
        
        # Update typing speed
        if "typing_speed" in session_data:
            if self.avg_typing_speed == 0:
                self.avg_typing_speed = session_data["typing_speed"]
            else:
                # Exponential moving average
                self.avg_typing_speed = 0.7 * self.avg_typing_speed + 0.3 * session_data["typing_speed"]
        
        self.updated_at = datetime.utcnow()
    
    def get_amount_statistics(self) -> Tuple[float, float]:
        """Get mean and std of typical amounts."""
        if not self.typical_amounts:
            return 0.0, 0.0
        if np:
            return np.mean(self.typical_amounts), np.std(self.typical_amounts)
        # Fallback without numpy
        mean = sum(self.typical_amounts) / len(self.typical_amounts)
        variance = sum((x - mean) ** 2 for x in self.typical_amounts) / len(self.typical_amounts)
        std = variance ** 0.5
        return mean, std
    
    def is_typical_time(self, hour: int) -> bool:
        """Check if hour is within user's typical usage times."""
        if not self.typical_times:
            return True
        # Allow ±2 hours around typical times
        for typical_hour in self.typical_times:
            if abs(hour - typical_hour) <= 2:
                return True
        return False


class FraudDetectionEngine:
    """
    Real-time fraud detection engine for USSD sessions.
    
    Implements multiple detection strategies:
    1. Velocity checks (too many transactions in short time)
    2. Amount anomaly detection (unusual transaction amounts)
    3. Behavioral biometrics (typing speed, navigation patterns)
    4. Location/device anomaly (new locations, devices)
    5. Session hijacking (sudden changes mid-session)
    
    Risk scores are combined using weighted scoring with adaptive thresholds.
    """
    
    def __init__(
        self,
        redis_client: Any,
        high_risk_threshold: float = 0.7,
        medium_risk_threshold: float = 0.4,
        velocity_window_minutes: int = 10,
        max_transactions_per_window: int = 5
    ):
        """
        Initialize fraud detection engine.
        
        Args:
            redis_client: Redis for storing user profiles and session data
            high_risk_threshold: Score above which triggers blocking
            medium_risk_threshold: Score above which triggers 2FA
            velocity_window_minutes: Time window for velocity checks
            max_transactions_per_window: Max allowed transactions in window
        """
        self.redis = redis_client
        self.high_risk_threshold = high_risk_threshold
        self.medium_risk_threshold = medium_risk_threshold
        self.velocity_window = velocity_window_minutes
        self.max_transactions = max_transactions_per_window
        
        # Risk factor weights (sum to 1.0)
        self.risk_weights = {
            FraudType.VELOCITY_ANOMALY: 0.15,
            FraudType.AMOUNT_ANOMALY: 0.20,
            FraudType.LOCATION_ANOMALY: 0.15,
            FraudType.DEVICE_ANOMALY: 0.15,
            FraudType.BEHAVIORAL_ANOMALY: 0.15,
            FraudType.SESSION_HIJACKING: 0.15,
            FraudType.ACCOUNT_TAKEOVER: 0.05,
        }
        
        logger.info("FraudDetectionEngine initialized")
    
    async def assess_transaction_risk(
        self,
        session_id: str,
        user_id: str,
        transaction_data: Dict[str, Any],
        session_context: Dict[str, Any]
    ) -> FraudAssessmentResult:
        """
        Perform comprehensive fraud assessment for a transaction.
        
        Args:
            session_id: Current session ID
            user_id: User identifier
            transaction_data: Transaction details (amount, recipient, etc.)
            session_context: Full session context
            
        Returns:
            FraudAssessmentResult with risk score and recommendations
        """
        start_time = time.time()
        risk_factors = []
        
        # Load or create user behavior profile
        profile = await self._get_user_profile(user_id)
        
        # 1. Velocity Check
        velocity_risk = await self._check_velocity(user_id, session_context)
        if velocity_risk:
            risk_factors.append(velocity_risk)
        
        # 2. Amount Anomaly
        if "amount" in transaction_data:
            amount_risk = self._check_amount_anomaly(
                transaction_data["amount"], 
                profile
            )
            if amount_risk:
                risk_factors.append(amount_risk)
        
        # 3. Behavioral Biometrics
        behavioral_risk = self._check_behavioral_biometrics(
            session_context, profile
        )
        if behavioral_risk:
            risk_factors.append(behavioral_risk)
        
        # 4. Location/Device Anomaly
        location_risk = await self._check_location_device_anomaly(
            user_id, session_context
        )
        if location_risk:
            risk_factors.append(location_risk)
        
        # 5. Session Hijacking Detection
        hijacking_risk = self._detect_session_hijacking(session_context)
        if hijacking_risk:
            risk_factors.append(hijacking_risk)
        
        # 6. Recipient Anomaly
        if "recipient" in transaction_data:
            recipient_risk = self._check_recipient_anomaly(
                transaction_data["recipient"],
                profile
            )
            if recipient_risk:
                risk_factors.append(recipient_risk)
        
        # Calculate overall risk score
        overall_score = self._calculate_overall_risk(risk_factors)
        risk_level = self._classify_risk_level(overall_score)
        
        # Determine recommended action
        action, requires_2fa, block = self._determine_action(
            overall_score, risk_level, risk_factors
        )
        
        # Update user profile with current session data
        await self._update_user_profile(user_id, session_context, transaction_data)
        
        return FraudAssessmentResult(
            session_id=session_id,
            user_id=user_id,
            overall_risk_score=overall_score,
            risk_level=risk_level,
            risk_factors=risk_factors,
            recommended_action=action,
            requires_2fa=requires_2fa,
            block_transaction=block,
            processing_time_ms=(time.time() - start_time) * 1000
        )
    
    async def _get_user_profile(self, user_id: str) -> UserBehaviorProfile:
        """Load user behavior profile from Redis."""
        try:
            profile_data = self.redis.get(f"fraud:profile:{user_id}")
            if profile_data:
                data = json.loads(profile_data)
                profile = UserBehaviorProfile(user_id)
                profile.typical_amounts = data.get("typical_amounts", [])
                profile.typical_recipients = set(data.get("typical_recipients", []))
                profile.typical_times = data.get("typical_times", [])
                profile.typical_locations = set(data.get("typical_locations", []))
                profile.avg_typing_speed = data.get("avg_typing_speed", 0.0)
                return profile
        except Exception as e:
            logger.warning(f"Failed to load user profile: {e}")
        
        return UserBehaviorProfile(user_id)
    
    async def _update_user_profile(
        self,
        user_id: str,
        session_context: Dict[str, Any],
        transaction_data: Dict[str, Any]
    ) -> None:
        """Update user profile with latest session data."""
        profile = await self._get_user_profile(user_id)
        
        session_data = {
            "amounts": [transaction_data.get("amount")] if "amount" in transaction_data else [],
            "recipients": [transaction_data.get("recipient")] if "recipient" in transaction_data else [],
            "session_hour": datetime.utcnow().hour,
            "typing_speed": session_context.get("typing_speed", 0),
        }
        
        profile.update_from_session(session_data)
        
        # Save to Redis
        try:
            self.redis.setex(
                f"fraud:profile:{user_id}",
                86400 * 30,  # 30 days retention
                json.dumps({
                    "typical_amounts": profile.typical_amounts,
                    "typical_recipients": list(profile.typical_recipients),
                    "typical_times": profile.typical_times,
                    "typical_locations": list(profile.typical_locations),
                    "avg_typing_speed": profile.avg_typing_speed,
                    "updated_at": profile.updated_at.isoformat()
                })
            )
        except Exception as e:
            logger.warning(f"Failed to save user profile: {e}")
    
    async def _check_velocity(self, user_id: str, session_context: Dict[str, Any]) -> Optional[RiskFactor]:
        """Check transaction velocity for anomalies."""
        window_start = datetime.utcnow() - timedelta(minutes=self.velocity_window)
        
        # Count recent transactions
        key = f"fraud:velocity:{user_id}"
        try:
            # Add current transaction
            self.redis.zadd(key, {str(time.time()): time.time()})
            self.redis.expire(key, self.velocity_window * 60)
            
            # Count in window
            count = self.redis.zcount(key, window_start.timestamp(), time.time())
            
            if count > self.max_transactions:
                return RiskFactor(
                    fraud_type=FraudType.VELOCITY_ANOMALY,
                    description=f"{count} transactions in {self.velocity_window} minutes (max: {self.max_transactions})",
                    score=min(0.3 + (count - self.max_transactions) * 0.1, 0.9),
                    confidence=0.9,
                    evidence={"transaction_count": count, "window_minutes": self.velocity_window}
                )
        except Exception as e:
            logger.warning(f"Velocity check failed: {e}")
        
        return None
    
    def _check_amount_anomaly(self, amount: float, profile: UserBehaviorProfile) -> Optional[RiskFactor]:
        """Check if transaction amount is anomalous."""
        if not profile.typical_amounts:
            return None
        
        mean, std = profile.get_amount_statistics()
        if std == 0:
            return None
        
        # Calculate z-score
        z_score = abs(amount - mean) / std
        
        if z_score > 3:  # More than 3 standard deviations
            return RiskFactor(
                fraud_type=FraudType.AMOUNT_ANOMALY,
                description=f"Amount {amount} is {z_score:.1f} std dev from mean ({mean:.0f})",
                score=min(0.4 + (z_score - 3) * 0.1, 0.95),
                confidence=min(0.7 + z_score * 0.05, 0.95),
                evidence={"amount": amount, "user_mean": mean, "user_std": std, "z_score": z_score}
            )
        
        return None
    
    def _check_behavioral_biometrics(
        self,
        session_context: Dict[str, Any],
        profile: UserBehaviorProfile
    ) -> Optional[RiskFactor]:
        """Check for behavioral anomalies."""
        anomalies = []
        
        # Check typing speed
        current_typing_speed = session_context.get("typing_speed", 0)
        if current_typing_speed > 0 and profile.avg_typing_speed > 0:
            ratio = current_typing_speed / profile.avg_typing_speed
            if ratio < 0.5 or ratio > 2.0:
                anomalies.append(f"typing speed changed by {abs(1-ratio)*100:.0f}%")
        
        # Check navigation pattern
        navigation = session_context.get("navigation_path", [])
        if len(navigation) > 3:
            # Check for erratic navigation (too many back/forwards)
            back_count = navigation.count("back")
            if back_count > len(navigation) * 0.5:
                anomalies.append(f"erratic navigation ({back_count} back steps)")
        
        if anomalies:
            return RiskFactor(
                fraud_type=FraudType.BEHAVIORAL_ANOMALY,
                description="; ".join(anomalies),
                score=min(0.3 + len(anomalies) * 0.15, 0.7),
                confidence=0.75,
                evidence={"anomalies": anomalies}
            )
        
        return None
    
    async def _check_location_device_anomaly(
        self,
        user_id: str,
        session_context: Dict[str, Any]
    ) -> Optional[RiskFactor]:
        """Check for location or device anomalies."""
        current_location = session_context.get("location")
        current_device = session_context.get("device_fingerprint")
        
        if not current_location and not current_device:
            return None
        
        # Get known locations/devices
        key = f"fraud:devices:{user_id}"
        try:
            known_devices = self.redis.smembers(key)
            known_devices = {d.decode() if isinstance(d, bytes) else d for d in known_devices}
            
            if current_device and known_devices and current_device not in known_devices:
                # New device
                self.redis.sadd(key, current_device)
                self.redis.expire(key, 86400 * 30)
                
                return RiskFactor(
                    fraud_type=FraudType.DEVICE_ANOMALY,
                    description="Transaction from new/unrecognized device",
                    score=0.5,
                    confidence=0.8,
                    evidence={"device_fingerprint": current_device}
                )
        except Exception as e:
            logger.warning(f"Device check failed: {e}")
        
        return None
    
    def _detect_session_hijacking(self, session_context: Dict[str, Any]) -> Optional[RiskFactor]:
        """Detect potential session hijacking."""
        risk_signals = []
        
        # Sudden IP change mid-session
        if session_context.get("ip_changed"):
            risk_signals.append("IP address changed during session")
        
        # Sudden user agent change
        if session_context.get("user_agent_changed"):
            risk_signals.append("Device/browser changed during session")
        
        # Unusual time (3 AM transaction for user who typically transacts 9-5)
        current_hour = datetime.utcnow().hour
        if current_hour in [2, 3, 4, 5]:
            risk_signals.append(f"Transaction at unusual hour ({current_hour}:00)")
        
        if risk_signals:
            return RiskFactor(
                fraud_type=FraudType.SESSION_HIJACKING,
                description="; ".join(risk_signals),
                score=min(0.4 + len(risk_signals) * 0.2, 0.9),
                confidence=0.85,
                evidence={"signals": risk_signals}
            )
        
        return None
    
    def _check_recipient_anomaly(self, recipient: str, profile: UserBehaviorProfile) -> Optional[RiskFactor]:
        """Check if recipient is new or unusual."""
        if not profile.typical_recipients:
            return None
        
        if recipient not in profile.typical_recipients:
            return RiskFactor(
                fraud_type=FraudType.SUSPICIOUS_PATTERN,
                description=f"New recipient: {recipient}",
                score=0.3,
                confidence=0.7,
                evidence={"recipient": recipient, "known_count": len(profile.typical_recipients)}
            )
        
        return None
    
    def _calculate_overall_risk(self, risk_factors: List[RiskFactor]) -> float:
        """Calculate weighted overall risk score."""
        if not risk_factors:
            return 0.0
        
        total_score = 0.0
        total_weight = 0.0
        
        for factor in risk_factors:
            weight = self.risk_weights.get(factor.fraud_type, 0.1)
            total_score += factor.score * weight * factor.confidence
            total_weight += weight
        
        if total_weight == 0:
            return 0.0
        
        # Normalize
        normalized_score = total_score / total_weight
        
        # Boost score if multiple different risk types
        unique_types = len(set(f.fraud_type for f in risk_factors))
        if unique_types > 2:
            normalized_score = min(normalized_score * 1.2, 1.0)
        
        return round(normalized_score, 3)
    
    def _classify_risk_level(self, score: float) -> RiskLevel:
        """Classify risk score into level."""
        if score >= self.high_risk_threshold:
            return RiskLevel.CRITICAL
        elif score >= self.medium_risk_threshold:
            return RiskLevel.HIGH
        elif score >= 0.2:
            return RiskLevel.MEDIUM
        else:
            return RiskLevel.LOW
    
    def _determine_action(
        self,
        score: float,
        level: RiskLevel,
        factors: List[RiskFactor]
    ) -> Tuple[str, bool, bool]:
        """Determine recommended action based on risk."""
        if level == RiskLevel.CRITICAL:
            return "block_and_review", True, True
        elif level == RiskLevel.HIGH:
            return "require_2fa", True, False
        elif level == RiskLevel.MEDIUM:
            return "additional_verification", False, False
        else:
            return "proceed", False, False


__all__ = ["FraudDetectionEngine", "FraudAssessmentResult", "RiskFactor", "RiskLevel", "FraudType"]