"""
Fraud Investigation Agent

AI agent for automated fraud investigation.
Analyzes patterns, gathers evidence, and makes recommendations.

Author: Eng. llunzwe
"""

import logging
from typing import Any, Dict, List, Optional
from dataclasses import dataclass, field
from datetime import datetime

from ...mcp.client.mcp_client import MCPClient

logger = logging.getLogger(__name__)


@dataclass
class InvestigationResult:
    """Result of fraud investigation."""
    case_id: str
    risk_level: str  # low, medium, high, critical
    summary: str
    evidence: List[Dict[str, Any]] = field(default_factory=list)
    patterns_found: List[str] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)
    confidence: float = 0.0
    investigated_at: datetime = field(default_factory=datetime.utcnow)


class FraudInvestigationAgent:
    """
    AI agent for fraud investigation.
    
    Automates fraud case investigation by:
    - Analyzing transaction patterns
    - Gathering evidence from multiple sources
    - Identifying related accounts
    - Making disposition recommendations
    
    Example:
        ```python
        agent = FraudInvestigationAgent(mcp_client)
        
        result = await agent.investigate(
            account_id="acc_123",
            trigger_transaction="tx_456"
        )
        ```
    """
    
    def __init__(self, mcp_client: MCPClient):
        """
        Initialize fraud investigation agent.
        
        Args:
            mcp_client: MCP client for data access
        """
        self.mcp_client = mcp_client
    
    async def investigate(
        self,
        account_id: str,
        trigger_transaction: Optional[str] = None,
        days_to_analyze: int = 30,
    ) -> InvestigationResult:
        """
        Investigate potential fraud.
        
        Args:
            account_id: Account to investigate
            trigger_transaction: Transaction that triggered investigation
            days_to_analyze: Days of history to analyze
            
        Returns:
            Investigation result
        """
        evidence = []
        patterns = []
        recommendations = []
        
        # Get transaction history
        transactions = await self.mcp_client.transaction.get_by_account(
            context={},
            account_id=account_id,
            days=days_to_analyze,
        )
        
        evidence.append({
            "type": "transaction_history",
            "count": len(transactions),
            "period_days": days_to_analyze,
        })
        
        # Analyze velocity
        velocity_analysis = self._analyze_velocity(transactions)
        if velocity_analysis.get("anomaly_detected"):
            patterns.append("unusual_velocity")
            evidence.append({
                "type": "velocity_anomaly",
                "details": velocity_analysis,
            })
        
        # Analyze device patterns
        devices = await self.mcp_client.device.get_account_devices(
            context={},
            account_id=account_id,
        )
        
        if len(devices) > 3:
            patterns.append("multiple_devices")
        
        # Check risk score history
        risk_history = await self.mcp_client.fraud.get_risk_history(
            context={},
            account_id=account_id,
            days=days_to_analyze,
        )
        
        high_risk_count = sum(1 for r in risk_history if r.get("score", 0) > 70)
        if high_risk_count > 2:
            patterns.append("repeated_high_risk")
            recommendations.append("Review account for ongoing suspicious activity")
        
        # Determine risk level
        risk_level = self._determine_risk_level(patterns, evidence)
        
        # Generate summary
        summary = self._generate_summary(account_id, patterns, risk_level)
        
        return InvestigationResult(
            case_id=f"CASE-{account_id}-{datetime.utcnow().strftime('%Y%m%d%H%M%S')}",
            risk_level=risk_level,
            summary=summary,
            evidence=evidence,
            patterns_found=patterns,
            recommendations=recommendations,
            confidence=0.8 if patterns else 0.5,
        )
    
    async def analyze_network(
        self,
        account_id: str,
        depth: int = 2,
    ) -> Dict[str, Any]:
        """
        Analyze network of related accounts.
        
        Args:
            account_id: Starting account
            depth: Network analysis depth
            
        Returns:
            Network analysis results
        """
        # Get transaction counterparties
        transactions = await self.mcp_client.transaction.get_by_account(
            context={},
            account_id=account_id,
            days=90,
        )
        
        # Extract unique counterparties
        counterparties = set()
        for tx in transactions:
            if tx.get("recipient_id"):
                counterparties.add(tx["recipient_id"])
        
        return {
            "account_id": account_id,
            "counterparties": list(counterparties),
            "counterparty_count": len(counterparties),
            "depth": depth,
        }
    
    def _analyze_velocity(self, transactions: List[Dict]) -> Dict[str, Any]:
        """Analyze transaction velocity."""
        if not transactions:
            return {"anomaly_detected": False}
        
        # Simple velocity check
        daily_counts = {}
        for tx in transactions:
            date = tx.get("created_at", "")[:10]
            daily_counts[date] = daily_counts.get(date, 0) + 1
        
        avg_daily = sum(daily_counts.values()) / len(daily_counts) if daily_counts else 0
        max_daily = max(daily_counts.values()) if daily_counts else 0
        
        return {
            "anomaly_detected": max_daily > avg_daily * 3 and max_daily > 5,
            "average_daily": avg_daily,
            "max_daily": max_daily,
        }
    
    def _determine_risk_level(
        self,
        patterns: List[str],
        evidence: List[Dict],
    ) -> str:
        """Determine overall risk level."""
        score = len(patterns) * 20 + len(evidence) * 10
        
        if score >= 70:
            return "critical"
        elif score >= 50:
            return "high"
        elif score >= 30:
            return "medium"
        return "low"
    
    def _generate_summary(
        self,
        account_id: str,
        patterns: List[str],
        risk_level: str,
    ) -> str:
        """Generate investigation summary."""
        if not patterns:
            return f"No suspicious patterns detected for account {account_id}."
        
        return (
            f"Investigation of account {account_id} identified "
            f"{len(patterns)} suspicious patterns: {', '.join(patterns)}. "
            f"Overall risk level: {risk_level.upper()}."
        )
