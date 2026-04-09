"""
Transaction Monitor Agent

Real-time transaction monitoring agent for detecting
suspicious patterns and anomalies.

Author: Eng. llunzwe
"""

import asyncio
import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Set
from collections import defaultdict, deque

from ...ml.fraud.risk_scorer import RiskScorer
from ...ml.fraud.anomaly_detector import AnomalyDetector
from ...mcp.client.mcp_client import MCPClient

logger = logging.getLogger(__name__)


@dataclass
class Alert:
    """Monitoring alert."""
    alert_id: str
    alert_type: str
    severity: str  # info, warning, critical
    transaction_id: str
    account_id: str
    description: str
    triggered_at: datetime = field(default_factory=datetime.utcnow)
    acknowledged: bool = False
    resolved: bool = False
    metadata: Dict[str, Any] = field(default_factory=dict)


class TransactionMonitorAgent:
    """
    Real-time transaction monitoring agent.
    
    Monitors:
    - Transaction velocity
    - Amount anomalies
    - Pattern deviations
    - Risk score changes
    
    Example:
        ```python
        monitor = TransactionMonitorAgent(risk_scorer, anomaly_detector, mcp_client)
        
        # Process transaction
        alert = await monitor.process_transaction(transaction)
        
        if alert and alert.severity == "critical":
            # Take immediate action
            pass
        ```
    """
    
    def __init__(
        self,
        risk_scorer: RiskScorer,
        anomaly_detector: AnomalyDetector,
        mcp_client: MCPClient,
    ):
        """
        Initialize transaction monitor.
        
        Args:
            risk_scorer: Risk scoring model
            anomaly_detector: Anomaly detection model
            mcp_client: MCP client for data access
        """
        self.risk_scorer = risk_scorer
        self.anomaly_detector = anomaly_detector
        self.mcp_client = mcp_client
        
        # Monitoring state
        self._recent_transactions: deque = deque(maxlen=10000)
        self._account_velocity: Dict[str, List[datetime]] = defaultdict(list)
        self._active_alerts: Dict[str, Alert] = {}
        
        # Thresholds
        self._velocity_threshold = 10  # transactions per minute
        self._amount_threshold = 100000  # Large amount threshold
        
        # Monitoring loop
        self._monitoring = False
        self._monitor_task: Optional[asyncio.Task] = None
    
    async def process_transaction(
        self,
        transaction: Dict[str, Any],
    ) -> Optional[Alert]:
        """
        Process a transaction for monitoring.
        
        Args:
            transaction: Transaction data
            
        Returns:
            Alert if anomaly detected
        """
        account_id = transaction.get("account_id")
        tx_id = transaction.get("transaction_id")
        amount = transaction.get("amount", 0)
        
        # Update velocity tracking
        now = datetime.utcnow()
        self._account_velocity[account_id].append(now)
        
        # Clean old velocity data
        self._account_velocity[account_id] = [
            t for t in self._account_velocity[account_id]
            if now - t < timedelta(minutes=1)
        ]
        
        # Check velocity
        velocity = len(self._account_velocity[account_id])
        if velocity > self._velocity_threshold:
            return self._create_alert(
                alert_type="velocity_spike",
                severity="warning",
                transaction_id=tx_id,
                account_id=account_id,
                description=f"High velocity: {velocity} transactions/minute",
                metadata={"velocity": velocity},
            )
        
        # Check amount
        if amount > self._amount_threshold:
            return self._create_alert(
                alert_type="large_transaction",
                severity="info",
                transaction_id=tx_id,
                account_id=account_id,
                description=f"Large transaction: {amount}",
                metadata={"amount": amount},
            )
        
        # Risk scoring
        risk_result = await self.risk_scorer.score_transaction(
            account_id=account_id,
            amount=amount,
            transaction_type=transaction.get("type", "unknown"),
            device_fingerprint=transaction.get("device_fingerprint"),
        )
        
        if risk_result.score > 80:
            return self._create_alert(
                alert_type="high_risk_score",
                severity="critical",
                transaction_id=tx_id,
                account_id=account_id,
                description=f"High risk score: {risk_result.score}",
                metadata={
                    "risk_score": risk_result.score,
                    "risk_factors": risk_result.factors,
                },
            )
        
        # Anomaly detection
        anomaly_result = await self.anomaly_detector.detect_transaction(
            account_id=account_id,
            transaction=transaction,
        )
        
        if anomaly_result.is_anomaly:
            return self._create_alert(
                alert_type="anomaly_detected",
                severity="warning",
                transaction_id=tx_id,
                account_id=account_id,
                description=anomaly_result.explanation,
                metadata={
                    "anomaly_score": anomaly_result.anomaly_score,
                    "anomaly_type": anomaly_result.anomaly_type,
                },
            )
        
        # Store transaction
        self._recent_transactions.append({
            "transaction_id": tx_id,
            "account_id": account_id,
            "timestamp": now,
            "amount": amount,
        })
        
        return None
    
    async def start_monitoring(self) -> None:
        """Start continuous monitoring loop."""
        self._monitoring = True
        self._monitor_task = asyncio.create_task(self._monitor_loop())
        logger.info("Transaction monitoring started")
    
    async def stop_monitoring(self) -> None:
        """Stop monitoring loop."""
        self._monitoring = False
        if self._monitor_task:
            self._monitor_task.cancel()
        logger.info("Transaction monitoring stopped")
    
    async def _monitor_loop(self) -> None:
        """Background monitoring loop."""
        while self._monitoring:
            try:
                # Periodic checks
                await self._check_patterns()
                await asyncio.sleep(60)  # Check every minute
            except Exception as e:
                logger.error(f"Monitoring error: {e}")
                await asyncio.sleep(10)
    
    async def _check_patterns(self) -> None:
        """Check for pattern-based anomalies."""
        # Group recent transactions by account
        account_txs = defaultdict(list)
        for tx in self._recent_transactions:
            account_txs[tx["account_id"]].append(tx)
        
        # Check each account
        for account_id, txs in account_txs.items():
            # Check for burst activity
            if len(txs) > 50:  # More than 50 transactions in window
                self._create_alert(
                    alert_type="burst_activity",
                    severity="warning",
                    transaction_id=txs[-1]["transaction_id"],
                    account_id=account_id,
                    description=f"Burst activity detected: {len(txs)} transactions",
                    metadata={"transaction_count": len(txs)},
                )
    
    def _create_alert(
        self,
        alert_type: str,
        severity: str,
        transaction_id: str,
        account_id: str,
        description: str,
        metadata: Optional[Dict] = None,
    ) -> Alert:
        """Create and store alert."""
        alert = Alert(
            alert_id=f"ALT-{datetime.utcnow().strftime('%Y%m%d%H%M%S')}-{transaction_id[:8]}",
            alert_type=alert_type,
            severity=severity,
            transaction_id=transaction_id,
            account_id=account_id,
            description=description,
            metadata=metadata or {},
        )
        
        self._active_alerts[alert.alert_id] = alert
        
        logger.warning(
            f"Alert created: {alert.alert_type} - {alert.description}"
        )
        
        return alert
    
    def get_active_alerts(
        self,
        severity: Optional[str] = None,
        account_id: Optional[str] = None,
    ) -> List[Alert]:
        """
        Get active alerts.
        
        Args:
            severity: Filter by severity
            account_id: Filter by account
            
        Returns:
            List of alerts
        """
        alerts = list(self._active_alerts.values())
        
        if severity:
            alerts = [a for a in alerts if a.severity == severity]
        
        if account_id:
            alerts = [a for a in alerts if a.account_id == account_id]
        
        return sorted(alerts, key=lambda a: a.triggered_at, reverse=True)
    
    def acknowledge_alert(self, alert_id: str) -> bool:
        """
        Acknowledge an alert.
        
        Args:
            alert_id: Alert ID
            
        Returns:
            True if acknowledged
        """
        alert = self._active_alerts.get(alert_id)
        if alert:
            alert.acknowledged = True
            return True
        return False
    
    def resolve_alert(self, alert_id: str) -> bool:
        """
        Resolve an alert.
        
        Args:
            alert_id: Alert ID
            
        Returns:
            True if resolved
        """
        alert = self._active_alerts.get(alert_id)
        if alert:
            alert.resolved = True
            return True
        return False
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get monitoring statistics."""
        total_alerts = len(self._active_alerts)
        critical = sum(1 for a in self._active_alerts.values() if a.severity == "critical")
        warning = sum(1 for a in self._active_alerts.values() if a.severity == "warning")
        unacknowledged = sum(1 for a in self._active_alerts.values() if not a.acknowledged)
        
        return {
            "total_alerts": total_alerts,
            "critical": critical,
            "warning": warning,
            "unacknowledged": unacknowledged,
            "monitored_transactions": len(self._recent_transactions),
        }
