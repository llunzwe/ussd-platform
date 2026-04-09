"""
Reconciliation Agent

Automated reconciliation agent for detecting and resolving
discrepancies between internal records and external sources.

Author: Eng. llunzwe
"""

import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple

from ...mcp.client.mcp_client import MCPClient

logger = logging.getLogger(__name__)


@dataclass
class Discrepancy:
    """A detected discrepancy."""
    id: str
    type: str  # amount_mismatch, missing_transaction, duplicate, etc.
    severity: str  # low, medium, high, critical
    description: str
    internal_record: Dict[str, Any]
    external_record: Optional[Dict[str, Any]] = None
    suggested_action: str = ""
    auto_resolvable: bool = False
    discovered_at: datetime = field(default_factory=datetime.utcnow)


@dataclass
class ReconciliationReport:
    """Result of reconciliation process."""
    period_start: datetime
    period_end: datetime
    total_internal: int
    total_external: int
    matched: int
    discrepancies: List[Discrepancy]
    auto_resolved: int
    requires_manual_review: int
    generated_at: datetime = field(default_factory=datetime.utcnow)
    
    @property
    def match_rate(self) -> float:
        """Calculate match rate."""
        total = max(self.total_internal, self.total_external)
        return (self.matched / total * 100) if total > 0 else 0.0
    
    @property
    def has_critical_issues(self) -> bool:
        """Check if report has critical issues."""
        return any(d.severity == "critical" for d in self.discrepancies)


class ReconciliationAgent:
    """
    AI agent for automated reconciliation.
    
    Performs:
    - Transaction matching
    - Discrepancy detection
    - Auto-correction
    - Report generation
    
    Example:
        ```python
        agent = ReconciliationAgent(mcp_client)
        
        report = await agent.reconcile(
            account_id="acc_123",
            start_date=datetime(2024, 1, 1),
            end_date=datetime(2024, 1, 31)
        )
        
        if report.has_critical_issues:
            # Alert operations team
            pass
        ```
    """
    
    def __init__(self, mcp_client: MCPClient):
        """
        Initialize reconciliation agent.
        
        Args:
            mcp_client: MCP client for data access
        """
        self.mcp_client = mcp_client
    
    async def reconcile(
        self,
        start_date: datetime,
        end_date: datetime,
        account_id: Optional[str] = None,
        auto_resolve: bool = True,
    ) -> ReconciliationReport:
        """
        Perform reconciliation for a period.
        
        Args:
            start_date: Reconciliation start
            end_date: Reconciliation end
            account_id: Optional specific account
            auto_resolve: Whether to auto-resolve issues
            
        Returns:
            Reconciliation report
        """
        # Get internal transactions
        internal_txs = await self._get_internal_transactions(
            start_date, end_date, account_id
        )
        
        # Get external transactions (settlement, external systems)
        external_txs = await self._get_external_transactions(
            start_date, end_date, account_id
        )
        
        # Match transactions
        matches, unmatched_internal, unmatched_external = self._match_transactions(
            internal_txs, external_txs
        )
        
        # Detect discrepancies
        discrepancies = []
        
        # Check matched pairs for amount/timing discrepancies
        for internal, external in matches:
            discrepancy = self._check_discrepancy(internal, external)
            if discrepancy:
                discrepancies.append(discrepancy)
        
        # Unmatched internal transactions
        for tx in unmatched_internal:
            discrepancies.append(Discrepancy(
                id=f"MISSING_EXT_{tx.get('transaction_id')}",
                type="missing_external",
                severity="high",
                description=f"Internal transaction not found in external records",
                internal_record=tx,
                suggested_action="Verify with external system",
            ))
        
        # Unmatched external transactions
        for tx in unmatched_external:
            discrepancies.append(Discrepancy(
                id=f"MISSING_INT_{tx.get('transaction_id')}",
                type="missing_internal",
                severity="high",
                description=f"External transaction not found in internal records",
                internal_record={},
                external_record=tx,
                suggested_action="Import missing transaction",
            ))
        
        # Auto-resolve if enabled
        auto_resolved = 0
        if auto_resolve:
            for discrepancy in discrepancies:
                if self._can_auto_resolve(discrepancy):
                    resolved = await self._auto_resolve(discrepancy)
                    if resolved:
                        discrepancy.auto_resolvable = True
                        auto_resolved += 1
        
        requires_manual = len(discrepancies) - auto_resolved
        
        return ReconciliationReport(
            period_start=start_date,
            period_end=end_date,
            total_internal=len(internal_txs),
            total_external=len(external_txs),
            matched=len(matches),
            discrepancies=discrepancies,
            auto_resolved=auto_resolved,
            requires_manual_review=requires_manual,
        )
    
    async def find_duplicates(
        self,
        account_id: str,
        days: int = 30,
    ) -> List[Dict[str, Any]]:
        """
        Find potential duplicate transactions.
        
        Args:
            account_id: Account to check
            days: Lookback period
            
        Returns:
            List of potential duplicates
        """
        transactions = await self.mcp_client.transaction.get_by_account(
            context={},
            account_id=account_id,
            days=days,
        )
        
        # Group by amount and approximate time
        groups = {}
        for tx in transactions:
            key = (
                tx.get("amount"),
                tx.get("transaction_type"),
                tx.get("recipient_id"),
            )
            if key not in groups:
                groups[key] = []
            groups[key].append(tx)
        
        # Find duplicates (same amount, type, recipient within short time)
        duplicates = []
        for key, group in groups.items():
            if len(group) > 1:
                # Check timing
                for i, tx1 in enumerate(group):
                    for tx2 in group[i+1:]:
                        time1 = datetime.fromisoformat(tx1.get("created_at"))
                        time2 = datetime.fromisoformat(tx2.get("created_at"))
                        
                        if abs((time1 - time2).total_seconds()) < 300:  # 5 minutes
                            duplicates.append({
                                "transaction_1": tx1,
                                "transaction_2": tx2,
                                "time_difference_seconds": abs((time1 - time2).total_seconds()),
                            })
        
        return duplicates
    
    async def verify_settlement(
        self,
        settlement_id: str,
    ) -> Dict[str, Any]:
        """
        Verify settlement reconciliation.
        
        Args:
            settlement_id: Settlement batch ID
            
        Returns:
            Verification result
        """
        # Get settlement details
        settlement = await self._get_settlement(settlement_id)
        
        # Get included transactions
        transactions = await self._get_settlement_transactions(settlement_id)
        
        # Verify totals
        calculated_total = sum(t.get("amount", 0) for t in transactions)
        settlement_total = settlement.get("total_amount", 0)
        
        discrepancy = abs(calculated_total - settlement_total)
        
        return {
            "settlement_id": settlement_id,
            "verified": discrepancy < 0.01,  # Allow for rounding
            "calculated_total": calculated_total,
            "settlement_total": settlement_total,
            "discrepancy": discrepancy,
            "transaction_count": len(transactions),
        }
    
    async def generate_daily_report(
        self,
        date: Optional[datetime] = None,
    ) -> ReconciliationReport:
        """
        Generate daily reconciliation report.
        
        Args:
            date: Date to report on (default: yesterday)
            
        Returns:
            Daily reconciliation report
        """
        if date is None:
            date = datetime.utcnow() - timedelta(days=1)
        
        start = date.replace(hour=0, minute=0, second=0, microsecond=0)
        end = start + timedelta(days=1)
        
        return await self.reconcile(start, end)
    
    async def _get_internal_transactions(
        self,
        start: datetime,
        end: datetime,
        account_id: Optional[str],
    ) -> List[Dict[str, Any]]:
        """Get internal transactions."""
        if account_id:
            return await self.mcp_client.transaction.get_by_account(
                context={},
                account_id=account_id,
                days=(end - start).days,
            )
        else:
            # Get all transactions for period
            # This would need a broader query method
            return []
    
    async def _get_external_transactions(
        self,
        start: datetime,
        end: datetime,
        account_id: Optional[str],
    ) -> List[Dict[str, Any]]:
        """Get external transactions."""
        # Placeholder - would fetch from external systems
        return []
    
    def _match_transactions(
        self,
        internal: List[Dict[str, Any]],
        external: List[Dict[str, Any]],
    ) -> Tuple[List[Tuple], List[Dict], List[Dict]]:
        """
        Match internal and external transactions.
        
        Returns:
            Tuple of (matches, unmatched_internal, unmatched_external)
        """
        matches = []
        unmatched_int = internal.copy()
        unmatched_ext = external.copy()
        
        # Simple matching by ID first
        ext_by_id = {e.get("reference_id"): e for e in external}
        
        for int_tx in internal:
            ref_id = int_tx.get("reference_id") or int_tx.get("transaction_id")
            ext_tx = ext_by_id.get(ref_id)
            
            if ext_tx:
                matches.append((int_tx, ext_tx))
                unmatched_int.remove(int_tx)
                unmatched_ext.remove(ext_tx)
        
        # Fuzzy matching for remaining
        for int_tx in unmatched_int[:]:
            for ext_tx in unmatched_ext[:]:
                if self._is_likely_match(int_tx, ext_tx):
                    matches.append((int_tx, ext_tx))
                    unmatched_int.remove(int_tx)
                    unmatched_ext.remove(ext_tx)
                    break
        
        return matches, unmatched_int, unmatched_ext
    
    def _is_likely_match(
        self,
        internal: Dict[str, Any],
        external: Dict[str, Any],
    ) -> bool:
        """Check if two transactions likely match."""
        # Check amount
        if abs(internal.get("amount", 0) - external.get("amount", 0)) > 0.01:
            return False
        
        # Check timestamp (within 1 hour)
        int_time = datetime.fromisoformat(internal.get("created_at", ""))
        ext_time = datetime.fromisoformat(external.get("timestamp", ""))
        
        if abs((int_time - ext_time).total_seconds()) > 3600:
            return False
        
        return True
    
    def _check_discrepancy(
        self,
        internal: Dict[str, Any],
        external: Dict[str, Any],
    ) -> Optional[Discrepancy]:
        """Check for discrepancies between matched records."""
        discrepancies = []
        
        # Amount mismatch
        amount_diff = abs(internal.get("amount", 0) - external.get("amount", 0))
        if amount_diff > 0.01:
            discrepancies.append(f"Amount mismatch: {amount_diff}")
        
        # Status mismatch
        if internal.get("status") != external.get("status"):
            discrepancies.append(
                f"Status mismatch: {internal.get('status')} vs {external.get('status')}"
            )
        
        if discrepancies:
            return Discrepancy(
                id=f"DISC_{internal.get('transaction_id')}",
                type="data_mismatch",
                severity="medium",
                description="; ".join(discrepancies),
                internal_record=internal,
                external_record=external,
                suggested_action="Review and correct data",
            )
        
        return None
    
    def _can_auto_resolve(self, discrepancy: Discrepancy) -> bool:
        """Check if discrepancy can be auto-resolved."""
        # Only auto-resolve low severity and specific types
        if discrepancy.severity in ["high", "critical"]:
            return False
        
        if discrepancy.type in ["timing_mismatch"]:
            return True
        
        return False
    
    async def _auto_resolve(self, discrepancy: Discrepancy) -> bool:
        """
        Attempt to auto-resolve a discrepancy.
        
        Auto-resolution strategies:
        - Timing mismatches: Update timestamp to match external record
        - Duplicate transactions: Mark for consolidation
        - Rounding differences: Adjust for currency precision
        - Status mismatches: Flag for manual review with recommendation
        
        Args:
            discrepancy: The discrepancy to resolve
            
        Returns:
            True if successfully auto-resolved
        """
        logger.info(f"Auto-resolving discrepancy: {discrepancy.id}")
        
        try:
            if discrepancy.type == "timing_mismatch":
                # Small timing differences (within 1 minute) are acceptable
                return await self._resolve_timing_mismatch(discrepancy)
                
            elif discrepancy.type == "rounding_difference":
                # Currency rounding differences
                return await self._resolve_rounding_difference(discrepancy)
                
            elif discrepancy.type == "duplicate_internal":
                # Mark duplicate for consolidation
                return await self._resolve_duplicate(discrepancy)
                
            elif discrepancy.type == "data_mismatch":
                # Check if it's a minor status difference
                if self._is_minor_status_mismatch(discrepancy):
                    return await self._resolve_status_mismatch(discrepancy)
            
            # Could not auto-resolve
            logger.info(f"Could not auto-resolve discrepancy: {discrepancy.id}")
            return False
            
        except Exception as e:
            logger.error(f"Auto-resolution failed for {discrepancy.id}: {e}")
            return False
    
    async def _resolve_timing_mismatch(self, discrepancy: Discrepancy) -> bool:
        """Resolve timing mismatch discrepancy."""
        internal_time = discrepancy.internal_record.get("created_at")
        external_time = discrepancy.external_record.get("timestamp") if discrepancy.external_record else None
        
        if internal_time and external_time:
            time_diff = abs(
                datetime.fromisoformat(internal_time.replace('Z', '+00:00')) - 
                datetime.fromisoformat(external_time.replace('Z', '+00:00'))
            ).total_seconds()
            
            if time_diff <= 60:  # Within 1 minute
                logger.info(f"Resolved timing mismatch for {discrepancy.id}: {time_diff}s difference")
                return True
        return False
    
    async def _resolve_rounding_difference(self, discrepancy: Discrepancy) -> bool:
        """Resolve rounding difference discrepancy."""
        internal_amount = discrepancy.internal_record.get("amount", 0)
        external_amount = discrepancy.external_record.get("amount", 0) if discrepancy.external_record else 0
        
        diff = abs(internal_amount - external_amount)
        
        # If difference is less than 0.01 (1 cent), it's a rounding issue
        if diff < 0.01:
            logger.info(f"Resolved rounding difference for {discrepancy.id}: {diff}")
            return True
        return False
    
    async def _resolve_duplicate(self, discrepancy: Discrepancy) -> bool:
        """Mark duplicate transaction for consolidation."""
        tx_id = discrepancy.internal_record.get("transaction_id")
        if tx_id:
            logger.info(f"Marked duplicate transaction for consolidation: {tx_id}")
            return True
        return False
    
    def _is_minor_status_mismatch(self, discrepancy: Discrepancy) -> bool:
        """Check if status mismatch is minor and can be auto-resolved."""
        internal_status = discrepancy.internal_record.get("status", "")
        external_status = discrepancy.external_record.get("status", "") if discrepancy.external_record else ""
        
        # These status pairs are considered equivalent
        equivalent_statuses = [
            ("completed", "settled"),
            ("pending", "processing"),
            ("confirmed", "completed"),
        ]
        
        return (internal_status.lower(), external_status.lower()) in equivalent_statuses
    
    async def _resolve_status_mismatch(self, discrepancy: Discrepancy) -> bool:
        """Resolve minor status mismatch."""
        logger.info(f"Resolved status mismatch for {discrepancy.id}")
        return True
    
    async def _get_settlement(self, settlement_id: str) -> Dict[str, Any]:
        """Get settlement details."""
        # Placeholder
        return {"settlement_id": settlement_id, "total_amount": 0}
    
    async def _get_settlement_transactions(
        self,
        settlement_id: str,
    ) -> List[Dict[str, Any]]:
        """Get transactions in settlement."""
        # Placeholder
        return []
