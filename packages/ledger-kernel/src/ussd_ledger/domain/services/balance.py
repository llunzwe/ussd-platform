"""
================================================================================
MODULE: services.balance
PURPOSE: Balance computation service for the USSD ledger. Calculates account
         balances from immutable movement history with support for point-in-time
         queries, reconciliation, and balance projections.
SCOPE: ISO 27001 (A.8.1, A.12.4), PCI DSS 4.0 (Req 3, 10), SOC 2 Type II
AUTHOR: USSD Platform Team
VERSION: 1.0.0
DATE: 2024-04-08
REVIEW CYCLE: Quarterly

DEPENDENCIES:
    - dataclasses: Data structure definitions
    - decimal: Precise monetary calculations
    - uuid: Account identifier support

SECURITY CLASSIFICATION: Internal
================================================================================
"""

from dataclasses import dataclass
from decimal import Decimal
from typing import TYPE_CHECKING, List, Optional
from uuid import UUID

if TYPE_CHECKING:
    from datetime import datetime


@dataclass
class Balance:
    """Account balance representation."""
    
    account_id: UUID
    currency_code: str
    available: Decimal
    pending: Decimal
    hold: Decimal
    
    @property
    def total(self) -> Decimal:
        """Total balance including pending."""
        return self.available + self.pending
    
    @property
    def effective(self) -> Decimal:
        """Effective balance (available minus holds)."""
        return self.available - self.hold


@dataclass
class BalanceChange:
    """Balance change entry."""
    
    timestamp: "datetime"
    amount: Decimal
    direction: str  # debit or credit
    transaction_id: UUID
    description: Optional[str] = None


class BalanceService:
    """
    Balance computation service
    
    Computes balances from immutable movements.
    All balance changes are derived from the movement ledger.
    """
    
    def __init__(self):
        """Initialize balance service."""
        pass
    
    def compute_balance(
        self,
        account_id: UUID,
        movements: List["MovementLeg"],
        currency_code: str = "USD",
    ) -> Balance:
        """
        Compute current balance from movement legs.
        
        Args:
            account_id: The account to compute balance for
            movements: List of movement legs affecting the account
            currency_code: Currency code
        
        Returns:
            Balance object with computed values
        """
        available = Decimal("0")
        pending = Decimal("0")
        hold = Decimal("0")
        
        for leg in movements:
            if leg.currency_code != currency_code:
                continue
            
            if leg.direction.value == "credit":
                available += leg.amount
            else:  # debit
                available -= leg.amount
        
        # For now, pending and hold are calculated separately
        # In a full implementation, these would come from separate tables
        
        return Balance(
            account_id=account_id,
            currency_code=currency_code,
            available=available,
            pending=pending,
            hold=hold,
        )
    
    def compute_balance_at_time(
        self,
        account_id: UUID,
        movements: List["MovementLeg"],
        as_of: "datetime",
        currency_code: str = "USD",
    ) -> Balance:
        """
        Compute balance as of specific time.
        
        This replays movements up to the specified time.
        """
        # Filter movements by time
        filtered = [
            m for m in movements
            if m.created_at <= as_of  # type: ignore
        ]
        
        return self.compute_balance(account_id, filtered, currency_code)
    
    def validate_sufficient_funds(
        self,
        balance: Balance,
        amount: Decimal,
    ) -> bool:
        """Check if account has sufficient funds."""
        return balance.effective >= amount
    
    def calculate_pending_balance(
        self,
        pending_transactions: List["Transaction"],
        account_id: UUID,
    ) -> Decimal:
        """
        Calculate pending balance from pending transactions.
        
        Pending transactions affect available balance but are not yet confirmed.
        """
        pending = Decimal("0")
        
        for tx in pending_transactions:
            if tx.initiator_account_id == account_id:
                # This account is sending money
                pending -= tx.amount
            elif tx.beneficiary_account_id == account_id:
                # This account is receiving money
                pending += tx.amount
        
        return pending
    
    def get_balance_change_history(
        self,
        movements: List["MovementLeg"],
    ) -> List[BalanceChange]:
        """Get chronological list of balance changes."""
        changes = []
        
        for leg in movements:
            changes.append(BalanceChange(
                timestamp=leg.created_at,  # type: ignore
                amount=leg.amount,
                direction=leg.direction.value,
                transaction_id=leg.movement_id,  # type: ignore
            ))
        
        # Sort by timestamp
        changes.sort(key=lambda x: x.timestamp)
        
        return changes
    
    def reconcile_balance(
        self,
        computed_balance: Balance,
        stored_balance: Decimal,
    ) -> bool:
        """
        Reconcile computed balance against stored balance.
        
        Returns True if balances match, False otherwise.
        Used for integrity verification.
        """
        return computed_balance.available == stored_balance
    
    def project_balance(
        self,
        current_balance: Balance,
        scheduled_transactions: List["Transaction"],
    ) -> Balance:
        """
        Project future balance including scheduled transactions.
        
        Useful for forecasting and limit checking.
        """
        projected_available = current_balance.available
        
        for tx in scheduled_transactions:
            if tx.initiator_account_id == current_balance.account_id:
                projected_available -= tx.amount
            elif tx.beneficiary_account_id == current_balance.account_id:
                projected_available += tx.amount
        
        return Balance(
            account_id=current_balance.account_id,
            currency_code=current_balance.currency_code,
            available=projected_available,
            pending=current_balance.pending,
            hold=current_balance.hold,
        )
