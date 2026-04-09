"""
================================================================================
MODULE: services.hash_chain
PURPOSE: Cryptographic hash chain service for the USSD immutable ledger.
         Maintains tamper-evident chains of transactions with SHA-256
         verification and integrity checking.
SCOPE: ISO 27001 (A.10.1, A.12.4), PCI DSS 4.0 (Req 4.1, 11.4), SOC 2 Type II
AUTHOR: USSD Platform Team
VERSION: 1.0.0
DATE: 2024-04-08
REVIEW CYCLE: Quarterly

DEPENDENCIES:
    - hashlib: SHA-256 cryptographic hashing
    - typing: Type hints for transaction references
    - uuid: Account identifier support

SECURITY CLASSIFICATION: Internal/Confidential
================================================================================
"""

import hashlib
from typing import TYPE_CHECKING, List, Optional, Tuple
from uuid import UUID

if TYPE_CHECKING:
    from ussd_ledger.domain.transaction.entity import Transaction


class HashChainService:
    """
    Cryptographic hash chain service
    
    Maintains tamper-evident chain of transactions.
    Each transaction contains a hash of the previous transaction,
    creating an immutable audit trail.
    """
    
    def __init__(self, hash_algorithm: str = "SHA-256"):
        """Initialize hash chain service."""
        self.hash_algorithm = hash_algorithm
    
    def compute_transaction_hash(
        self,
        transaction: "Transaction",
        previous_hash: Optional[str] = None,
    ) -> str:
        """
        Compute hash for a transaction.
        
        The hash includes:
        - Transaction ID
        - Previous hash (for chain continuity)
        - Transaction data (amount, accounts, etc.)
        - Timestamp
        
        This creates a tamper-evident chain where modifying
        any historical transaction breaks the chain.
        """
        import json
        
        # Build hash data
        hash_data = {
            "transaction_id": str(transaction.transaction_id),
            "transaction_ref": transaction.transaction_ref,
            "transaction_type": transaction.transaction_type.value,
            "amount": str(transaction.amount),
            "currency_code": transaction.currency_code,
            "initiator_account_id": str(transaction.initiator_account_id) if transaction.initiator_account_id else None,
            "beneficiary_account_id": str(transaction.beneficiary_account_id) if transaction.beneficiary_account_id else None,
            "application_id": str(transaction.application_id) if transaction.application_id else None,
            "previous_hash": previous_hash,
            "payload": transaction._canonicalize_payload(),
            "created_at": transaction.created_at.isoformat(),
        }
        
        # Create canonical JSON representation
        canonical = json.dumps(hash_data, sort_keys=True, separators=(",", ":"))
        
        # Compute hash
        if self.hash_algorithm == "SHA-256":
            return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        else:
            raise ValueError(f"Unsupported hash algorithm: {self.hash_algorithm}")
    
    def verify_transaction_integrity(
        self,
        transaction: "Transaction",
    ) -> bool:
        """
        Verify a transaction's hash integrity.
        
        Recomputes the hash and compares with stored value.
        """
        if not transaction.transaction_hash:
            return False
        
        computed = self.compute_transaction_hash(
            transaction,
            transaction.previous_hash,
        )
        return computed == transaction.transaction_hash
    
    def verify_chain_integrity(
        self,
        transactions: List["Transaction"],
    ) -> Tuple[bool, Optional[int]]:
        """
        Verify hash chain integrity across multiple transactions.
        
        Each transaction's previous_hash should match the
        transaction_hash of the previous transaction in the list.
        
        Returns:
            Tuple of (is_valid, first_invalid_index)
            If valid, first_invalid_index is None
        """
        if len(transactions) < 2:
            return True, None
        
        for i in range(1, len(transactions)):
            current = transactions[i]
            previous = transactions[i - 1]
            
            # Check chain link
            if current.previous_hash != previous.transaction_hash:
                return False, i
            
            # Verify individual transaction integrity
            if not self.verify_transaction_integrity(current):
                return False, i
        
        return True, None
    
    def verify_account_chain(
        self,
        transactions: List["Transaction"],
        account_id: UUID,
    ) -> Tuple[bool, Optional[int]]:
        """
        Verify hash chain for transactions affecting a specific account.
        
        Filters transactions to only those affecting the account,
        then verifies the chain integrity.
        """
        account_transactions = [
            tx for tx in transactions
            if tx.affects_account(account_id)
        ]
        
        return self.verify_chain_integrity(account_transactions)
    
    def generate_genesis_hash(self) -> str:
        """Generate a genesis hash for the first transaction."""
        genesis_data = "USSD_LEDGER_GENESIS_BLOCK_" + self.hash_algorithm
        return hashlib.sha256(genesis_data.encode("utf-8")).hexdigest()


class HashChainVerificationResult:
    """Result of hash chain verification."""
    
    def __init__(
        self,
        is_valid: bool,
        verified_count: int,
        failed_at_index: Optional[int] = None,
        expected_hash: Optional[str] = None,
        actual_hash: Optional[str] = None,
    ):
        self.is_valid = is_valid
        self.verified_count = verified_count
        self.failed_at_index = failed_at_index
        self.expected_hash = expected_hash
        self.actual_hash = actual_hash
    
    def to_dict(self) -> dict:
        """Convert to dictionary."""
        return {
            "is_valid": self.is_valid,
            "verified_count": self.verified_count,
            "failed_at_index": self.failed_at_index,
            "expected_hash": self.expected_hash,
            "actual_hash": self.actual_hash,
        }
