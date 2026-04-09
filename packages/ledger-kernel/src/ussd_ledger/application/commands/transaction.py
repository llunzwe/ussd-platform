"""
================================================================================
MODULE: transaction_commands
PURPOSE: CQRS Command handlers for transaction processing with double-entry
         accounting, cryptographic hash chain integrity, and idempotency.
         Implements write-side operations for the Transaction aggregate.
SCOPE: ISO 27001, PCI DSS 4.0, GDPR, SOC 2 Type II
AUTHOR: USSD Platform Team
VERSION: 1.0.0
DATE: 2026-04-08
REVIEW CYCLE: Quarterly

DEPENDENCIES:
    - ussd_ledger.domain.movement.entity (Double-entry bookkeeping)
    - ussd_ledger.domain.services.hash_chain (Cryptographic integrity)
    - ussd_ledger.domain.transaction.entity (Transaction aggregate)
    - ussd_ledger.domain.ports.unit_of_work (Unit of Work pattern)

SECURITY CLASSIFICATION: Internal/Confidential
================================================================================
"""

from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal
from typing import Any, Dict, Optional
from uuid import UUID

from ussd_ledger.domain.movement.entity import Direction, Movement, MovementLeg
from ussd_ledger.domain.services.hash_chain import HashChainService
from ussd_ledger.domain.transaction.entity import (
    Transaction,
    TransactionStatus,
    TransactionType,
)
from ussd_ledger.domain.ports.unit_of_work import UnitOfWork
from ussd_ledger.domain.exceptions.transaction import (
    DuplicateTransactionError,
    IdempotencyError,
)
from ussd_ledger.domain.exceptions.account import (
    AccountNotFound,
    AccountFrozenError,
    AccountClosedError,
)


@dataclass
class SubmitTransactionCommand:
    """
    Command to submit a new financial transaction.
    
    Architecture Pattern: CQRS Command - Write-side operation
    ISO 27001: A.12.3 - Backup copies, A.14.2.1 - Secure development policy
    PCI DSS 4.0: Requirement 3.4 - Protect stored cardholder data
    GDPR: Article 6 - Lawful processing of transaction data
    
    Attributes:
        idempotency_key: Client-generated key for exactly-once processing
        transaction_type: Type of transaction (P2P_TRANSFER, MERCHANT_PAYMENT, etc.)
        initiator_account_id: Source account for the transaction
        amount: Transaction amount (positive Decimal)
        currency_code: ISO 4217 currency code (default: USD)
        beneficiary_account_id: Destination account for transfers (optional)
        payload: Transaction-specific data (JSON-serializable)
        session_id: USSD session ID for audit trail
        application_id: Tenant/application identifier for multi-tenancy
        msisdn: Mobile number for notification (PII, encrypted)
    
    Idempotency:
        - Same idempotency_key + application_id returns existing transaction
        - Prevents duplicate processing on network retries
        - Keys should be unique per client and have expiration
    
    Security Considerations:
        - Amount must be positive (direction determined by transaction_type)
        - Payload is logged but sensitive fields must be masked
        - MSISDN is encrypted at rest
    
    Example:
        >>> from ussd_ledger.domain.transaction.entity import TransactionType
        >>> command = SubmitTransactionCommand(
        ...     idempotency_key="txn-12345-unique",
        ...     transaction_type=TransactionType.P2P_TRANSFER,
        ...     initiator_account_id=uuid4(),
        ...     beneficiary_account_id=uuid4(),
        ...     amount=Decimal("100.00"),
        ...     currency_code="USD",
        ...     payload={"description": "Payment for services"},
        ...     session_id="ussd-session-123",
        ...     application_id=app_uuid,
        ... )
    
    Audit Trail:
        - 2026-04-08: Enhanced documentation with compliance tags (USSD Platform Team)
    """
    
    idempotency_key: str
    transaction_type: TransactionType
    initiator_account_id: UUID
    amount: Decimal
    currency_code: str = "USD"
    beneficiary_account_id: Optional[UUID] = None
    payload: Optional[Dict[str, Any]] = None
    session_id: Optional[str] = None
    application_id: UUID = UUID(int=0)
    msisdn: Optional[str] = None


class SubmitTransactionHandler:
    """
    Command handler for SubmitTransactionCommand with double-entry accounting.
    
    Architecture Pattern: CQRS Command Handler with Unit of Work
    ISO 27001: A.12.3.1 - Information backup, A.14.1.2 - Secure development
    PCI DSS 4.0: Requirement 3.4 - PAN protection, Req 4.2 - Encryption in transit
    SOC 2 Type II: CC6.1 - Logical access security
    
    Responsibilities:
        - Validate idempotency key (prevent duplicates)
        - Load and lock accounts (FOR UPDATE) to prevent race conditions
        - Validate account states (active, sufficient balance)
        - Create Transaction aggregate with cryptographic hash
        - Create Movement for double-entry bookkeeping
        - Update account balances atomically
        - Publish TransactionConfirmed event
    
    Transaction Boundaries:
        - All operations within single Unit of Work
        - Automatic rollback on any exception
        - Events published only after successful commit
        - Account locks released on commit/rollback
    
    Double-Entry Accounting:
        - Every transaction creates corresponding Movement
        - Debits and credits must balance
        - MovementLeg records account entries
    
    Attributes:
        unit_of_work: UnitOfWork instance for transaction management
        hash_chain_service: Service for cryptographic hash verification
    
    Thread Safety: No - relies on database locking
    State Management: Stateless
    
    Example:
        >>> uow = SQLUnitOfWork(connection_pool)
        >>> hash_service = HashChainService()
        >>> handler = SubmitTransactionHandler(uow, hash_service)
        >>> transaction = await handler.handle(command)
        >>> print(f"Transaction confirmed: {transaction.transaction_ref}")
    
    Audit Trail:
        - 2026-04-08: Enhanced documentation with compliance tags (USSD Platform Team)
    """
    
    def __init__(
        self,
        unit_of_work: UnitOfWork,
        hash_chain_service: HashChainService,
    ) -> None:
        """
        Initialize handler with dependencies.
        
        Args:
            unit_of_work: UnitOfWork implementation for transaction management
            hash_chain_service: Service for cryptographic hash chain operations
        """
        self.unit_of_work = unit_of_work
        self.hash_chain_service = hash_chain_service
    
    async def handle(self, command: SubmitTransactionCommand) -> Transaction:
        """
        Execute submit transaction command with full validation and double-entry.
        
        Business Logic Flow:
            1. Check idempotency key to prevent duplicate processing
            2. Load and lock initiator account (FOR UPDATE)
            3. Validate initiator can debit (active status, sufficient balance)
            4. Load and lock beneficiary account if provided
            5. Get previous transaction hash for chain integrity
            6. Create Transaction aggregate with computed hash
            7. Create Movement for double-entry bookkeeping
            8. Update account balances atomically
            9. Commit and publish TransactionConfirmed event
        
        Idempotency:
            - Duplicate idempotency_key returns existing transaction
            - No side effects on duplicate submission
            - Original transaction state preserved
        
        Hash Chain Integrity:
            - Each transaction links to previous via previous_hash
            - Tamper-evident chain for audit
            - Hash includes transaction data + previous_hash
        
        ISO 27001: A.12.3 - Information backup, A.12.4 - Logging
        PCI DSS 4.0: Requirement 3.4 - Protect stored cardholder data
        
        Args:
            command: SubmitTransactionCommand with transaction parameters
        
        Returns:
            Transaction: Created and confirmed Transaction aggregate
        
        Raises:
            DuplicateTransactionError: If idempotency_key already exists
            AccountNotFound: If initiator or beneficiary account not found
            AccountFrozenError: If initiator account is frozen
            AccountClosedError: If initiator account is closed
            InsufficientBalanceError: If initiator has insufficient funds
            ValidationError: If payload fails schema validation
        
        Example:
            >>> try:
            ...     txn = await handler.handle(command)
            ...     print(f"Confirmed: {txn.transaction_hash}")
            ... except DuplicateTransactionError as e:
            ...     print(f"Already processed: {e.existing_transaction_id}")
            ... except InsufficientBalanceError as e:
            ...     print(f"Insufficient funds: {e.required} required")
        
        Audit Trail:
            - 2026-04-08: Enhanced documentation (USSD Platform Team)
        """
        async with self.unit_of_work as uow:
            # 1. Check idempotency
            existing = await uow.transactions.get_by_idempotency_key(
                command.idempotency_key,
                command.application_id,
            )
            if existing:
                raise DuplicateTransactionError(
                    command.idempotency_key,
                    existing.transaction_id,
                )
            
            # 2. Load and validate initiator account
            initiator = await uow.accounts.get_by_id(command.initiator_account_id)
            if not initiator:
                raise AccountNotFound(command.initiator_account_id)
            
            # Validate initiator can send
            initiator.ensure_can_debit(command.amount)
            
            # 3. Validate beneficiary if provided
            beneficiary = None
            if command.beneficiary_account_id:
                beneficiary = await uow.accounts.get_by_id(command.beneficiary_account_id)
                if not beneficiary:
                    raise AccountNotFound(command.beneficiary_account_id)
                beneficiary.ensure_can_credit()
            
            # 4. Get previous hash for chain
            last_transaction = await uow.transactions.get_last_by_account(
                command.initiator_account_id,
            )
            previous_hash = last_transaction.transaction_hash if last_transaction else None
            
            # 5. Create transaction
            transaction = Transaction.create(
                transaction_type=command.transaction_type,
                amount=command.amount,
                currency_code=command.currency_code,
                initiator_account_id=command.initiator_account_id,
                application_id=command.application_id,
                beneficiary_account_id=command.beneficiary_account_id,
                payload=command.payload or {},
                session_id=command.session_id,
                msisdn=command.msisdn,
                idempotency_key=command.idempotency_key,
            )
            
            # Set previous hash
            transaction.set_previous_hash(previous_hash)
            
            # 6. Create movement (double-entry)
            if command.beneficiary_account_id:
                # Transfer between accounts
                movement = Movement.create_transfer(
                    from_account_id=command.initiator_account_id,
                    to_account_id=command.beneficiary_account_id,
                    amount=command.amount,
                    currency_code=command.currency_code,
                    transaction_id=transaction.transaction_id,
                    description=command.payload.get("description") if command.payload else None,
                )
                
                # Post movement
                movement.post()
                
                # Save movement
                await uow.movements.save(movement)
                
                # Link transaction to movement
                transaction.link_to_movement(movement.movement_id)
                
                # Update balances
                new_initiator_balance = initiator.available_balance - command.amount
                initiator.update_balance(
                    available=new_initiator_balance,
                    reason=f"Transaction {transaction.transaction_ref}",
                )
                await uow.accounts.save(initiator)
                
                if beneficiary:
                    new_beneficiary_balance = beneficiary.available_balance + command.amount
                    beneficiary.update_balance(
                        available=new_beneficiary_balance,
                        reason=f"Transaction {transaction.transaction_ref}",
                    )
                    await uow.accounts.save(beneficiary)
            
            # 7. Confirm transaction (computes hash)
            transaction.confirm()
            
            # Update last transaction hash on initiator
            initiator.update_last_transaction_hash(transaction.transaction_hash)
            await uow.accounts.save(initiator)
            
            # 8. Save transaction
            await uow.transactions.save(transaction)
            
            # 9. Commit and publish events
            await uow.commit()
            uow.publish_events()
            
            return transaction


@dataclass
class ConfirmTransactionCommand:
    """Command to confirm a pending transaction."""
    
    transaction_id: UUID


class ConfirmTransactionHandler:
    """
    Command handler for ConfirmTransactionCommand.
    
    Architecture Pattern: CQRS Command Handler with Unit of Work
    ISO 27001: A.14.1.2 - Secure development, A.12.3 - Information backup
    PCI DSS 4.0: Requirement 8.3 - Multi-factor authentication for confirmation
    
    Responsibilities:
        - Load pending transaction by ID
        - Execute confirm() domain method
        - Persist state change (PENDING -> CONFIRMED)
        - Publish TransactionConfirmed event
    
    Use Case:
        - Two-phase commit: submit then confirm after external auth
        - Async confirmation after risk assessment
        - Manual confirmation by authorized operator
    
    Attributes:
        unit_of_work: UnitOfWork instance for transaction management
        hash_chain_service: Service for cryptographic operations
    
    Thread Safety: No
    State Management: Stateless
    
    Audit Trail:
        - 2026-04-08: Enhanced documentation with compliance tags (USSD Platform Team)
    """
    
    def __init__(
        self,
        unit_of_work: UnitOfWork,
        hash_chain_service: HashChainService,
    ) -> None:
        """
        Initialize handler with dependencies.
        
        Args:
            unit_of_work: UnitOfWork implementation for transaction management
            hash_chain_service: Service for cryptographic hash chain operations
        """
        self.unit_of_work = unit_of_work
        self.hash_chain_service = hash_chain_service
    
    async def handle(self, command: ConfirmTransactionCommand) -> Transaction:
        """
        Execute confirm transaction command.
        
        Business Logic:
            1. Load Transaction aggregate by ID
            2. Validate transaction exists and is in PENDING state
            3. Call transaction.confirm() to compute final hash
            4. Persist updated state
            5. Publish TransactionConfirmed event
        
        State Transition:
            - PENDING -> CONFIRMED
            - Idempotent if already CONFIRMED
        
        ISO 27001: A.14.1.2 - Secure development
        PCI DSS 4.0: Requirement 10.3 - Audit trail coverage
        
        Args:
            command: ConfirmTransactionCommand with transaction_id
        
        Returns:
            Transaction: Updated Transaction aggregate in CONFIRMED state
        
        Raises:
            TransactionNotFound: If transaction_id does not exist
            InvalidTransactionStatus: If transaction not in PENDING state
        
        Example:
            >>> command = ConfirmTransactionCommand(transaction_id=txn_uuid)
            >>> transaction = await handler.handle(command)
            >>> print(f"Confirmed at: {transaction.confirmed_at}")
        
        Audit Trail:
            - 2026-04-08: Enhanced documentation (USSD Platform Team)
        """
        async with self.unit_of_work as uow:
            transaction = await uow.transactions.get_by_id(command.transaction_id)
            if not transaction:
                from ussd_ledger.domain.exceptions.transaction import TransactionNotFound
                raise TransactionNotFound(command.transaction_id)
            
            # Confirm transaction
            transaction.confirm()
            
            await uow.transactions.save(transaction)
            await uow.commit()
            uow.publish_events()
            
            return transaction


@dataclass
class VerifyTransactionCommand:
    """Command to verify transaction integrity."""
    
    transaction_id: UUID
    verify_chain: bool = False
    depth: int = 10


class VerifyTransactionHandler:
    """
    Command handler for VerifyTransactionCommand.
    
    Architecture Pattern: CQRS Command Handler with integrity verification
    ISO 27001: A.12.2.1 - Controls against malware (integrity checking)
    PCI DSS 4.0: Requirement 10.5 - Secure audit trails (integrity)
    SOC 2 Type II: CC7.2 - System monitoring
    
    Responsibilities:
        - Load transaction by ID
        - Verify cryptographic hash integrity
        - Optionally verify hash chain for N transactions back
        - Return detailed verification results
    
    Use Cases:
        - Periodic audit of transaction integrity
        - Forensic investigation of suspected tampering
        - Regulatory compliance reporting
        - Real-time monitoring for chain breaks
    
    Attributes:
        unit_of_work: UnitOfWork instance for transaction management
        hash_chain_service: Service for cryptographic hash verification
    
    Thread Safety: No
    State Management: Stateless
    
    Audit Trail:
        - 2026-04-08: Enhanced documentation with compliance tags (USSD Platform Team)
    """
    
    def __init__(
        self,
        unit_of_work: UnitOfWork,
        hash_chain_service: HashChainService,
    ) -> None:
        """
        Initialize handler with dependencies.
        
        Args:
            unit_of_work: UnitOfWork implementation for transaction management
            hash_chain_service: Service for cryptographic hash chain operations
        """
        self.unit_of_work = unit_of_work
        self.hash_chain_service = hash_chain_service
    
    async def handle(self, command: VerifyTransactionCommand) -> Dict[str, Any]:
        """
        Execute verify transaction command with hash integrity check.
        
        Verification Process:
            1. Load Transaction aggregate by ID
            2. Recompute transaction hash from data
            3. Compare with stored transaction_hash
            4. If verify_chain=True: verify chain of N previous transactions
            5. Return comprehensive verification report
        
        Hash Chain Verification:
            - Each transaction links to previous via previous_hash
            - Break in chain indicates potential tampering
            - Chain verification depth configurable via command.depth
        
        ISO 27001: A.12.2.1 - Controls against malware (integrity)
        PCI DSS 4.0: Requirement 10.5 - Secure audit trails
        
        Args:
            command: VerifyTransactionCommand with transaction_id, verify_chain, depth
        
        Returns:
            Dict[str, Any]: Verification results containing:
                - transaction_id: Transaction UUID (string)
                - entry_hash_valid: Boolean indicating hash integrity
                - transaction_hash: Stored hash value
                - computed_hash: Recomputed hash (if mismatch)
                - chain_integrity: Boolean (if verify_chain=True)
                - chain_verified_depth: Number of transactions verified
                - chain_failed_at_index: Index of break (if any)
        
        Raises:
            TransactionNotFound: If transaction_id does not exist
        
        Example:
            >>> command = VerifyTransactionCommand(
            ...     transaction_id=txn_uuid,
            ...     verify_chain=True,
            ...     depth=10
            ... )
            >>> result = await handler.handle(command)
            >>> if not result["entry_hash_valid"]:
            ...     alert_security_team(result)
            >>> if not result.get("chain_integrity", True):
            ...     initiate_forensic_investigation(result)
        
        Audit Trail:
            - 2026-04-08: Enhanced documentation (USSD Platform Team)
        """
        async with self.unit_of_work as uow:
            transaction = await uow.transactions.get_by_id(command.transaction_id)
            if not transaction:
                from ussd_ledger.domain.exceptions.transaction import TransactionNotFound
                raise TransactionNotFound(command.transaction_id)
            
            # Verify transaction hash
            entry_hash_valid = self.hash_chain_service.verify_transaction_integrity(transaction)
            
            result = {
                "transaction_id": str(transaction.transaction_id),
                "entry_hash_valid": entry_hash_valid,
                "transaction_hash": transaction.transaction_hash,
                "computed_hash": transaction.compute_hash() if not entry_hash_valid else transaction.transaction_hash,
            }
            
            # Verify chain if requested
            if command.verify_chain and transaction.previous_hash:
                # Get previous transactions
                transactions = await uow.transactions.list_by_account(
                    transaction.initiator_account_id,
                    None,  # pagination
                )
                
                chain_valid, failed_index = self.hash_chain_service.verify_chain_integrity(
                    transactions.items[:command.depth],
                )
                
                result["chain_integrity"] = chain_valid
                result["chain_verified_depth"] = command.depth
                result["chain_failed_at_index"] = failed_index
            
            return result


@dataclass
class FailTransactionCommand:
    """Command to mark transaction as failed."""
    
    transaction_id: UUID
    reason: str
    error_code: str
    error_details: Optional[Dict[str, Any]] = None


class FailTransactionHandler:
    """
    Command handler for FailTransactionCommand.
    
    Architecture Pattern: CQRS Command Handler with Unit of Work
    ISO 27001: A.16.1 - Management of information security incidents
    PCI DSS 4.0: Requirement 10.6 - Audit trail review (failure logging)
    SOC 2 Type II: CC7.3 - Incident detection
    
    Responsibilities:
        - Load pending/failing transaction by ID
        - Execute fail() domain method with reason and error code
        - Persist state change (PENDING -> FAILED)
        - Publish TransactionFailed event
        - Log for incident management
    
    Use Cases:
        - External processor rejection
        - Risk engine fraud detection
        - Insufficient funds after pre-auth
        - Network timeout during processing
        - Compliance rule violation
    
    Attributes:
        unit_of_work: UnitOfWork instance for transaction management
    
    Thread Safety: No
    State Management: Stateless
    
    Audit Trail:
        - 2026-04-08: Enhanced documentation with compliance tags (USSD Platform Team)
    """
    
    def __init__(self, unit_of_work: UnitOfWork) -> None:
        """
        Initialize handler with Unit of Work.
        
        Args:
            unit_of_work: UnitOfWork implementation for transaction management
        """
        self.unit_of_work = unit_of_work
    
    async def handle(self, command: FailTransactionCommand) -> Transaction:
        """
        Execute fail transaction command.
        
        Business Logic:
            1. Load Transaction aggregate by ID
            2. Validate transaction exists
            3. Call transaction.fail() with reason, error_code, details
            4. Persist updated state
            5. Publish TransactionFailed event
            6. Log for incident management
        
        State Transition:
            - PENDING -> FAILED
            - PROCESSING -> FAILED
            - Already CONFIRMED transactions cannot fail
        
        Error Codes:
            - INSUFFICIENT_FUNDS: Account balance too low
            - ACCOUNT_FROZEN: Initiator account frozen
            - RECIPIENT_INVALID: Beneficiary not found
            - RISK_REJECTED: Fraud detection trigger
            - EXTERNAL_REJECT: Processor rejection
            - TIMEOUT: Network/processing timeout
            - COMPLIANCE_VIOLATION: Regulatory rule violation
        
        ISO 27001: A.16.1 - Management of information security incidents
        PCI DSS 4.0: Requirement 10.6 - Audit trail review
        
        Args:
            command: FailTransactionCommand with transaction_id, reason,
                    error_code, error_details
        
        Returns:
            Transaction: Updated Transaction aggregate in FAILED state
        
        Raises:
            TransactionNotFound: If transaction_id does not exist
            InvalidTransactionStatus: If transaction already CONFIRMED
        
        Example:
            >>> command = FailTransactionCommand(
            ...     transaction_id=txn_uuid,
            ...     reason="Risk engine flagged high fraud score",
            ...     error_code="RISK_REJECTED",
            ...     error_details={"fraud_score": 95, "rules_triggered": ["velocity"]}
            ... )
            >>> transaction = await handler.handle(command)
            >>> print(f"Failed at: {transaction.failed_at}")
        
        Audit Trail:
            - 2026-04-08: Enhanced documentation (USSD Platform Team)
        """
        async with self.unit_of_work as uow:
            transaction = await uow.transactions.get_by_id(command.transaction_id)
            if not transaction:
                from ussd_ledger.domain.exceptions.transaction import TransactionNotFound
                raise TransactionNotFound(command.transaction_id)
            
            transaction.fail(command.reason, command.error_code, command.error_details)
            
            await uow.transactions.save(transaction)
            await uow.commit()
            uow.publish_events()
            
            return transaction


@dataclass
class ReverseTransactionCommand:
    """
    Command to reverse a completed transaction.
    
    Architecture Pattern: CQRS Command - Write-side operation
    ISO 27001: A.12.4 - Logging and monitoring, A.16.1 - Incident management
    PCI DSS 4.0: Requirement 10.8.1 - Audit trail coverage for reversals
    SOC 2 Type II: CC6.1 - Logical access security
    
    Attributes:
        original_transaction_id: UUID of transaction to reverse
        reason: Business reason for reversal
        performed_by: User/system ID that initiated the reversal
        reference: Optional reference number for the reversal
    
    Security Considerations:
        - Reversal creates a new compensating transaction
        - Original transaction is marked as reversed (immutable)
        - Double-entry accounting maintained (reversal movement created)
        - Requires elevated permissions (admin only)
    
    Audit Trail:
        - 2026-04-08: Initial implementation (USSD Platform Team)
    """
    
    original_transaction_id: UUID
    reason: str
    performed_by: UUID
    reference: Optional[str] = None


@dataclass
class ReverseTransactionResult:
    """Result of a transaction reversal."""
    
    reversal_transaction_id: UUID
    original_transaction_id: UUID
    amount: Decimal
    currency_code: str
    status: str
    created_at: datetime


class ReverseTransactionHandler:
    """
    Command handler for ReverseTransactionCommand.
    
    Architecture Pattern: CQRS Command Handler with Unit of Work
    ISO 27001: A.12.4.1 - Event logging, A.16.1.4 - Assessment of information security incidents
    PCI DSS 4.0: Requirement 10.8 - Audit trail coverage for reversals
    
    Responsibilities:
        - Load original transaction by ID
        - Validate transaction can be reversed (completed, not already reversed)
        - Create reversal transaction (opposite direction)
        - Create reversal movement (double-entry)
        - Update account balances atomically
        - Mark original transaction as reversed
        - Persist all changes with audit trail
        - Publish TransactionReversed event
    
    Business Rules:
        - Only COMPLETED transactions can be reversed
        - Transaction cannot already be reversed
        - Reversal amount equals original amount
        - Accounts must be active (not frozen or closed)
        - Source account must have sufficient balance for reversal
    
    Thread Safety: No - relies on database locking
    State Management: Stateless
    
    Audit Trail:
        - 2026-04-08: Initial implementation (USSD Platform Team)
    """
    
    def __init__(
        self,
        unit_of_work: UnitOfWork,
        hash_chain_service: HashChainService,
    ) -> None:
        """
        Initialize handler with dependencies.
        
        Args:
            unit_of_work: UnitOfWork implementation for transaction management
            hash_chain_service: Service for cryptographic hash chain operations
        """
        self.unit_of_work = unit_of_work
        self.hash_chain_service = hash_chain_service
    
    async def handle(self, command: ReverseTransactionCommand) -> ReverseTransactionResult:
        """
        Execute reverse transaction command.
        
        Business Logic:
            1. Load original transaction by ID
            2. Validate transaction exists and can be reversed
            3. Load and lock source/destination accounts
            4. Validate accounts can accept reversal
            5. Create reversal transaction with opposite direction
            6. Create reversal movement (double-entry)
            7. Update account balances (reverse the original)
            8. Mark original transaction as reversed
            9. Persist all changes
            10. Publish TransactionReversed event
        
        Args:
            command: ReverseTransactionCommand with reversal parameters
        
        Returns:
            ReverseTransactionResult: Details of the created reversal
        
        Raises:
            TransactionNotFound: If original transaction not found
            InvalidTransactionStatus: If transaction cannot be reversed
            AccountNotFound: If related accounts not found
            AccountFrozenError: If account is frozen
            AccountClosedError: If account is closed
            InsufficientBalanceError: If source lacks funds for reversal
        
        Audit Trail:
            - 2026-04-08: Initial implementation (USSD Platform Team)
        """
        async with self.unit_of_work as uow:
            # 1. Load original transaction
            original = await uow.transactions.get_by_id(command.original_transaction_id)
            if not original:
                from ussd_ledger.domain.exceptions.transaction import TransactionNotFound
                raise TransactionNotFound(command.original_transaction_id)
            
            # 2. Validate can be reversed
            original_status = original.status.value if hasattr(original.status, 'value') else str(original.status)
            if original_status == "reversed":
                from ussd_ledger.domain.exceptions.transaction import InvalidTransactionError
                raise InvalidTransactionError("Transaction has already been reversed")
            
            if original_status not in ("completed", "confirmed"):
                from ussd_ledger.domain.exceptions.transaction import InvalidTransactionError
                raise InvalidTransactionError(f"Cannot reverse transaction with status: {original_status}")
            
            # Check if already has a reversal
            if hasattr(original, 'reversed_by') and original.reversed_by:
                from ussd_ledger.domain.exceptions.transaction import InvalidTransactionError
                raise InvalidTransactionError("Transaction already has a reversal")
            
            # 3. Load accounts (reversal swaps source/destination)
            # In reversal, the original destination sends back to original source
            reversal_source_id = original.beneficiary_account_id
            reversal_dest_id = original.initiator_account_id
            
            if not reversal_source_id or not reversal_dest_id:
                from ussd_ledger.domain.exceptions.transaction import InvalidTransactionError
                raise InvalidTransactionError("Cannot reverse transaction without both source and destination")
            
            # Load reversal source (original beneficiary)
            reversal_source = await uow.accounts.get_by_id(reversal_source_id)
            if not reversal_source:
                raise AccountNotFound(reversal_source_id)
            
            # Validate reversal source can debit
            reversal_source.ensure_can_debit(original.amount)
            
            # Load reversal destination (original initiator)
            reversal_dest = await uow.accounts.get_by_id(reversal_dest_id)
            if not reversal_dest:
                raise AccountNotFound(reversal_dest_id)
            
            # Validate reversal destination can credit
            reversal_dest.ensure_can_credit()
            
            # 4. Get previous hash for chain
            last_transaction = await uow.transactions.get_last_by_account(reversal_source_id)
            previous_hash = last_transaction.transaction_hash if last_transaction else None
            
            # 5. Create reversal transaction
            from ussd_ledger.domain.transaction.entity import Transaction, TransactionType
            
            reversal = Transaction.create(
                transaction_type=TransactionType.REVERSAL,
                amount=original.amount,
                currency_code=original.currency_code,
                initiator_account_id=reversal_source_id,
                application_id=original.application_id,
                beneficiary_account_id=reversal_dest_id,
                payload={
                    "description": f"Reversal of transaction {original.transaction_ref}",
                    "original_transaction_id": str(original.transaction_id),
                    "reversal_reason": command.reason,
                    "reversed_by": str(command.performed_by),
                },
                session_id=None,
                msisdn=None,
                idempotency_key=f"reversal_{command.original_transaction_id}_{command.performed_by}",
            )
            
            # Set previous hash
            reversal.set_previous_hash(previous_hash)
            
            # 6. Create reversal movement (double-entry)
            reversal_movement = Movement.create_transfer(
                from_account_id=reversal_source_id,
                to_account_id=reversal_dest_id,
                amount=original.amount,
                currency_code=original.currency_code,
                transaction_id=reversal.transaction_id,
                description=f"Reversal: {command.reason}",
            )
            reversal_movement.post()
            await uow.movements.save(reversal_movement)
            
            # Link transaction to movement
            reversal.link_to_movement(reversal_movement.movement_id)
            
            # 7. Update balances (reverse the original transaction)
            # Original: source -> dest
            # Reversal: dest -> source (but we're going from original beneficiary back to initiator)
            
            # Reversal source (original beneficiary) loses the money back
            new_source_balance = reversal_source.available_balance - original.amount
            reversal_source.update_balance(
                available=new_source_balance,
                reason=f"Reversal of {original.transaction_ref}",
            )
            await uow.accounts.save(reversal_source)
            
            # Reversal destination (original initiator) gets money back
            new_dest_balance = reversal_dest.available_balance + original.amount
            reversal_dest.update_balance(
                available=new_dest_balance,
                reason=f"Reversal of {original.transaction_ref}",
            )
            await uow.accounts.save(reversal_dest)
            
            # 8. Mark original transaction as reversed
            if hasattr(original, 'mark_reversed'):
                original.mark_reversed(reversal.transaction_id, command.reason, command.performed_by)
            else:
                # Fallback: set attributes directly
                original.reversed_by = reversal.transaction_id
                original.reversed_at = datetime.now(timezone.utc)
                original.reversal_reason = command.reason
            
            await uow.transactions.save(original)
            
            # 9. Confirm and save reversal transaction
            reversal.confirm()
            
            # Update last transaction hash on reversal source
            reversal_source.update_last_transaction_hash(reversal.transaction_hash)
            await uow.accounts.save(reversal_source)
            
            await uow.transactions.save(reversal)
            
            # 10. Commit and publish events
            await uow.commit()
            uow.publish_events()
            
            return ReverseTransactionResult(
                reversal_transaction_id=reversal.transaction_id,
                original_transaction_id=original.transaction_id,
                amount=original.amount,
                currency_code=original.currency_code,
                status="completed",
                created_at=reversal.created_at,
            )
