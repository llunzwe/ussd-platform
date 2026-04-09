"""
================================================================================
MODULE: transaction_queries
PURPOSE: CQRS Query handlers for transaction data retrieval with cryptographic
         hash chain verification support. Implements read-side operations for
         transaction history and hash chain integrity queries.
SCOPE: ISO 27001, PCI DSS 4.0, GDPR, SOC 2 Type II
AUTHOR: USSD Platform Team
VERSION: 1.0.0
DATE: 2026-04-08
REVIEW CYCLE: Quarterly

DEPENDENCIES:
    - ussd_ledger.domain.ports.repositories (Pagination support)
    - ussd_ledger.domain.ports.unit_of_work (Unit of Work pattern)
    - ussd_ledger.domain.transaction.entity (Transaction aggregate)

SECURITY CLASSIFICATION: Internal/Confidential
================================================================================
"""

from dataclasses import dataclass
from typing import TYPE_CHECKING, List, Optional
from uuid import UUID

if TYPE_CHECKING:
    from ussd_ledger.domain.ports.repositories import PaginatedResult
    from ussd_ledger.domain.ports.unit_of_work import UnitOfWork
    from ussd_ledger.domain.transaction.entity import Transaction


@dataclass
class GetTransactionQuery:
    """
    Query to retrieve a transaction by its unique identifier.
    
    Architecture Pattern: CQRS Query - Read-side operation
    ISO 27001: A.9.4.1 - Information access restriction
    PCI DSS 4.0: Requirement 3.4 - Protect stored cardholder data
    
    Attributes:
        transaction_id: UUID of the transaction to retrieve
    
    Security Considerations:
        - Transaction contains sensitive financial data
        - RLS enforced by repository layer (application_id scope)
        - Returns None if transaction not found or not accessible
    
    Example:
        >>> query = GetTransactionQuery(transaction_id=uuid4())
        >>> transaction = await handler.handle(query)
        >>> if transaction:
        ...     print(f"Status: {transaction.status}, Hash: {transaction.transaction_hash}")
    
    Audit Trail:
        - 2026-04-08: Enhanced documentation with compliance tags (USSD Platform Team)
    """
    
    transaction_id: UUID


class GetTransactionHandler:
    """
    Query handler for GetTransactionQuery.
    
    Architecture Pattern: CQRS Query Handler with Unit of Work
    ISO 27001: A.9.4.1 - Information access restriction
    PCI DSS 4.0: Requirement 7.1 - Limit access to system components
    
    Responsibilities:
        - Retrieve Transaction aggregate by ID
        - Enforce Row-Level Security (RLS) via repository
        - Return raw Transaction entity (no transformation)
    
    Query Characteristics:
        - Read-only operation (no state changes)
        - Single aggregate retrieval by primary key
        - Efficient lookup (indexed)
    
    Attributes:
        unit_of_work: UnitOfWork instance for transaction management
    
    Thread Safety: No
    State Management: Stateless
    
    Example:
        >>> uow = SQLUnitOfWork(connection_pool)
        >>> handler = GetTransactionHandler(uow)
        >>> transaction = await handler.handle(query)
    
    Audit Trail:
        - 2026-04-08: Enhanced documentation with compliance tags (USSD Platform Team)
    """
    
    def __init__(self, unit_of_work: "UnitOfWork") -> None:
        """
        Initialize handler with Unit of Work.
        
        Args:
            unit_of_work: UnitOfWork implementation for transaction management
        """
        self.unit_of_work = unit_of_work
    
    async def handle(self, query: GetTransactionQuery) -> Optional["Transaction"]:
        """
        Execute get transaction query.
        
        Business Logic:
            1. Open Unit of Work context
            2. Query transaction repository by ID
            3. RLS applied at repository layer
            4. Return Transaction aggregate or None
        
        ISO 27001: A.9.4.1 - Information access restriction
        
        Args:
            query: GetTransactionQuery with transaction_id
        
        Returns:
            Optional[Transaction]: Transaction aggregate if found and accessible, else None
        
        Raises:
            RepositoryError: If database operation fails
        
        Example:
            >>> query = GetTransactionQuery(transaction_id=txn_uuid)
            >>> transaction = await handler.handle(query)
            >>> if transaction:
            ...     print(f"Hash: {transaction.transaction_hash}")
            ... else:
            ...     print("Transaction not found")
        
        Audit Trail:
            - 2026-04-08: Enhanced documentation (USSD Platform Team)
        """
        async with self.unit_of_work as uow:
            return await uow.transactions.get_by_id(query.transaction_id)


@dataclass
class ListTransactionsQuery:
    """
    Query to list transactions with pagination and filtering.
    
    Architecture Pattern: CQRS Query - Read-side operation with filtering
    ISO 27001: A.9.4.1 - Information access restriction
    PCI DSS 4.0: Requirement 3.4 - Protect stored cardholder data
    GDPR: Article 15 - Right of access (transaction history)
    
    Attributes:
        account_id: UUID of the account to query transactions for
        cursor: Pagination cursor for continuation (optional)
        limit: Maximum number of results to return (default: 50, max: 100)
        start_date: Filter transactions from this date (ISO 8601, optional)
        end_date: Filter transactions until this date (ISO 8601, optional)
        transaction_type: Filter by transaction type (optional)
    
    Date Filtering:
        - start_date and end_date are inclusive
        - Dates should be in ISO 8601 format
        - Timezone-aware (assumes UTC if not specified)
    
    Pagination:
        - Cursor-based pagination for stable ordering
        - No offset (prevents performance issues)
        - Returns next_cursor for subsequent pages
    
    Security Considerations:
        - Account ownership verified by repository layer
        - Returns summary DTOs (not full transaction details)
        - Transaction hash included for integrity verification
    
    Example:
        >>> query = ListTransactionsQuery(
        ...     account_id=account_uuid,
        ...     limit=25,
        ...     start_date="2026-01-01T00:00:00Z",
        ...     end_date="2026-03-31T23:59:59Z",
        ...     transaction_type="P2P_TRANSFER"
        ... )
        >>> result = await handler.handle(query)
        >>> for txn in result.items:
        ...     print(f"{txn.transaction_ref}: {txn.amount} {txn.currency_code}")
    
    Audit Trail:
        - 2026-04-08: Enhanced documentation with compliance tags (USSD Platform Team)
    """
    
    account_id: UUID
    cursor: Optional[str] = None
    limit: int = 50
    start_date: Optional[str] = None
    end_date: Optional[str] = None
    transaction_type: Optional[str] = None


@dataclass
class TransactionSummaryDTO:
    """
    Transaction summary Data Transfer Object for list views.
    
    Architecture Pattern: DTO for CQRS read model (summary projection)
    ISO 27001: A.9.4.1 - Information access restriction
    GDPR: Article 5(1)(c) - Data minimization
    
    Attributes:
        transaction_id: UUID of the transaction
        transaction_ref: Human-readable transaction reference
        transaction_type: Type of transaction (P2P_TRANSFER, etc.)
        amount: Transaction amount (string for precision)
        currency_code: ISO 4217 currency code
        status: Transaction status (PENDING, CONFIRMED, FAILED)
        initiator_account_id: Source account UUID (as string)
        beneficiary_account_id: Destination account UUID (as string, optional)
        created_at: ISO 8601 timestamp of transaction creation
        transaction_hash: Cryptographic hash for integrity verification
    
    Data Minimization:
        - Excludes sensitive payload data
        - Excludes internal processing details
        - String representations for precision
    
    Hash Chain:
        - transaction_hash enables client-side integrity verification
        - Link to previous_hash not included in summary
        - Full verification via VerifyTransactionCommand
    
    Security Considerations:
        - Amount as string prevents precision loss
        - Account IDs as strings for JSON serialization
        - Hash included for transparency and audit
    
    Example:
        >>> dto = TransactionSummaryDTO(
        ...     transaction_id=uuid4(),
        ...     transaction_ref="TXN-2026-0001",
        ...     transaction_type="P2P_TRANSFER",
        ...     amount="100.00",
        ...     currency_code="USD",
        ...     status="CONFIRMED",
        ...     initiator_account_id=str(uuid4()),
        ...     beneficiary_account_id=str(uuid4()),
        ...     created_at="2026-04-08T10:30:00Z",
        ...     transaction_hash="sha256:abc123..."
        ... )
    
    Audit Trail:
        - 2026-04-08: Enhanced documentation with compliance tags (USSD Platform Team)
    """
    
    transaction_id: UUID
    transaction_ref: str
    transaction_type: str
    amount: str
    currency_code: str
    status: str
    initiator_account_id: Optional[str]
    beneficiary_account_id: Optional[str]
    created_at: str
    transaction_hash: Optional[str]


class ListTransactionsHandler:
    """
    Query handler for ListTransactionsQuery with filtering and pagination.
    
    Architecture Pattern: CQRS Query Handler with DTO projection
    ISO 27001: A.9.4.1 - Information access restriction
    PCI DSS 4.0: Requirement 3.4 - Protect stored cardholder data
    GDPR: Article 5(1)(c) - Data minimization principle
    
    Responsibilities:
        - Retrieve transactions by account_id with filtering
        - Apply date range filters if provided
        - Apply transaction type filter if provided
        - Transform Transaction entities to TransactionSummaryDTOs
        - Return PaginatedResult with cursor navigation
    
    Query Characteristics:
        - Read-only operation
        - Cursor-based pagination (no offset)
        - Multiple filter criteria supported
        - Returns summary DTOs (not full entities)
    
    Filtering:
        - Date range: start_date to end_date (inclusive)
        - Transaction type: P2P_TRANSFER, MERCHANT_PAYMENT, etc.
        - Account scope: initiator or beneficiary
    
    Attributes:
        unit_of_work: UnitOfWork instance for transaction management
    
    Thread Safety: No
    State Management: Stateless
    
    Example:
        >>> uow = SQLUnitOfWork(connection_pool)
        >>> handler = ListTransactionsHandler(uow)
        >>> result = await handler.handle(query)
        >>> for txn in result.items:
        ...     print(f"{txn.transaction_ref}: {txn.status}")
    
    Audit Trail:
        - 2026-04-08: Enhanced documentation with compliance tags (USSD Platform Team)
    """
    
    def __init__(self, unit_of_work: "UnitOfWork") -> None:
        """
        Initialize handler with Unit of Work.
        
        Args:
            unit_of_work: UnitOfWork implementation for transaction management
        """
        self.unit_of_work = unit_of_work
    
    async def handle(self, query: ListTransactionsQuery) -> "PaginatedResult":
        """
        Execute list transactions query with filtering and pagination.
        
        Business Logic:
            1. Open Unit of Work context
            2. Create Pagination object from query parameters
            3. Query transaction repository with:
               - account_id (account scope)
               - pagination (cursor-based)
               - date range filter (optional)
               - transaction type filter (optional)
            4. Transform Transaction entities to TransactionSummaryDTOs
            5. Return PaginatedResult with DTOs and navigation cursors
        
        DTO Transformation:
            - Enum values converted to strings (.value)
            - Decimals converted to strings for precision
            - UUIDs converted to strings for JSON serialization
            - Timestamps converted to ISO 8601 format
        
        ISO 27001: A.9.4.1 - Information access restriction
        
        Args:
            query: ListTransactionsQuery with account_id, filters, and pagination
        
        Returns:
            PaginatedResult: Results containing TransactionSummaryDTOs with cursors
        
        Raises:
            RepositoryError: If database operation fails
        
        Example:
            >>> # Query recent transactions
            >>> query = ListTransactionsQuery(
            ...     account_id=account_uuid,
            ...     limit=10
            ... )
            >>> result = await handler.handle(query)
            >>>
            >>> # Query specific date range
            >>> filtered_query = ListTransactionsQuery(
            ...     account_id=account_uuid,
            ...     start_date="2026-01-01T00:00:00Z",
            ...     end_date="2026-01-31T23:59:59Z",
            ...     transaction_type="P2P_TRANSFER",
            ...     limit=50
            ... )
            >>> filtered_result = await handler.handle(filtered_query)
        
        Audit Trail:
            - 2026-04-08: Enhanced documentation (USSD Platform Team)
        """
        async with self.unit_of_work as uow:
            from ussd_ledger.domain.ports.repositories import Pagination
            
            pagination = Pagination(cursor=query.cursor, limit=query.limit)
            
            result = await uow.transactions.list_by_account(
                query.account_id,
                pagination,
                query.start_date,
                query.end_date,
                query.transaction_type,
            )
            
            # Convert to DTOs for controlled data exposure
            dtos = [
                TransactionSummaryDTO(
                    transaction_id=tx.transaction_id,
                    transaction_ref=tx.transaction_ref,
                    transaction_type=tx.transaction_type.value,
                    amount=str(tx.amount),
                    currency_code=tx.currency_code,
                    status=tx.status.value,
                    initiator_account_id=str(tx.initiator_account_id) if tx.initiator_account_id else None,
                    beneficiary_account_id=str(tx.beneficiary_account_id) if tx.beneficiary_account_id else None,
                    created_at=tx.created_at.isoformat(),
                    transaction_hash=tx.transaction_hash,
                )
                for tx in result.items
            ]
            
            # Create new result with DTOs
            from ussd_ledger.domain.ports.repositories import PaginatedResult
            return PaginatedResult(
                items=dtos,
                total_count=result.total_count,
                next_cursor=result.next_cursor,
                previous_cursor=result.previous_cursor,
            )


@dataclass
class GetHashChainInfoQuery:
    """
    Query to retrieve cryptographic hash chain information for an account.
    
    Architecture Pattern: CQRS Query - Read-side operation for integrity audit
    ISO 27001: A.12.2.1 - Controls against malware (integrity checking)
    PCI DSS 4.0: Requirement 10.5 - Secure audit trails (integrity)
    SOC 2 Type II: CC7.2 - System monitoring
    
    Attributes:
        account_id: UUID of the account to query hash chain for
    
    Use Cases:
        - Periodic integrity verification
        - Compliance reporting
        - Forensic investigation
        - Real-time monitoring dashboard
    
    Security Considerations:
        - Hash chain enables tamper detection
        - No sensitive data returned
        - Read-only operation
    
    Example:
        >>> query = GetHashChainInfoQuery(account_id=account_uuid)
        >>> info = await handler.handle(query)
        >>> print(f"Chain length: {info.chain_length}")
        >>> print(f"Last hash: {info.last_transaction_hash}")
    
    Audit Trail:
        - 2026-04-08: Enhanced documentation with compliance tags (USSD Platform Team)
    """
    
    account_id: UUID


@dataclass
class HashChainInfoDTO:
    """
    Hash chain information Data Transfer Object for integrity verification.
    
    Architecture Pattern: DTO for CQRS read model (audit information)
    ISO 27001: A.12.2.1 - Controls against malware (integrity checking)
    PCI DSS 4.0: Requirement 10.5 - Secure audit trails
    
    Attributes:
        account_id: UUID of the account
        chain_length: Number of transactions in the chain
        last_transaction_hash: Most recent transaction hash (or None if no transactions)
        genesis_hash: Hash of first transaction (or None if no transactions)
        is_healthy: Boolean indicating chain integrity status
    
    Hash Chain Structure:
        - Each transaction includes previous_hash
        - Forms cryptographic chain: Tn includes H(Tn-1)
        - Tampering breaks the chain (detectable)
        - Genesis transaction has previous_hash = None
    
    Health Status:
        - True: All verifiable hashes are valid
        - False: At least one hash verification failed
        - Computed by VerifyTransactionCommand
    
    Security Considerations:
        - Hash values enable client-side verification
        - Chain length indicates audit trail completeness
        - Health status provides quick integrity check
    
    Example:
        >>> dto = HashChainInfoDTO(
        ...     account_id=uuid4(),
        ...     chain_length=150,
        ...     last_transaction_hash="sha256:abc123...",
        ...     genesis_hash="sha256:def456...",
        ...     is_healthy=True
        ... )
    
    Audit Trail:
        - 2026-04-08: Enhanced documentation with compliance tags (USSD Platform Team)
    """
    
    account_id: UUID
    chain_length: int
    last_transaction_hash: Optional[str]
    genesis_hash: Optional[str]
    is_healthy: bool


class GetHashChainInfoHandler:
    """
    Query handler for GetHashChainInfoQuery.
    
    Architecture Pattern: CQRS Query Handler for integrity information
    ISO 27001: A.12.2.1 - Controls against malware (integrity checking)
    PCI DSS 4.0: Requirement 10.5 - Secure audit trails (integrity)
    SOC 2 Type II: CC7.2 - System monitoring
    
    Responsibilities:
        - Retrieve account information
        - Get transaction count for chain length
        - Retrieve last transaction hash
        - Return HashChainInfoDTO with integrity metadata
    
    Query Characteristics:
        - Read-only operation
        - Returns audit metadata (not full transactions)
        - Used for integrity monitoring
    
    Future Enhancements:
        - Full chain verification (currently returns is_healthy=True)
        - Genesis hash population
        - Chain break detection
    
    Attributes:
        unit_of_work: UnitOfWork instance for transaction management
    
    Thread Safety: No
    State Management: Stateless
    
    Example:
        >>> uow = SQLUnitOfWork(connection_pool)
        >>> handler = GetHashChainInfoHandler(uow)
        >>> info = await handler.handle(query)
    
    Audit Trail:
        - 2026-04-08: Enhanced documentation with compliance tags (USSD Platform Team)
    """
    
    def __init__(self, unit_of_work: "UnitOfWork") -> None:
        """
        Initialize handler with Unit of Work.
        
        Args:
            unit_of_work: UnitOfWork implementation for transaction management
        """
        self.unit_of_work = unit_of_work
    
    async def handle(self, query: GetHashChainInfoQuery) -> HashChainInfoDTO:
        """
        Execute get hash chain info query.
        
        Business Logic:
            1. Open Unit of Work context
            2. Load Account aggregate by ID
            3. Validate account exists (raises AccountNotFound)
            4. Query transaction count for chain length
            5. Get last_transaction_hash from account
            6. Return HashChainInfoDTO with metadata
        
        Future Implementation:
            - Query first transaction for genesis_hash
            - Run VerifyTransactionCommand for is_healthy
            - Cache results for performance
        
        ISO 27001: A.12.2.1 - Controls against malware (integrity)
        PCI DSS 4.0: Requirement 10.5 - Secure audit trails
        
        Args:
            query: GetHashChainInfoQuery with account_id
        
        Returns:
            HashChainInfoDTO: Chain metadata including length, hashes, health status
        
        Raises:
            AccountNotFound: If account_id does not exist
            RepositoryError: If database operation fails
        
        Example:
            >>> query = GetHashChainInfoQuery(account_id=account_uuid)
            >>> info = await handler.handle(query)
            >>> print(f"Chain length: {info.chain_length}")
            >>> print(f"Last hash: {info.last_transaction_hash}")
            >>> if not info.is_healthy:
            ...     alert_security_team("Chain integrity compromised!")
        
        Audit Trail:
            - 2026-04-08: Enhanced documentation (USSD Platform Team)
        """
        async with self.unit_of_work as uow:
            account = await uow.accounts.get_by_id(query.account_id)
            if not account:
                from ussd_ledger.domain.exceptions.account import AccountNotFound
                raise AccountNotFound(query.account_id)
            
            # Get transaction count for chain length
            result = await uow.transactions.list_by_account(
                query.account_id,
                None,  # No pagination needed for count
            )
            
            return HashChainInfoDTO(
                account_id=query.account_id,
                chain_length=result.total_count,
                last_transaction_hash=account.last_transaction_hash,
                genesis_hash=None,  # TODO: Populate from first transaction
                is_healthy=True,  # TODO: Compute from verification
            )
