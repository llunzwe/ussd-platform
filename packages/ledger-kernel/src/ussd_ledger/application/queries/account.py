"""
================================================================================
MODULE: account_queries
PURPOSE: CQRS Query handlers for account data retrieval (read-side operations).
         Implements optimized read operations with DTO projection for account
         information, balance queries, and account listing with pagination.
SCOPE: ISO 27001, PCI DSS 4.0, GDPR, SOC 2 Type II
AUTHOR: USSD Platform Team
VERSION: 1.0.0
DATE: 2026-04-08
REVIEW CYCLE: Quarterly

DEPENDENCIES:
    - ussd_ledger.domain.account.entity (Account aggregate)
    - ussd_ledger.domain.ports.repositories (Pagination support)
    - ussd_ledger.domain.ports.unit_of_work (Unit of Work pattern)

SECURITY CLASSIFICATION: Internal/Confidential
================================================================================
"""

from dataclasses import dataclass
from decimal import Decimal
from typing import TYPE_CHECKING, List, Optional
from uuid import UUID

if TYPE_CHECKING:
    from ussd_ledger.domain.account.entity import Account
    from ussd_ledger.domain.ports.repositories import PaginatedResult
    from ussd_ledger.domain.ports.unit_of_work import UnitOfWork


@dataclass
class GetAccountQuery:
    """
    Query to retrieve an account by its unique identifier.
    
    Architecture Pattern: CQRS Query - Read-side operation
    ISO 27001: A.9.4.1 - Information access restriction
    GDPR: Article 15 - Right of access (data subject access)
    
    Attributes:
        account_id: UUID of the account to retrieve
    
    Security Considerations:
        - RLS enforced by repository layer (application_id scope)
        - Returns None if account not found or not accessible
        - No sensitive data transformation at query layer
    
    Example:
        >>> query = GetAccountQuery(account_id=uuid4())
        >>> account = await handler.handle(query)
        >>> if account:
        ...     print(f"Account status: {account.status}")
    
    Audit Trail:
        - 2026-04-08: Enhanced documentation with compliance tags (USSD Platform Team)
    """
    
    account_id: UUID


class GetAccountHandler:
    """
    Query handler for GetAccountQuery.
    
    Architecture Pattern: CQRS Query Handler with Unit of Work
    ISO 27001: A.9.4.1 - Information access restriction
    PCI DSS 4.0: Requirement 7.1 - Limit access to system components
    
    Responsibilities:
        - Retrieve Account aggregate by ID
        - Enforce Row-Level Security (RLS) via repository
        - Return raw Account entity (no transformation)
    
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
        >>> handler = GetAccountHandler(uow)
        >>> account = await handler.handle(query)
    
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
    
    async def handle(self, query: GetAccountQuery) -> Optional["Account"]:
        """
        Execute get account query.
        
        Business Logic:
            1. Open Unit of Work context
            2. Query account repository by ID
            3. RLS applied at repository layer
            4. Return Account aggregate or None
        
        ISO 27001: A.9.4.1 - Information access restriction
        
        Args:
            query: GetAccountQuery with account_id
        
        Returns:
            Optional[Account]: Account aggregate if found and accessible, else None
        
        Raises:
            RepositoryError: If database operation fails
        
        Example:
            >>> query = GetAccountQuery(account_id=account_uuid)
            >>> account = await handler.handle(query)
            >>> if account:
            ...     print(f"Balance: {account.available_balance}")
            ... else:
            ...     print("Account not found")
        
        Audit Trail:
            - 2026-04-08: Enhanced documentation (USSD Platform Team)
        """
        async with self.unit_of_work as uow:
            return await uow.accounts.get_by_id(query.account_id)


@dataclass
class GetAccountBalanceQuery:
    """
    Query to retrieve account balance information.
    
    Architecture Pattern: CQRS Query - Read-side operation
    ISO 27001: A.9.4.1 - Information access restriction
    PCI DSS 4.0: Requirement 3.4 - Protect stored cardholder data
    
    Attributes:
        account_id: UUID of the account to query
        as_of: Optional ISO timestamp for historical balance (not implemented)
    
    Security Considerations:
        - Balance is sensitive financial data
        - Access controlled via RLS at repository layer
        - Returns DTO (not raw entity) for controlled data exposure
    
    Future Enhancements:
        - as_of parameter for point-in-time balance queries
        - Integration with immutable ledger for historical balances
    
    Example:
        >>> query = GetAccountBalanceQuery(account_id=uuid4())
        >>> balance = await handler.handle(query)
        >>> print(f"Available: {balance.available_balance} {balance.currency_code}")
    
    Audit Trail:
        - 2026-04-08: Enhanced documentation with compliance tags (USSD Platform Team)
    """
    
    account_id: UUID
    as_of: Optional[str] = None  # ISO timestamp (reserved for future point-in-time queries)


@dataclass
class BalanceDTO:
    """
    Balance Data Transfer Object for controlled data exposure.
    
    Architecture Pattern: DTO (Data Transfer Object) for CQRS read model
    ISO 27001: A.9.4.1 - Information access restriction
    PCI DSS 4.0: Requirement 3.4 - Data protection
    
    Attributes:
        account_id: UUID of the account
        currency_code: ISO 4217 currency code
        available_balance: Immediately available funds (string for precision)
        pending_balance: Funds pending clearance (string for precision)
        hold_balance: Frozen/reserved funds (string for precision)
        total_balance: Sum of all balance components (string for precision)
        last_updated: ISO 8601 timestamp of last balance update
    
    Balance Components:
        - available_balance: Can be withdrawn/spent immediately
        - pending_balance: Incoming/outgoing in progress
        - hold_balance: Reserved for specific purposes
        - total_balance: available + pending - hold
    
    Security Considerations:
        - Balances as strings prevent floating-point precision issues
        - All amounts in account currency (no conversion)
        - Timestamp indicates data freshness
    
    Example:
        >>> dto = BalanceDTO(
        ...     account_id=uuid4(),
        ...     currency_code="USD",
        ...     available_balance="1000.00",
        ...     pending_balance="50.00",
        ...     hold_balance="0.00",
        ...     total_balance="1050.00",
        ...     last_updated="2026-04-08T10:30:00Z"
        ... )
    
    Audit Trail:
        - 2026-04-08: Enhanced documentation with compliance tags (USSD Platform Team)
    """
    
    account_id: UUID
    currency_code: str
    available_balance: str
    pending_balance: str
    hold_balance: str
    total_balance: str
    last_updated: str


class GetAccountBalanceHandler:
    """
    Query handler for GetAccountBalanceQuery.
    
    Architecture Pattern: CQRS Query Handler with DTO projection
    ISO 27001: A.9.4.1 - Information access restriction
    PCI DSS 4.0: Requirement 3.4 - Protect stored cardholder data
    
    Responsibilities:
        - Retrieve Account aggregate by ID
        - Transform to BalanceDTO for controlled data exposure
        - Enforce access control (raises if account not found)
    
    Query Characteristics:
        - Read-only operation
        - Returns DTO (not raw entity)
        - All balance components included
    
    Attributes:
        unit_of_work: UnitOfWork instance for transaction management
    
    Thread Safety: No
    State Management: Stateless
    
    Example:
        >>> uow = SQLUnitOfWork(connection_pool)
        >>> handler = GetAccountBalanceHandler(uow)
        >>> balance = await handler.handle(query)
    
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
    
    async def handle(self, query: GetAccountBalanceQuery) -> BalanceDTO:
        """
        Execute get account balance query.
        
        Business Logic:
            1. Open Unit of Work context
            2. Query account repository by ID
            3. Raise AccountNotFound if account not accessible
            4. Transform Account to BalanceDTO
            5. Return DTO with all balance components
        
        ISO 27001: A.9.4.1 - Information access restriction
        
        Args:
            query: GetAccountBalanceQuery with account_id
        
        Returns:
            BalanceDTO: Account balance information in DTO format
        
        Raises:
            AccountNotFound: If account_id does not exist or not accessible
            RepositoryError: If database operation fails
        
        Example:
            >>> query = GetAccountBalanceQuery(account_id=account_uuid)
            >>> balance = await handler.handle(query)
            >>> print(f"Available: {balance.available_balance}")
            >>> print(f"Total: {balance.total_balance}")
        
        Audit Trail:
            - 2026-04-08: Enhanced documentation (USSD Platform Team)
        """
        async with self.unit_of_work as uow:
            account = await uow.accounts.get_by_id(query.account_id)
            if not account:
                from ussd_ledger.domain.exceptions.account import AccountNotFound
                raise AccountNotFound(query.account_id)
            
            return BalanceDTO(
                account_id=account.account_id,
                currency_code=account.currency_code,
                available_balance=str(account.available_balance),
                pending_balance=str(account.pending_balance),
                hold_balance=str(account.hold_balance),
                total_balance=str(account.total_balance),
                last_updated=account.updated_at.isoformat(),
            )


@dataclass
class ListAccountsQuery:
    """
    Query to list accounts with pagination and filtering.
    
    Architecture Pattern: CQRS Query - Read-side operation with pagination
    ISO 27001: A.9.4.1 - Information access restriction
    GDPR: Article 15 - Right of access (administrative access)
    
    Attributes:
        application_id: Tenant/application identifier (RLS scope)
        cursor: Pagination cursor for continuation (optional)
        limit: Maximum number of results to return (default: 50, max: 100)
        status: Filter by account status (optional)
    
    Pagination:
        - Cursor-based pagination for stable ordering
        - No offset (prevents performance issues)
        - Returns next_cursor for subsequent pages
    
    Security Considerations:
        - application_id enforces tenant isolation (RLS)
        - Returns summary DTOs (not full account details)
        - Limit enforced at repository layer
    
    Example:
        >>> query = ListAccountsQuery(
        ...     application_id=app_uuid,
        ...     limit=25,
        ...     status="ACTIVE"
        ... )
        >>> result = await handler.handle(query)
        >>> for account in result.items:
        ...     print(f"{account.account_id}: {account.available_balance}")
    
    Audit Trail:
        - 2026-04-08: Enhanced documentation with compliance tags (USSD Platform Team)
    """
    
    application_id: UUID
    cursor: Optional[str] = None
    limit: int = 50
    status: Optional[str] = None


@dataclass
class AccountSummaryDTO:
    """
    Account summary Data Transfer Object for list views.
    
    Architecture Pattern: DTO for CQRS read model (summary projection)
    ISO 27001: A.9.4.1 - Information access restriction
    GDPR: Article 5(1)(c) - Data minimization
    
    Attributes:
        account_id: UUID of the account
        account_type: Type of account (WALLET, CURRENT, etc.)
        status: Account status (ACTIVE, FROZEN, CLOSED)
        currency_code: ISO 4217 currency code
        available_balance: Immediately available funds (string)
        msisdn: Mobile number associated with account (PII - masked in output)
        kyc_status: KYC verification status
        created_at: ISO 8601 timestamp of account creation
    
    Data Minimization:
        - Excludes sensitive fields (kyc_data, internal notes)
        - Excludes large fields (metadata)
        - String representations for precision
    
    Security Considerations:
        - MSISDN should be masked in API responses
        - No internal identifiers or hashes exposed
        - Enum values converted to strings
    
    Example:
        >>> dto = AccountSummaryDTO(
        ...     account_id=uuid4(),
        ...     account_type="WALLET",
        ...     status="ACTIVE",
        ...     currency_code="USD",
        ...     available_balance="1000.00",
        ...     msisdn="+123****890",
        ...     kyc_status="VERIFIED",
        ...     created_at="2026-01-15T10:30:00Z"
        ... )
    
    Audit Trail:
        - 2026-04-08: Enhanced documentation with compliance tags (USSD Platform Team)
    """
    
    account_id: UUID
    account_type: str
    status: str
    currency_code: str
    available_balance: str
    msisdn: Optional[str]
    kyc_status: str
    created_at: str


class ListAccountsHandler:
    """
    Query handler for ListAccountsQuery with pagination.
    
    Architecture Pattern: CQRS Query Handler with DTO projection
    ISO 27001: A.9.4.1 - Information access restriction
    PCI DSS 4.0: Requirement 7.1 - Limit access to system components
    GDPR: Article 5(1)(c) - Data minimization principle
    
    Responsibilities:
        - Retrieve accounts by application_id with pagination
        - Apply status filter if provided
        - Transform Account entities to AccountSummaryDTOs
        - Return PaginatedResult with cursor navigation
    
    Query Characteristics:
        - Read-only operation
        - Cursor-based pagination (no offset)
        - Returns summary DTOs (not full entities)
        - Tenant isolation enforced
    
    Pagination:
        - Cursor-based for stable ordering
        - Prevents "skipped" results during concurrent modifications
        - next_cursor provided for subsequent pages
        - previous_cursor for backward navigation
    
    Attributes:
        unit_of_work: UnitOfWork instance for transaction management
    
    Thread Safety: No
    State Management: Stateless
    
    Example:
        >>> uow = SQLUnitOfWork(connection_pool)
        >>> handler = ListAccountsHandler(uow)
        >>> result = await handler.handle(query)
        >>> print(f"Total: {result.total_count}")
        >>> for account in result.items:
        ...     print(f"{account.account_id}: {account.status}")
    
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
    
    async def handle(self, query: ListAccountsQuery) -> "PaginatedResult":
        """
        Execute list accounts query with pagination.
        
        Business Logic:
            1. Open Unit of Work context
            2. Create Pagination object from query parameters
            3. Query account repository with:
               - application_id (tenant scope)
               - pagination (cursor-based)
               - status filter (optional)
            4. Transform Account entities to AccountSummaryDTOs
            5. Return PaginatedResult with DTOs and navigation cursors
        
        DTO Transformation:
            - Enum values converted to strings (.value)
            - Decimals converted to strings for precision
            - Timestamps converted to ISO 8601 format
        
        ISO 27001: A.9.4.1 - Information access restriction
        
        Args:
            query: ListAccountsQuery with application_id, cursor, limit, status
        
        Returns:
            PaginatedResult: Results containing AccountSummaryDTOs with cursors
        
        Raises:
            RepositoryError: If database operation fails
        
        Example:
            >>> # First page
            >>> query = ListAccountsQuery(application_id=app_uuid, limit=25)
            >>> result = await handler.handle(query)
            >>> print(f"Page 1: {len(result.items)} accounts")
            >>>
            >>> # Next page
            >>> if result.next_cursor:
            ...     next_query = ListAccountsQuery(
            ...         application_id=app_uuid,
            ...         cursor=result.next_cursor,
            ...         limit=25
            ...     )
            ...     next_result = await handler.handle(next_query)
        
        Audit Trail:
            - 2026-04-08: Enhanced documentation (USSD Platform Team)
        """
        async with self.unit_of_work as uow:
            from ussd_ledger.domain.ports.repositories import Pagination
            
            pagination = Pagination(cursor=query.cursor, limit=query.limit)
            
            result = await uow.accounts.list_by_application(
                query.application_id,
                pagination,
                query.status,
            )
            
            # Convert to DTOs for controlled data exposure
            dtos = [
                AccountSummaryDTO(
                    account_id=acc.account_id,
                    account_type=acc.account_type.value,
                    status=acc.status.value,
                    currency_code=acc.currency_code,
                    available_balance=str(acc.available_balance),
                    msisdn=acc.msisdn,
                    kyc_status=acc.kyc_status.value,
                    created_at=acc.created_at.isoformat(),
                )
                for acc in result.items
            ]
            
            # Create new result with DTOs
            from ussd_ledger.domain.ports.repositories import PaginatedResult
            return PaginatedResult(
                items=dtos,
                total_count=result.total_count,
                next_cursor=result.next_cursor,
                previous_cursor=result.previous_cursor,
            )
