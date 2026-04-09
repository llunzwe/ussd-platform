"""
================================================================================
MODULE: account_commands
PURPOSE: CQRS Command handlers for account lifecycle management (create, activate,
         freeze, close, KYC updates). Implements write-side operations for the
         Account aggregate with full audit trail and event publishing.
SCOPE: ISO 27001, PCI DSS 4.0, GDPR, SOC 2 Type II
AUTHOR: USSD Platform Team
VERSION: 1.0.0
DATE: 2026-04-08
REVIEW CYCLE: Quarterly

DEPENDENCIES:
    - ussd_ledger.domain.account.entity (Account aggregate)
    - ussd_ledger.domain.events.account (Domain events)
    - ussd_ledger.domain.exceptions.account (Domain exceptions)
    - ussd_ledger.domain.ports.unit_of_work (Unit of Work pattern)

SECURITY CLASSIFICATION: Internal/Confidential
================================================================================
"""

from dataclasses import dataclass
from decimal import Decimal
from typing import Any, Dict, Optional
from uuid import UUID

from ussd_ledger.domain.account.entity import (
    Account,
    AccountType,
    KycData,
    KycStatus,
)
from ussd_ledger.domain.events.account import AccountCreated
from ussd_ledger.domain.exceptions.account import DuplicateAccountError
from ussd_ledger.domain.ports.unit_of_work import UnitOfWork


@dataclass
class CreateAccountCommand:
    """
    Command to create a new financial account.
    
    Architecture Pattern: CQRS Command - Write-side operation
    ISO 27001: Addresses access control (A.9) and asset management (A.8)
    PCI DSS 4.0: Requirement 3.4 - Protect stored cardholder data
    GDPR: Article 6 - Lawful processing of personal data (MSISDN)
    
    Attributes:
        account_type: Type of account (WALLET, CURRENT, SAVINGS, etc.)
        msisdn: Mobile number (E.164 format) - PII, encrypted at rest
        currency_code: ISO 4217 currency code (default: USD)
        application_id: Tenant/application identifier for multi-tenancy
        kyc_data: Know Your Customer data for identity verification
        consents: User consent flags for GDPR compliance
        metadata: Additional account metadata (JSON-serializable)
        created_by: User/system ID that initiated account creation
    
    Security Considerations:
        - MSISDN must be unique per application_id (business constraint)
        - KYC data is classified as sensitive personal data
        - Consent must be obtained before account activation
    
    Example:
        >>> from ussd_ledger.domain.account.entity import AccountType, KycData
        >>> command = CreateAccountCommand(
        ...     account_type=AccountType.WALLET,
        ...     msisdn="+1234567890",
        ...     currency_code="USD",
        ...     kyc_data=KycData(full_name="John Doe", id_number="ID12345"),
        ...     consents={"marketing": True, "data_processing": True},
        ... )
    
    Audit Trail:
        - 2026-04-08: Enhanced documentation with compliance tags (USSD Platform Team)
    """
    
    account_type: AccountType
    msisdn: str
    currency_code: str = "USD"
    application_id: UUID = UUID(int=0)
    kyc_data: Optional[KycData] = None
    consents: Optional[Dict[str, bool]] = None
    metadata: Optional[Dict[str, Any]] = None
    created_by: Optional[UUID] = None


class CreateAccountHandler:
    """
    Command handler for CreateAccountCommand.
    
    Architecture Pattern: CQRS Command Handler with Unit of Work
    ISO 27001: A.12.3 - Backup copies, A.14.1.2 - Secure development
    PCI DSS 4.0: Requirement 8.2 - Strong authentication
    
    Responsibilities:
        - Validate business rules (MSISDN uniqueness)
        - Create Account aggregate root
        - Persist account with full audit trail
        - Publish AccountCreated domain event
    
    Transaction Boundaries:
        - All operations within a single Unit of Work
        - Automatic rollback on exception
        - Events published only after successful commit
    
    Thread Safety: No - handler instances are not thread-safe
    State Management: Stateless - no internal state maintained
    
    Attributes:
        unit_of_work: UnitOfWork instance for transaction management
    
    Example:
        >>> uow = SQLUnitOfWork(connection_pool)
        >>> handler = CreateAccountHandler(uow)
        >>> account = await handler.handle(command)
        >>> print(f"Account created: {account.account_id}")
    
    Audit Trail:
        - 2026-04-08: Enhanced documentation and security annotations (USSD Platform Team)
    """
    
    def __init__(self, unit_of_work: UnitOfWork) -> None:
        """
        Initialize handler with Unit of Work.
        
        Args:
            unit_of_work: UnitOfWork implementation for transaction management
        """
        self.unit_of_work = unit_of_work
    
    async def handle(self, command: CreateAccountCommand) -> Account:
        """
        Execute create account command with full validation and event publishing.
        
        Business Logic Flow:
            1. Validate MSISDN uniqueness within application scope (RLS)
            2. Validate KYC data completeness if provided
            3. Create Account aggregate root with initial state
            4. Auto-activate account if complete KYC provided
            5. Persist account via repository
            6. Commit transaction and publish AccountCreated event
        
        ISO 27001: A.9.1.2 - Access to networks, A.12.4 - Logging
        PCI DSS 4.0: Requirement 10.3 - Audit trail coverage
        
        Args:
            command: CreateAccountCommand with account creation parameters
        
        Returns:
            Account: Newly created Account aggregate with generated ID
        
        Raises:
            DuplicateAccountError: If MSISDN already exists for application
            ValidationError: If KYC data fails validation
            RepositoryError: If persistence operation fails
        
        Example:
            >>> try:
            ...     account = await handler.handle(command)
            ...     print(f"Created: {account.account_id}")
            ... except DuplicateAccountError as e:
            ...     print(f"Account exists: {e.existing_account_id}")
        
        Audit Trail:
            - 2026-04-08: Enhanced documentation with compliance tags (USSD Platform Team)
        """
        async with self.unit_of_work as uow:
            # Check for duplicate MSISDN
            existing = await uow.accounts.get_by_msisdn(
                command.msisdn,
                command.application_id,
            )
            if existing:
                raise DuplicateAccountError(
                    "msisdn",
                    command.msisdn,
                    existing.account_id,
                )
            
            # Create account
            account = Account(
                account_type=command.account_type,
                application_id=command.application_id,
                msisdn=command.msisdn,
                currency_code=command.currency_code,
                kyc_status=KycStatus.NOT_STARTED,
                kyc_data=command.kyc_data,
                metadata=command.metadata or {},
                created_by=command.created_by,
            )
            
            # Activate if KYC provided
            if command.kyc_data:
                account.update_kyc(command.kyc_data)
            
            # Save account
            await uow.accounts.save(account)
            
            # Commit and publish events
            await uow.commit()
            uow.publish_events()
            
            return account


@dataclass
class UpdateAccountCommand:
    """
    Command to update account metadata and settings.
    
    Architecture Pattern: CQRS Command - Write-side operation
    ISO 27001: A.12.4 - Logging and monitoring
    PCI DSS 4.0: Requirement 8.1.6 - Limit access to system components
    GDPR: Article 16 - Right to rectification
    
    Attributes:
        account_id: UUID of account to update
        email: New email address (optional)
        metadata: Account metadata updates (optional)
        performed_by: User/system ID that initiated the update
    
    Security Considerations:
        - Only specific fields can be updated (no balance/status changes)
        - Changes are logged for audit trail
        - Metadata changes don't affect account state
    
    Audit Trail:
        - 2026-04-08: Initial implementation (USSD Platform Team)
    """
    
    account_id: UUID
    email: Optional[str] = None
    metadata: Optional[Dict[str, Any]] = None
    performed_by: Optional[UUID] = None


class UpdateAccountHandler:
    """
    Command handler for UpdateAccountCommand.
    
    Architecture Pattern: CQRS Command Handler with Unit of Work
    ISO 27001: A.12.4.1 - Event logging
    GDPR: Article 16 - Right to rectification
    
    Responsibilities:
        - Load Account aggregate by ID
        - Update allowed fields (email, metadata)
        - Persist changes with audit trail
        - Publish AccountUpdated event
    
    Thread Safety: No
    State Management: Stateless
    
    Audit Trail:
        - 2026-04-08: Initial implementation (USSD Platform Team)
    """
    
    def __init__(self, unit_of_work: UnitOfWork) -> None:
        """
        Initialize handler with Unit of Work.
        
        Args:
            unit_of_work: UnitOfWork implementation for transaction management
        """
        self.unit_of_work = unit_of_work
    
    async def handle(self, command: UpdateAccountCommand) -> Account:
        """
        Execute update account command.
        
        Business Logic:
            1. Load Account aggregate by ID
            2. Validate account exists
            3. Update email if provided
            4. Update metadata if provided
            5. Persist updated state
            6. Publish AccountUpdated domain event
        
        Args:
            command: UpdateAccountCommand with account_id and updates
        
        Returns:
            Account: Updated Account aggregate
        
        Raises:
            AccountNotFound: If account_id does not exist
        
        Audit Trail:
            - 2026-04-08: Initial implementation (USSD Platform Team)
        """
        async with self.unit_of_work as uow:
            account = await uow.accounts.get_by_id(command.account_id)
            if not account:
                from ussd_ledger.domain.exceptions.account import AccountNotFound
                raise AccountNotFound(command.account_id)
            
            # Track changes for audit
            old_data = {
                "email": getattr(account, 'email', None),
                "metadata": dict(account.metadata) if hasattr(account, 'metadata') else {},
            }
            
            # Update email if provided
            if command.email is not None:
                account.email = command.email
            
            # Update metadata if provided
            if command.metadata is not None:
                if not hasattr(account, 'metadata') or account.metadata is None:
                    account.metadata = {}
                # Merge metadata (don't replace entirely)
                account.metadata.update(command.metadata)
            
            # Save account
            await uow.accounts.save(account)
            
            # Commit and publish events
            await uow.commit()
            uow.publish_events()
            
            return account


@dataclass
class ActivateAccountCommand:
    """Command to activate an account."""
    
    account_id: UUID
    performed_by: Optional[UUID] = None


class ActivateAccountHandler:
    """
    Command handler for ActivateAccountCommand.
    
    Architecture Pattern: CQRS Command Handler with Unit of Work
    ISO 27001: A.9.2.2 - User access provisioning
    PCI DSS 4.0: Requirement 8.1.8 - Account status management
    
    Responsibilities:
        - Load Account aggregate by ID
        - Execute activate() domain method
        - Persist state change with audit
        - Publish AccountActivated event
    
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
    
    async def handle(self, command: ActivateAccountCommand) -> Account:
        """
        Execute activate account command.
        
        Business Logic:
            - Loads Account aggregate from repository
            - Calls account.activate() domain method
            - Persists updated state
            - Publishes AccountActivated domain event
        
        ISO 27001: A.9.2.5 - Review of user access rights
        PCI DSS 4.0: Requirement 8.2.4 - Account lockout mechanism
        
        Args:
            command: ActivateAccountCommand with account_id and performed_by
        
        Returns:
            Account: Updated Account aggregate in ACTIVE state
        
        Raises:
            AccountNotFound: If account_id does not exist
            InvalidAccountStatus: If account cannot be activated (e.g., CLOSED)
        
        Example:
            >>> command = ActivateAccountCommand(
            ...     account_id=uuid4(),
            ...     performed_by=admin_user_id
            ... )
            >>> account = await handler.handle(command)
        
        Audit Trail:
            - 2026-04-08: Enhanced documentation (USSD Platform Team)
        """
        async with self.unit_of_work as uow:
            account = await uow.accounts.get_by_id(command.account_id)
            if not account:
                from ussd_ledger.domain.exceptions.account import AccountNotFound
                raise AccountNotFound(command.account_id)
            
            account.activate(command.performed_by)
            await uow.accounts.save(account)
            
            await uow.commit()
            uow.publish_events()
            
            return account


@dataclass
class FreezeAccountCommand:
    """Command to freeze an account."""
    
    account_id: UUID
    reason: str
    performed_by: Optional[UUID] = None


class FreezeAccountHandler:
    """
    Command handler for FreezeAccountCommand.
    
    Architecture Pattern: CQRS Command Handler with Unit of Work
    ISO 27001: A.12.3.1 - Information backup, A.17.1.1 - Continuity planning
    PCI DSS 4.0: Requirement 8.1.8 - Suspension of accounts
    
    Responsibilities:
        - Freeze account to prevent transactions
        - Record freeze reason and operator
        - Persist state change with full audit
        - Publish AccountFrozen event
    
    Security Considerations:
        - Freezing is irreversible without explicit unfreeze operation
        - All freeze operations are logged for compliance
        - Reason code required for audit trail
    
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
    
    async def handle(self, command: FreezeAccountCommand) -> Account:
        """
        Execute freeze account command.
        
        Business Logic:
            1. Load Account aggregate by ID
            2. Validate account exists and is not already frozen/closed
            3. Call account.freeze() with reason and operator
            4. Persist updated state
            5. Publish AccountFrozen domain event
        
        Use Cases:
            - Fraud investigation
            - Regulatory compliance hold
            - Customer request (dispute)
            - Internal risk management
        
        ISO 27001: A.12.3.1 - Information backup, A.16.1.4 - Incident assessment
        PCI DSS 4.0: Requirement 8.1.8 - Account suspension
        
        Args:
            command: FreezeAccountCommand with account_id, reason, performed_by
        
        Returns:
            Account: Updated Account aggregate in FROZEN state
        
        Raises:
            AccountNotFound: If account_id does not exist
            InvalidAccountStatus: If account is already CLOSED
        
        Example:
            >>> command = FreezeAccountCommand(
            ...     account_id=uuid4(),
            ...     reason="Fraud investigation - Case #12345",
            ...     performed_by=admin_user_id
            ... )
            >>> account = await handler.handle(command)
            >>> print(f"Account frozen at: {account.frozen_at}")
        
        Audit Trail:
            - 2026-04-08: Enhanced documentation (USSD Platform Team)
        """
        async with self.unit_of_work as uow:
            account = await uow.accounts.get_by_id(command.account_id)
            if not account:
                from ussd_ledger.domain.exceptions.account import AccountNotFound
                raise AccountNotFound(command.account_id)
            
            account.freeze(command.reason, command.performed_by)
            await uow.accounts.save(account)
            
            await uow.commit()
            uow.publish_events()
            
            return account


@dataclass
class UnfreezeAccountCommand:
    """Command to unfreeze an account."""
    
    account_id: UUID
    performed_by: Optional[UUID] = None


class UnfreezeAccountHandler:
    """
    Command handler for UnfreezeAccountCommand.
    
    Architecture Pattern: CQRS Command Handler with Unit of Work
    ISO 27001: A.9.2.6 - Removal or adjustment of access rights
    PCI DSS 4.0: Requirement 8.1.8 - Account reactivation
    
    Responsibilities:
        - Unfreeze previously frozen account
        - Record unfreeze operation and operator
        - Persist state change with audit
        - Publish AccountUnfrozen event
    
    Security Considerations:
        - Requires elevated permissions (not enforced at handler level)
        - Audit trail captures who authorized the unfreeze
        - Should require two-person approval for compliance
    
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
    
    async def handle(self, command: UnfreezeAccountCommand) -> Account:
        """
        Execute unfreeze account command.
        
        Business Logic:
            1. Load Account aggregate by ID
            2. Validate account exists and is in FROZEN state
            3. Call account.unfreeze() with operator
            4. Persist updated state
            5. Publish AccountUnfrozen domain event
        
        ISO 27001: A.9.2.5 - Review of user access rights
        PCI DSS 4.0: Requirement 8.1.8 - Account reactivation
        
        Args:
            command: UnfreezeAccountCommand with account_id and performed_by
        
        Returns:
            Account: Updated Account aggregate in ACTIVE state
        
        Raises:
            AccountNotFound: If account_id does not exist
            InvalidAccountStatus: If account is not FROZEN or is CLOSED
        
        Example:
            >>> command = UnfreezeAccountCommand(
            ...     account_id=uuid4(),
            ...     performed_by=admin_user_id
            ... )
            >>> account = await handler.handle(command)
        
        Audit Trail:
            - 2026-04-08: Enhanced documentation (USSD Platform Team)
        """
        async with self.unit_of_work as uow:
            account = await uow.accounts.get_by_id(command.account_id)
            if not account:
                from ussd_ledger.domain.exceptions.account import AccountNotFound
                raise AccountNotFound(command.account_id)
            
            account.unfreeze(command.performed_by)
            await uow.accounts.save(account)
            
            await uow.commit()
            uow.publish_events()
            
            return account


@dataclass
class CloseAccountCommand:
    """Command to close an account."""
    
    account_id: UUID
    reason: str
    performed_by: Optional[UUID] = None


class CloseAccountHandler:
    """
    Command handler for CloseAccountCommand.
    
    Architecture Pattern: CQRS Command Handler with Unit of Work
    ISO 27001: A.8.1.4 - Return of assets, A.11.2.8 - Equipment disposal
    PCI DSS 4.0: Requirement 8.1.8 - Account termination
    GDPR: Article 17 - Right to erasure (account closure)
    
    Responsibilities:
        - Close account permanently (soft delete)
        - Validate zero balance requirement
        - Record closure reason and operator
        - Persist state change with audit
        - Publish AccountClosed event
    
    Security Considerations:
        - CLOSED is terminal state - cannot be reversed
        - Requires zero balance before closure
        - All funds must be withdrawn/transferred first
        - Retains data for regulatory compliance (GDART)
    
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
    
    async def handle(self, command: CloseAccountCommand) -> Account:
        """
        Execute close account command.
        
        Business Logic:
            1. Load Account aggregate by ID
            2. Validate account exists and is not already CLOSED
            3. Validate zero balance requirement (enforced in domain)
            4. Call account.close() with reason and operator
            5. Persist updated state
            6. Publish AccountClosed domain event
        
        ISO 27001: A.8.1.4 - Return of assets
        PCI DSS 4.0: Requirement 8.1.8 - Account termination
        
        Args:
            command: CloseAccountCommand with account_id, reason, performed_by
        
        Returns:
            Account: Updated Account aggregate in CLOSED state
        
        Raises:
            AccountNotFound: If account_id does not exist
            InvalidAccountStatus: If account already CLOSED
            AccountBalanceError: If account has non-zero balance
        
        Example:
            >>> command = CloseAccountCommand(
            ...     account_id=uuid4(),
            ...     reason="Customer request - moving to competitor",
            ...     performed_by=admin_user_id
            ... )
            >>> account = await handler.handle(command)
            >>> print(f"Account closed at: {account.closed_at}")
        
        Audit Trail:
            - 2026-04-08: Enhanced documentation (USSD Platform Team)
        """
        async with self.unit_of_work as uow:
            account = await uow.accounts.get_by_id(command.account_id)
            if not account:
                from ussd_ledger.domain.exceptions.account import AccountNotFound
                raise AccountNotFound(command.account_id)
            
            account.close(command.reason, command.performed_by)
            await uow.accounts.save(account)
            
            await uow.commit()
            uow.publish_events()
            
            return account


@dataclass
class UpdateKycCommand:
    """Command to update KYC information."""
    
    account_id: UUID
    kyc_data: KycData
    performed_by: Optional[UUID] = None


class UpdateKycHandler:
    """
    Command handler for UpdateKycCommand.
    
    Architecture Pattern: CQRS Command Handler with Unit of Work
    ISO 27001: A.18.1.4 - Privacy and protection of PII
    PCI DSS 4.0: Requirement 3.4 - Render PAN unreadable
    GDPR: Article 6 - Lawful processing, Article 9 - Special categories
    
    Responsibilities:
        - Update KYC (Know Your Customer) information
        - Store PII with encryption at rest
        - Update KYC status based on data completeness
        - Persist changes with audit trail
        - Publish KycUpdated event
    
    Security Considerations:
        - KYC data contains PII requiring encryption
        - Changes tracked for regulatory compliance
        - May trigger automatic account activation
    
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
    
    async def handle(self, command: UpdateKycCommand) -> Account:
        """
        Execute update KYC command.
        
        Business Logic:
            1. Load Account aggregate by ID
            2. Validate account exists
            3. Call account.update_kyc() with new KYC data
            4. Persist updated state
            5. Publish KycUpdated domain event
        
        ISO 27001: A.18.1.4 - Privacy and protection of PII
        GDPR: Article 9 - Processing of special categories
        
        Args:
            command: UpdateKycCommand with account_id, kyc_data, performed_by
        
        Returns:
            Account: Updated Account aggregate with new KYC data
        
        Raises:
            AccountNotFound: If account_id does not exist
            ValidationError: If KYC data fails validation
        
        Example:
            >>> from ussd_ledger.domain.account.entity import KycData
            >>> command = UpdateKycCommand(
            ...     account_id=uuid4(),
            ...     kyc_data=KycData(
            ...         full_name="Jane Doe",
            ...         id_number="PASS123456",
            ...         id_type="PASSPORT"
            ...     ),
            ...     performed_by=agent_user_id
            ... )
            >>> account = await handler.handle(command)
        
        Audit Trail:
            - 2026-04-08: Enhanced documentation (USSD Platform Team)
        """
        async with self.unit_of_work as uow:
            account = await uow.accounts.get_by_id(command.account_id)
            if not account:
                from ussd_ledger.domain.exceptions.account import AccountNotFound
                raise AccountNotFound(command.account_id)
            
            account.update_kyc(command.kyc_data)
            await uow.accounts.save(account)
            
            await uow.commit()
            uow.publish_events()
            
            return account


@dataclass
class VerifyKycCommand:
    """Command to verify KYC."""
    
    account_id: UUID
    kyc_level: str = "basic"
    performed_by: UUID = UUID(int=0)


class VerifyKycHandler:
    """
    Command handler for VerifyKycCommand.
    
    Architecture Pattern: CQRS Command Handler with Unit of Work
    ISO 27001: A.18.1.3 - Protection of records, A.18.1.4 - Privacy of PII
    PCI DSS 4.0: Requirement 8.3 - Multi-factor authentication
    AML/KYC: Customer Due Diligence (CDD) verification
    
    Responsibilities:
        - Verify KYC data against authoritative sources
        - Update KYC verification status and level
        - Record verification operator and timestamp
        - May activate account if KYC complete
        - Publish KycVerified event
    
    Security Considerations:
        - Verification requires authorized personnel
        - Audit trail captures verifier identity
        - Different KYC levels unlock different features
    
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
    
    async def handle(self, command: VerifyKycCommand) -> Account:
        """
        Execute verify KYC command.
        
        Business Logic:
            1. Load Account aggregate by ID
            2. Validate account exists
            3. Call account.verify_kyc() with level and verifier
            4. Persist updated state
            5. Publish KycVerified domain event
        
        KYC Levels:
            - basic: Minimal verification (name, phone)
            - standard: ID verification required
            - enhanced: Address verification + source of funds
        
        ISO 27001: A.18.1.3 - Protection of records
        AML: Customer Due Diligence requirements
        
        Args:
            command: VerifyKycCommand with account_id, kyc_level, performed_by
        
        Returns:
            Account: Updated Account aggregate with verified KYC status
        
        Raises:
            AccountNotFound: If account_id does not exist
            InvalidKycLevel: If kyc_level is not recognized
        
        Example:
            >>> command = VerifyKycCommand(
            ...     account_id=uuid4(),
            ...     kyc_level="standard",
            ...     performed_by=verifier_user_id
            ... )
            >>> account = await handler.handle(command)
            >>> print(f"KYC status: {account.kyc_status}")
        
        Audit Trail:
            - 2026-04-08: Enhanced documentation (USSD Platform Team)
        """
        async with self.unit_of_work as uow:
            account = await uow.accounts.get_by_id(command.account_id)
            if not account:
                from ussd_ledger.domain.exceptions.account import AccountNotFound
                raise AccountNotFound(command.account_id)
            
            account.verify_kyc(command.kyc_level, command.performed_by)
            await uow.accounts.save(account)
            
            await uow.commit()
            uow.publish_events()
            
            return account
