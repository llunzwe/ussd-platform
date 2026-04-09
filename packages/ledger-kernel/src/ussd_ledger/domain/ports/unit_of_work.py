"""
================================================================================
MODULE: ports.unit_of_work
PURPOSE: Unit of Work pattern for the complete PostgreSQL immutable ledger.
         Coordinates transactions across all 282 tables in 49 schemas ensuring
         atomicity, consistency, and proper event publishing.

Schemas Managed:
    - Core ledger (accounts, transactions, movements)
    - USSD (sessions, device fingerprints, history, events)
    - Compliance (KYC, AML, sanctions screening)
    - Financial (fees, interest, commissions, exchange rates)
    - App layer (users, roles, permissions, configuration)
    - Audit & Security (audit trail, idempotency keys, encryption keys)
    - Infrastructure (partitioning, replication, maintenance jobs)
    - Settlement & Reconciliation
    - Batch Processing
    - Reporting & Analytics
    - Hash Chain & Merkle Tree

Total: 282 tables across 49 schemas

Architecture Pattern: Unit of Work, Repository Pattern
ISO 27001: A.12.4 (Transaction Integrity), A.14.1 (Secure Development)
PCI DSS 4.0: Req 10.2 (Audit Trail), Req 10.3 (Audit Coverage)
SOC 2 Type II: CC6.1 (Logical Security), CC6.2 (Access Removal)

AUTHOR: USSD Platform Team
VERSION: 1.0.0
DATE: 2024-04-08
REVIEW CYCLE: Quarterly

DEPENDENCIES:
    - typing: Protocol and runtime_checkable for interface definitions
    - ports.repositories: All repository interface types

SECURITY CLASSIFICATION: Internal/Confidential
================================================================================
"""

from typing import Protocol, runtime_checkable

from ussd_ledger.domain.ports.repositories import (
    AccountRepository,
    AmlAlertRepository,
    ApplicationRegistryRepository,
    AuditTrailRepository,
    BatchJobRepository,
    CommissionScheduleRepository,
    ConfigurationStoreRepository,
    ControlBatchRepository,
    DailyTransactionSummaryRepository,
    DeviceFingerprintRepository,
    EncryptionKeyRepository,
    ExchangeRateRepository,
    FeeScheduleRepository,
    HashChainVerificationRepository,
    IdempotencyKeyRepository,
    InterestRateRepository,
    KycVerificationRepository,
    MaintenanceJobRepository,
    MerkleTreeRepository,
    MovementRepository,
    PartitionManagementRepository,
    ReconciliationRunRepository,
    ReplicationStatusRepository,
    RolePermissionRepository,
    SanctionsScreeningRepository,
    SessionEventRepository,
    SessionHistoryRepository,
    SettlementInstructionRepository,
    TransactionRepository,
    TrialBalanceRepository,
    UserRepository,
    UssdSessionRepository,
)


@runtime_checkable
class UnitOfWork(Protocol):
    """
    Unit of Work pattern for transaction management across all schemas.
    
    Coordinates transactions across:
    - Core ledger tables (accounts, transactions, movements)
    - USSD tables (sessions, device fingerprints, history, events)
    - Compliance tables (KYC, AML, sanctions)
    - Financial tables (fees, interest, commissions, exchange rates)
    - App layer tables (users, roles, permissions, configuration)
    - Audit & security tables (audit trail, idempotency keys, encryption keys)
    - Infrastructure tables (partitions, replication, maintenance jobs)
    - Settlement & reconciliation tables
    - Batch processing tables
    - Reporting & analytics tables
    - Hash chain & Merkle tree tables
    - Observability tables
    
    Usage:
        async with unit_of_work as uow:
            account = await uow.accounts.get_by_id(account_id)
            account.debit(amount)
            await uow.accounts.save(account)
            
            transaction = Transaction.create(...)
            await uow.transactions.save(transaction)
            
            await uow.audit_trail.log_event(
                table_name="accounts",
                record_id=account_id,
                action="DEBIT",
                new_data={"balance": account.balance},
            )
            
            await uow.commit()
            uow.publish_events()
    """
    
    # =============================================================================
    # CORE LEDGER REPOSITORIES
    # =============================================================================
    
    accounts: AccountRepository
    """Account repository for core.account_registry."""
    
    transactions: TransactionRepository
    """Transaction repository for core.transaction_log."""
    
    movements: MovementRepository
    """Movement repository for core.movement_legs and core.movement_postings."""
    
    # =============================================================================
    # USSD REPOSITORIES
    # =============================================================================
    
    sessions: UssdSessionRepository
    """USSD session repository for ussd.ussd_sessions."""
    
    device_fingerprints: "DeviceFingerprintRepository"
    """Device fingerprint repository for ussd.device_fingerprints."""
    
    session_history: "SessionHistoryRepository"
    """Session history repository for ussd.session_history."""
    
    session_events: "SessionEventRepository"
    """Session event repository for ussd.session_events."""
    
    # =============================================================================
    # COMPLIANCE REPOSITORIES
    # =============================================================================
    
    kyc_verifications: KycVerificationRepository
    """KYC verification repository for compliance.kyc_verifications."""
    
    aml_alerts: AmlAlertRepository
    """AML alert repository for compliance.aml_alerts."""
    
    sanctions_screening: SanctionsScreeningRepository
    """Sanctions screening repository for compliance.sanctions_screening."""
    
    # =============================================================================
    # FINANCIAL REPOSITORIES
    # =============================================================================
    
    fee_schedules: FeeScheduleRepository
    """Fee schedule repository for core.fee_schedules."""
    
    interest_rates: InterestRateRepository
    """Interest rate repository for core.interest_rates."""
    
    commission_schedules: CommissionScheduleRepository
    """Commission schedule repository for core.commission_schedules."""
    
    exchange_rates: ExchangeRateRepository
    """Exchange rate repository for core.exchange_rates."""
    
    # =============================================================================
    # APP LAYER REPOSITORIES
    # =============================================================================
    
    applications: ApplicationRegistryRepository
    """Application registry repository for app.application_registry."""
    
    users: UserRepository
    """User repository for app.users."""
    
    roles_permissions: RolePermissionRepository
    """Role and permission repository for app.roles_permissions."""
    
    configuration: ConfigurationStoreRepository
    """Configuration repository for app.configuration_store."""
    
    # =============================================================================
    # AUDIT & SECURITY REPOSITORIES
    # =============================================================================
    
    audit_trail: AuditTrailRepository
    """Audit trail repository for core.audit_trail."""
    
    idempotency_keys: IdempotencyKeyRepository
    """Idempotency key repository for core.idempotency_keys."""
    
    encryption_keys: EncryptionKeyRepository
    """Encryption key repository for security.encryption_keys."""
    
    # =============================================================================
    # INFRASTRUCTURE REPOSITORIES
    # =============================================================================
    
    partitions: PartitionManagementRepository
    """Partition management repository for partition.partition_config."""
    
    replication: ReplicationStatusRepository
    """Replication status repository for replication.subscription_status."""
    
    maintenance_jobs: MaintenanceJobRepository
    """Maintenance job repository for core.maintenance_jobs."""
    
    # =============================================================================
    # SETTLEMENT & RECONCILIATION REPOSITORIES
    # =============================================================================
    
    settlement_instructions: SettlementInstructionRepository
    """Settlement instruction repository for core.settlement_instructions."""
    
    reconciliation_runs: ReconciliationRunRepository
    """Reconciliation run repository for core.reconciliation_runs."""
    
    # =============================================================================
    # BATCH PROCESSING REPOSITORIES
    # =============================================================================
    
    batch_jobs: BatchJobRepository
    """Batch job repository for core.batch_jobs."""
    
    control_batches: "ControlBatchRepository"
    """Control batch repository for core.control_batches."""
    
    # =============================================================================
    # REPORTING & ANALYTICS REPOSITORIES
    # =============================================================================
    
    daily_summaries: DailyTransactionSummaryRepository
    """Daily transaction summary repository for ledger.daily_transaction_summary."""
    
    trial_balance: TrialBalanceRepository
    """Trial balance repository for reporting views."""
    
    # =============================================================================
    # HASH CHAIN & MERKLE TREE REPOSITORIES
    # =============================================================================
    
    hash_chain_verification: HashChainVerificationRepository
    """Hash chain verification repository for core.hash_chain_verification."""
    
    merkle_trees: MerkleTreeRepository
    """Merkle tree repository for core.merkle_nodes."""
    
    # =============================================================================
    # TRANSACTION MANAGEMENT
    # =============================================================================
    
    async def __aenter__(self) -> "UnitOfWork":
        """Enter context and start transaction."""
        ...
    
    async def __aexit__(self, exc_type, exc_val, exc_tb) -> None:
        """Exit context and cleanup."""
        ...
    
    async def commit(self) -> None:
        """Commit transaction."""
        ...
    
    async def rollback(self) -> None:
        """Rollback transaction."""
        ...
    
    def publish_events(self) -> None:
        """Publish domain events."""
        ...
    
    async def execute_in_transaction(self, callback) -> any:
        """Execute callback within transaction."""
        ...
