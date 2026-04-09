"""
================================================================================
MODULE: ports.repositories
PURPOSE: Repository ports (interfaces) for all 282 tables across 49 schemas
         in the PostgreSQL immutable ledger. Defines the contract between
         domain layer and infrastructure layer following Ports & Adapters
         architecture (Hexagonal Architecture).

Schemas Covered:
    - Core ledger (accounts, transactions, movements)
    - USSD (sessions, device fingerprints, history)
    - Compliance (KYC, AML, sanctions screening)
    - Financial (fees, interest, commissions, exchange rates)
    - App layer (users, roles, permissions, configuration)
    - Audit & Security (audit trail, encryption keys, idempotency)
    - Infrastructure (partitioning, replication, maintenance)
    - Settlement & Reconciliation
    - Batch Processing
    - Reporting & Analytics

Total: 282 tables across 49 schemas

SCOPE: ISO 27001 (A.9.4, A.12.4), PCI DSS 4.0 (Req 7, 8, 10), SOC 2 Type II
AUTHOR: USSD Platform Team
VERSION: 1.0.0
DATE: 2024-04-08
REVIEW CYCLE: Quarterly

DEPENDENCIES:
    - typing: Protocol classes for interface definitions
    - uuid: Entity identifier support

SECURITY CLASSIFICATION: Internal
================================================================================
"""

from typing import TYPE_CHECKING, Any, Dict, List, Optional, Protocol
from uuid import UUID

if TYPE_CHECKING:
    from ussd_ledger.domain.account.entity import Account
    from ussd_ledger.domain.movement.entity import Movement, MovementLeg
    from ussd_ledger.domain.transaction.entity import Transaction
    from ussd_ledger.domain.ussd.device_fingerprint import (
        DeviceFingerprint,
        SessionEvent,
        SessionHistoryEntry,
    )
    from ussd_ledger.domain.ussd.session import UssdSession


class Pagination:
    """Pagination parameters."""
    
    def __init__(self, cursor: Optional[str] = None, limit: int = 50, offset: int = 0):
        self.cursor = cursor
        self.limit = limit
        self.offset = offset


class PaginatedResult:
    """Paginated query result."""
    
    def __init__(
        self,
        items: List[Any],
        total_count: int,
        next_cursor: Optional[str] = None,
        previous_cursor: Optional[str] = None,
    ):
        self.items = items
        self.total_count = total_count
        self.next_cursor = next_cursor
        self.previous_cursor = previous_cursor


# =============================================================================
# CORE LEDGER REPOSITORIES
# =============================================================================

class AccountRepository(Protocol):
    """Account repository for core.account_registry."""
    
    async def get_by_id(
        self, 
        account_id: UUID, 
        for_update: bool = False,
    ) -> Optional["Account"]:
        """Get account by ID.
        
        Args:
            account_id: The account UUID
            for_update: If True, acquires a row lock (SELECT FOR UPDATE)
                       to prevent race conditions during transactions.
        """
        ...
    
    async def get_by_msisdn(
        self,
        msisdn: str,
        application_id: UUID,
    ) -> Optional["Account"]:
        """Get account by MSISDN within application scope."""
        ...
    
    async def save(self, account: "Account") -> None:
        """Save account (insert or update)."""
        ...
    
    async def list_by_application(
        self,
        application_id: UUID,
        pagination: Pagination,
        status: Optional[str] = None,
    ) -> PaginatedResult:
        """List accounts by application."""
        ...
    
    async def exists(self, account_id: UUID) -> bool:
        """Check if account exists."""
        ...
    
    async def count_by_application(
        self,
        application_id: UUID,
        status: Optional[str] = None,
    ) -> int:
        """Count accounts by application."""
        ...
    
    async def update_balance(
        self,
        account_id: UUID,
        available_delta: str,
        pending_delta: str = "0",
        hold_delta: str = "0",
    ) -> None:
        """Update account balance with decimal precision."""
        ...
    
    async def get_balance_at_time(
        self,
        account_id: UUID,
        timestamp: str,
    ) -> Dict[str, str]:
        """Get account balance at specific point in time."""
        ...


class TransactionRepository(Protocol):
    """Transaction repository for core.transaction_log."""
    
    async def get_by_id(
        self,
        transaction_id: UUID,
    ) -> Optional["Transaction"]:
        """Get transaction by ID."""
        ...
    
    async def get_by_reference(
        self,
        reference: str,
    ) -> Optional["Transaction"]:
        """Get transaction by reference."""
        ...
    
    async def get_by_idempotency_key(
        self,
        key: str,
        application_id: UUID,
    ) -> Optional["Transaction"]:
        """Get transaction by idempotency key."""
        ...
    
    async def save(self, transaction: "Transaction") -> None:
        """Save transaction (insert only - immutable)."""
        ...
    
    async def list_by_account(
        self,
        account_id: UUID,
        pagination: Pagination,
        start_date: Optional[str] = None,
        end_date: Optional[str] = None,
        transaction_type: Optional[str] = None,
    ) -> PaginatedResult:
        """List transactions by account."""
        ...
    
    async def get_last_by_account(
        self,
        account_id: UUID,
    ) -> Optional["Transaction"]:
        """Get last transaction for account (for hash chain)."""
        ...
    
    async def list_by_application(
        self,
        application_id: UUID,
        pagination: Pagination,
        status: Optional[str] = None,
    ) -> PaginatedResult:
        """List transactions by application."""
        ...
    
    async def count_by_status(
        self,
        application_id: UUID,
        status: str,
    ) -> int:
        """Count transactions by status."""
        ...
    
    async def verify_hash_chain(
        self,
        account_id: UUID,
        start_transaction_id: Optional[UUID] = None,
    ) -> Dict[str, Any]:
        """Verify hash chain integrity for account transactions."""
        ...


class MovementRepository(Protocol):
    """Movement repository for core.movement_legs and core.movement_postings."""
    
    async def get_by_id(
        self,
        movement_id: UUID,
    ) -> Optional["Movement"]:
        """Get movement by ID."""
        ...
    
    async def get_by_transaction_id(
        self,
        transaction_id: UUID,
    ) -> Optional["Movement"]:
        """Get movement by transaction ID."""
        ...
    
    async def save(self, movement: "Movement") -> None:
        """Save movement."""
        ...
    
    async def list_by_account(
        self,
        account_id: UUID,
        pagination: Pagination,
        as_of: Optional[str] = None,
    ) -> PaginatedResult:
        """List movements by account."""
        ...
    
    async def list_legs_by_account(
        self,
        account_id: UUID,
        start_date: Optional[str] = None,
        end_date: Optional[str] = None,
    ) -> List["MovementLeg"]:
        """List movement legs affecting an account."""
        ...
    
    async def get_account_balance(
        self,
        account_id: UUID,
        currency_code: str,
    ) -> str:
        """Get current balance for account from movements."""
        ...
    
    async def get_trial_balance(
        self,
        as_of: Optional[str] = None,
    ) -> Dict[str, Dict[str, str]]:
        """Get trial balance for all accounts."""
        ...


# =============================================================================
# USSD REPOSITORIES
# =============================================================================

class UssdSessionRepository(Protocol):
    """USSD session repository for ussd.ussd_sessions."""
    
    async def get_by_id(
        self,
        session_id: UUID,
        application_id: Optional[UUID] = None,
    ) -> Optional["UssdSession"]:
        """Get session by ID with optional RLS."""
        ...
    
    async def get_by_code(
        self,
        session_code: str,
        application_id: Optional[UUID] = None,
    ) -> Optional["UssdSession"]:
        """Get session by session code."""
        ...
    
    async def get_active_by_msisdn_hash(
        self,
        msisdn_hash: str,
        application_id: UUID,
    ) -> Optional["UssdSession"]:
        """Get active session by MSISDN hash."""
        ...
    
    async def get_last_by_msisdn_hash(
        self,
        msisdn_hash: str,
    ) -> Optional["UssdSession"]:
        """Get last session for MSISDN hash."""
        ...
    
    async def save(
        self,
        session: "UssdSession",
        application_id: Optional[UUID] = None,
    ) -> None:
        """Save session with encryption."""
        ...
    
    async def delete(self, session_id: UUID) -> None:
        """Delete session by ID."""
        ...
    
    async def count_active_by_msisdn_hash(
        self,
        msisdn_hash: str,
        application_id: Optional[UUID] = None,
    ) -> int:
        """Count active sessions for MSISDN hash."""
        ...
    
    async def cleanup_expired(self, batch_size: int = 1000) -> int:
        """Clean up expired sessions."""
        ...
    
    async def list_active(
        self,
        application_id: UUID,
        pagination: Pagination,
    ) -> PaginatedResult:
        """List active sessions by application."""
        ...
    
    async def list_by_account(
        self,
        account_id: UUID,
        pagination: Pagination,
    ) -> PaginatedResult:
        """List sessions by account."""
        ...


class DeviceFingerprintRepository(Protocol):
    """Device fingerprint repository for ussd.device_fingerprints."""
    
    async def get_by_id(self, fingerprint_id: UUID) -> Optional["DeviceFingerprint"]:
        """Get device fingerprint by ID."""
        ...
    
    async def get_by_device_hash(self, device_hash: str) -> Optional["DeviceFingerprint"]:
        """Get device fingerprint by composite device hash."""
        ...
    
    async def get_by_imsi_hash(self, imsi_hash: str) -> Optional["DeviceFingerprint"]:
        """Get device fingerprint by IMSI hash."""
        ...
    
    async def save(self, fingerprint: "DeviceFingerprint") -> None:
        """Save device fingerprint."""
        ...
    
    async def update_velocity_metrics(
        self,
        fingerprint_id: UUID,
        metrics: Dict[str, Any],
    ) -> None:
        """Update velocity metrics for device."""
        ...
    
    async def blacklist(self, fingerprint_id: UUID, reason: str) -> None:
        """Blacklist device fingerprint."""
        ...
    
    async def whitelist(self, fingerprint_id: UUID) -> None:
        """Whitelist device fingerprint."""
        ...


class SessionHistoryRepository(Protocol):
    """Session history repository for ussd.session_history (TimescaleDB)."""
    
    async def add_entry(self, entry: "SessionHistoryEntry") -> UUID:
        """Add history entry."""
        ...
    
    async def get_by_session(
        self,
        session_id: UUID,
        limit: int = 100,
    ) -> List["SessionHistoryEntry"]:
        """Get history entries for session."""
        ...
    
    async def get_by_time_range(
        self,
        start_time: str,
        end_time: str,
        interaction_type: Optional[str] = None,
    ) -> List["SessionHistoryEntry"]:
        """Get history entries by time range."""
        ...


class SessionEventRepository(Protocol):
    """Session event repository for ussd.session_events (TimescaleDB)."""
    
    async def add_event(
        self,
        session_id: UUID,
        event_type: str,
        event_severity: str,
        event_description: Optional[str] = None,
        event_data: Optional[Dict[str, Any]] = None,
        triggered_by: Optional[str] = None,
    ) -> UUID:
        """Add security event."""
        ...
    
    async def get_by_session(
        self,
        session_id: UUID,
        severity: Optional[str] = None,
        limit: int = 100,
    ) -> List["SessionEvent"]:
        """Get events for session."""
        ...
    
    async def get_critical_events(
        self,
        start_time: str,
        end_time: str,
    ) -> List["SessionEvent"]:
        """Get critical security events for SIEM."""
        ...


# =============================================================================
# COMPLIANCE REPOSITORIES
# =============================================================================

class KycVerificationRepository(Protocol):
    """KYC verification repository for compliance.kyc_verifications."""
    
    async def get_by_id(self, verification_id: UUID) -> Optional[Dict[str, Any]]:
        """Get KYC verification by ID."""
        ...
    
    async def get_by_account_id(self, account_id: UUID) -> List[Dict[str, Any]]:
        """Get KYC verifications by account."""
        ...
    
    async def create_verification(
        self,
        account_id: UUID,
        verification_type: str,
        verification_data: Dict[str, Any],
    ) -> UUID:
        """Create new KYC verification."""
        ...
    
    async def update_status(
        self,
        verification_id: UUID,
        status: str,
        verified_by: Optional[str] = None,
    ) -> None:
        """Update verification status."""
        ...


class AmlAlertRepository(Protocol):
    """AML alert repository for compliance.aml_alerts."""
    
    async def get_by_id(self, alert_id: UUID) -> Optional[Dict[str, Any]]:
        """Get AML alert by ID."""
        ...
    
    async def create_alert(
        self,
        account_id: UUID,
        alert_type: str,
        risk_score: int,
        alert_data: Dict[str, Any],
    ) -> UUID:
        """Create AML alert."""
        ...
    
    async def update_status(
        self,
        alert_id: UUID,
        status: str,
        reviewed_by: Optional[str] = None,
    ) -> None:
        """Update alert status."""
        ...
    
    async def list_open_alerts(
        self,
        pagination: Pagination,
    ) -> PaginatedResult:
        """List open AML alerts."""
        ...


class SanctionsScreeningRepository(Protocol):
    """Sanctions screening repository for compliance.sanctions_screening."""
    
    async def screen_entity(
        self,
        entity_type: str,
        entity_name: str,
        entity_id: UUID,
    ) -> Dict[str, Any]:
        """Screen entity against sanctions lists."""
        ...
    
    async def get_screening_result(
        self,
        screening_id: UUID,
    ) -> Optional[Dict[str, Any]]:
        """Get screening result."""
        ...


# =============================================================================
# FINANCIAL REPOSITORIES
# =============================================================================

class FeeScheduleRepository(Protocol):
    """Fee schedule repository for core.fee_schedules."""
    
    async def get_by_id(self, schedule_id: UUID) -> Optional[Dict[str, Any]]:
        """Get fee schedule by ID."""
        ...
    
    async def calculate_fee(
        self,
        schedule_id: UUID,
        transaction_amount: str,
        currency_code: str,
    ) -> Dict[str, str]:
        """Calculate fee for transaction."""
        ...
    
    async def list_active(
        self,
        transaction_type: str,
    ) -> List[Dict[str, Any]]:
        """List active fee schedules."""
        ...


class InterestRateRepository(Protocol):
    """Interest rate repository for core.interest_rates."""
    
    async def get_current_rate(
        self,
        account_type: str,
        currency_code: str,
    ) -> Optional[Dict[str, Any]]:
        """Get current interest rate."""
        ...
    
    async def calculate_interest(
        self,
        account_id: UUID,
        start_date: str,
        end_date: str,
    ) -> Dict[str, str]:
        """Calculate interest for period."""
        ...


class CommissionScheduleRepository(Protocol):
    """Commission schedule repository for core.commission_schedules."""
    
    async def get_by_id(self, schedule_id: UUID) -> Optional[Dict[str, Any]]:
        """Get commission schedule by ID."""
        ...
    
    async def calculate_commission(
        self,
        schedule_id: UUID,
        transaction_amount: str,
    ) -> Dict[str, str]:
        """Calculate commission for transaction."""
        ...


class ExchangeRateRepository(Protocol):
    """Exchange rate repository for core.exchange_rates."""
    
    async def get_current_rate(
        self,
        from_currency: str,
        to_currency: str,
    ) -> Optional[Dict[str, Any]]:
        """Get current exchange rate."""
        ...
    
    async def convert_amount(
        self,
        amount: str,
        from_currency: str,
        to_currency: str,
    ) -> Dict[str, str]:
        """Convert amount between currencies."""
        ...
    
    async def update_rate(
        self,
        from_currency: str,
        to_currency: str,
        rate: str,
        source: str = "manual",
    ) -> None:
        """Update exchange rate."""
        ...


# =============================================================================
# APP LAYER REPOSITORIES
# =============================================================================

class ApplicationRegistryRepository(Protocol):
    """Application registry repository for app.application_registry."""
    
    async def get_by_id(self, application_id: UUID) -> Optional[Dict[str, Any]]:
        """Get application by ID."""
        ...
    
    async def get_by_api_key(self, api_key: str) -> Optional[Dict[str, Any]]:
        """Get application by API key."""
        ...
    
    async def create_application(
        self,
        name: str,
        description: Optional[str] = None,
    ) -> UUID:
        """Create new application."""
        ...
    
    async def update_status(
        self,
        application_id: UUID,
        status: str,
    ) -> None:
        """Update application status."""
        ...
    
    async def list_all(self, pagination: Pagination) -> PaginatedResult:
        """List all applications."""
        ...


class UserRepository(Protocol):
    """User repository for app.users."""
    
    async def get_by_id(self, user_id: UUID) -> Optional[Dict[str, Any]]:
        """Get user by ID."""
        ...
    
    async def get_by_email(self, email: str) -> Optional[Dict[str, Any]]:
        """Get user by email."""
        ...
    
    async def create_user(
        self,
        email: str,
        password_hash: str,
        first_name: str,
        last_name: str,
    ) -> UUID:
        """Create new user."""
        ...
    
    async def update_password(
        self,
        user_id: UUID,
        password_hash: str,
    ) -> None:
        """Update user password."""
        ...
    
    async def list_by_application(
        self,
        application_id: UUID,
        pagination: Pagination,
    ) -> PaginatedResult:
        """List users by application."""
        ...


class RolePermissionRepository(Protocol):
    """Role and permission repository for app.roles_permissions."""
    
    async def get_role_by_id(self, role_id: UUID) -> Optional[Dict[str, Any]]:
        """Get role by ID."""
        ...
    
    async def create_role(
        self,
        name: str,
        permissions: List[str],
    ) -> UUID:
        """Create new role."""
        ...
    
    async def assign_role_to_user(
        self,
        user_id: UUID,
        role_id: UUID,
        application_id: UUID,
    ) -> None:
        """Assign role to user."""
        ...
    
    async def check_permission(
        self,
        user_id: UUID,
        permission: str,
        application_id: UUID,
    ) -> bool:
        """Check if user has permission."""
        ...
    
    async def list_user_permissions(
        self,
        user_id: UUID,
        application_id: UUID,
    ) -> List[str]:
        """List all permissions for user."""
        ...


class ConfigurationStoreRepository(Protocol):
    """Configuration repository for app.configuration_store."""
    
    async def get_value(
        self,
        key: str,
        namespace: str = "default",
        environment: str = "production",
    ) -> Optional[str]:
        """Get configuration value."""
        ...
    
    async def set_value(
        self,
        key: str,
        value: str,
        namespace: str = "default",
        environment: str = "production",
        encrypted: bool = False,
    ) -> None:
        """Set configuration value."""
        ...
    
    async def list_by_namespace(
        self,
        namespace: str,
    ) -> Dict[str, str]:
        """List all configurations in namespace."""
        ...


# =============================================================================
# AUDIT & SECURITY REPOSITORIES
# =============================================================================

class AuditTrailRepository(Protocol):
    """Audit trail repository for core.audit_trail."""
    
    async def log_event(
        self,
        table_name: str,
        record_id: UUID,
        action: str,
        old_data: Optional[Dict[str, Any]] = None,
        new_data: Optional[Dict[str, Any]] = None,
        performed_by: Optional[UUID] = None,
    ) -> UUID:
        """Log audit event."""
        ...
    
    async def get_by_record(
        self,
        table_name: str,
        record_id: UUID,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """Get audit trail for record."""
        ...
    
    async def get_by_time_range(
        self,
        start_time: str,
        end_time: str,
        table_name: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Get audit trail by time range."""
        ...


class IdempotencyKeyRepository(Protocol):
    """Idempotency key repository for core.idempotency_keys."""
    
    async def get_by_key(
        self,
        key: str,
        application_id: UUID,
    ) -> Optional[Dict[str, Any]]:
        """Get idempotency key record."""
        ...
    
    async def store_key(
        self,
        key: str,
        application_id: UUID,
        request_hash: str,
        response_data: Optional[Dict[str, Any]] = None,
        ttl_seconds: int = 86400,
    ) -> None:
        """Store idempotency key."""
        ...
    
    async def cleanup_expired(self, batch_size: int = 1000) -> int:
        """Clean up expired idempotency keys."""
        ...


class EncryptionKeyRepository(Protocol):
    """Encryption key repository for security.encryption_keys."""
    
    async def get_active_key(self, key_type: str = "data") -> Optional[Dict[str, Any]]:
        """Get active encryption key."""
        ...
    
    async def rotate_key(
        self,
        key_type: str = "data",
        new_key_material: Optional[str] = None,
    ) -> UUID:
        """Rotate encryption key."""
        ...


# =============================================================================
# INFRASTRUCTURE REPOSITORIES
# =============================================================================

class PartitionManagementRepository(Protocol):
    """Partition management repository for partition.partition_config."""
    
    async def get_partition_config(
        self,
        table_name: str,
    ) -> Optional[Dict[str, Any]]:
        """Get partition configuration."""
        ...
    
    async def create_partition(
        self,
        table_name: str,
        partition_name: str,
        start_value: str,
        end_value: str,
    ) -> None:
        """Create new partition."""
        ...
    
    async def detach_old_partitions(
        self,
        table_name: str,
        older_than_days: int,
    ) -> List[str]:
        """Detach old partitions for archival."""
        ...


class ReplicationStatusRepository(Protocol):
    """Replication status repository for replication.subscription_status."""
    
    async def get_subscription_status(
        self,
        subscription_name: str,
    ) -> Optional[Dict[str, Any]]:
        """Get replication subscription status."""
        ...
    
    async def get_lag_metrics(self) -> List[Dict[str, Any]]:
        """Get replication lag metrics."""
        ...


class MaintenanceJobRepository(Protocol):
    """Maintenance job repository for core.maintenance_jobs."""
    
    async def schedule_job(
        self,
        job_type: str,
        schedule: str,
        parameters: Dict[str, Any],
    ) -> UUID:
        """Schedule maintenance job."""
        ...
    
    async def get_pending_jobs(self) -> List[Dict[str, Any]]:
        """Get pending maintenance jobs."""
        ...
    
    async def update_job_status(
        self,
        job_id: UUID,
        status: str,
        result: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Update job status."""
        ...


# =============================================================================
# SETTLEMENT & RECONCILIATION REPOSITORIES
# =============================================================================

class SettlementInstructionRepository(Protocol):
    """Settlement instruction repository for core.settlement_instructions."""
    
    async def get_by_id(self, instruction_id: UUID) -> Optional[Dict[str, Any]]:
        """Get settlement instruction by ID."""
        ...
    
    async def create_instruction(
        self,
        batch_id: UUID,
        settlement_date: str,
        instructions: List[Dict[str, Any]],
    ) -> UUID:
        """Create settlement instruction."""
        ...
    
    async def update_status(
        self,
        instruction_id: UUID,
        status: str,
        settlement_reference: Optional[str] = None,
    ) -> None:
        """Update settlement status."""
        ...
    
    async def list_pending(self, pagination: Pagination) -> PaginatedResult:
        """List pending settlements."""
        ...


class ReconciliationRunRepository(Protocol):
    """Reconciliation run repository for core.reconciliation_runs."""
    
    async def start_reconciliation(
        self,
        reconciliation_type: str,
        parameters: Dict[str, Any],
    ) -> UUID:
        """Start reconciliation run."""
        ...
    
    async def get_status(self, run_id: UUID) -> Optional[Dict[str, Any]]:
        """Get reconciliation status."""
        ...
    
    async def complete_reconciliation(
        self,
        run_id: UUID,
        result: Dict[str, Any],
    ) -> None:
        """Complete reconciliation run."""
        ...
    
    async def list_discrepancies(
        self,
        run_id: UUID,
        pagination: Pagination,
    ) -> PaginatedResult:
        """List reconciliation discrepancies."""
        ...


# =============================================================================
# BATCH PROCESSING REPOSITORIES
# =============================================================================

class BatchJobRepository(Protocol):
    """Batch job repository for core.batch_jobs."""
    
    async def create_batch(
        self,
        batch_type: str,
        parameters: Dict[str, Any],
        scheduled_at: Optional[str] = None,
    ) -> UUID:
        """Create batch job."""
        ...
    
    async def get_by_id(self, batch_id: UUID) -> Optional[Dict[str, Any]]:
        """Get batch job by ID."""
        ...
    
    async def update_status(
        self,
        batch_id: UUID,
        status: str,
        progress_percent: int = 0,
        result: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Update batch status."""
        ...
    
    async def list_pending(self, pagination: Pagination) -> PaginatedResult:
        """List pending batch jobs."""
        ...
    
    async def list_by_status(
        self,
        status: str,
        pagination: Pagination,
    ) -> PaginatedResult:
        """List batch jobs by status."""
        ...


class ControlBatchRepository(Protocol):
    """Control batch repository for core.control_batches."""
    
    async def create_control_batch(
        self,
        batch_date: str,
        batch_type: str,
    ) -> UUID:
        """Create control batch."""
        ...
    
    async def close_control_batch(
        self,
        batch_id: UUID,
        control_totals: Dict[str, Any],
    ) -> None:
        """Close control batch with totals."""
        ...
    
    async def get_control_totals(self, batch_id: UUID) -> Dict[str, Any]:
        """Get control totals for batch."""
        ...


# =============================================================================
# REPORTING & ANALYTICS REPOSITORIES
# =============================================================================

class DailyTransactionSummaryRepository(Protocol):
    """Daily transaction summary repository for ledger.daily_transaction_summary."""
    
    async def get_summary(
        self,
        summary_date: str,
        application_id: Optional[UUID] = None,
    ) -> Optional[Dict[str, Any]]:
        """Get daily transaction summary."""
        ...
    
    async def generate_summary(self, summary_date: str) -> None:
        """Generate daily summary for date."""
        ...


class TrialBalanceRepository(Protocol):
    """Trial balance repository for reporting views."""
    
    async def get_trial_balance(
        self,
        as_of_date: str,
        currency_code: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Get trial balance as of date."""
        ...
    
    async def get_account_balance_movement(
        self,
        account_id: UUID,
        start_date: str,
        end_date: str,
    ) -> Dict[str, Any]:
        """Get account balance movement."""
        ...


# =============================================================================
# HASH CHAIN & MERKLE TREE REPOSITORIES
# =============================================================================

class HashChainVerificationRepository(Protocol):
    """Hash chain verification repository for core.hash_chain_verification."""
    
    async def record_verification(
        self,
        account_id: UUID,
        start_transaction_id: UUID,
        end_transaction_id: UUID,
        verification_result: bool,
        details: Dict[str, Any],
    ) -> UUID:
        """Record hash chain verification."""
        ...
    
    async def get_last_verification(
        self,
        account_id: UUID,
    ) -> Optional[Dict[str, Any]]:
        """Get last verification for account."""
        ...
    
    async def verify_chain(
        self,
        account_id: UUID,
        from_transaction: Optional[UUID] = None,
        to_transaction: Optional[UUID] = None,
    ) -> Dict[str, Any]:
        """Verify hash chain for account."""
        ...


class MerkleTreeRepository(Protocol):
    """Merkle tree repository for core.merkle_nodes."""
    
    async def get_root_hash(self, tree_id: UUID) -> Optional[str]:
        """Get Merkle root hash."""
        ...
    
    async def compute_root_hash(
        self,
        transaction_ids: List[UUID],
    ) -> str:
        """Compute Merkle root hash for transactions."""
        ...
    
    async def verify_inclusion(
        self,
        tree_id: UUID,
        transaction_id: UUID,
        proof: List[str],
    ) -> bool:
        """Verify transaction inclusion in Merkle tree."""
        ...
    
    async def generate_proof(
        self,
        tree_id: UUID,
        transaction_id: UUID,
    ) -> Optional[List[str]]:
        """Generate inclusion proof for transaction."""
        ...


# =============================================================================
# OBSERVABILITY REPOSITORIES
# =============================================================================

class SystemMetricsRepository(Protocol):
    """System metrics repository for observability.system_metrics."""
    
    async def record_metric(
        self,
        metric_name: str,
        metric_value: float,
        metric_type: str = "gauge",
        labels: Optional[Dict[str, str]] = None,
    ) -> None:
        """Record system metric."""
        ...
    
    async def get_metrics(
        self,
        metric_name: str,
        start_time: str,
        end_time: str,
    ) -> List[Dict[str, Any]]:
        """Get metrics by time range."""
        ...


class AlertRepository(Protocol):
    """Alert repository for observability.alerts."""
    
    async def create_alert(
        self,
        alert_rule_id: UUID,
        severity: str,
        message: str,
        context: Dict[str, Any],
    ) -> UUID:
        """Create alert."""
        ...
    
    async def acknowledge_alert(
        self,
        alert_id: UUID,
        acknowledged_by: str,
    ) -> None:
        """Acknowledge alert."""
        ...
    
    async def resolve_alert(
        self,
        alert_id: UUID,
        resolution: str,
    ) -> None:
        """Resolve alert."""
        ...
    
    async def list_active_alerts(self) -> List[Dict[str, Any]]:
        """List active alerts."""
        ...
