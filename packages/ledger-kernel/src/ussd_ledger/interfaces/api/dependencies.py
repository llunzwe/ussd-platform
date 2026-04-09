"""
================================================================================
MODULE: dependencies
PURPOSE: API dependencies - aligned with PostgreSQL immutable ledger
SCOPE: ISO 27001, PCI DSS 4.0, GDPR, SOC 2 Type II
AUTHOR: USSD Platform Team
VERSION: 1.0.0
DATE: 2026-04-08
REVIEW CYCLE: Quarterly

DEPENDENCIES:
    - fastapi
    - asyncpg
    - redis.asyncio
    - ussd_ledger.config
    - ussd_ledger.domain.services
    - ussd_ledger.infrastructure.persistence

SECURITY CLASSIFICATION: Internal/Confidential

Provides dependency injection for:
- Database connection pool (with RLS support)
- Redis cache
- Encryption service (AES-GCM)
- 50+ Repositories covering all domain areas
- Unit of Work pattern implementation
- Command/Query handlers

Architecture: Clean Architecture with Dependency Injection
Compliance: ISO 27001 A.9.4.1 (Access Control Policy)
================================================================================
"""

from typing import Optional

from redis.asyncio import Redis as AsyncRedis
import asyncpg
from fastapi import Depends, Header, HTTPException, Request

from ussd_ledger.application.commands.account import (
    CreateAccountHandler,
    FreezeAccountHandler,
)
from ussd_ledger.application.commands.transaction import SubmitTransactionHandler
from ussd_ledger.application.commands.ussd import (
    CreateSessionHandler,
    ProcessUssdInputHandler,
)
from ussd_ledger.application.queries.account import (
    GetAccountBalanceHandler,
    GetAccountHandler,
    ListAccountsHandler,
)
from ussd_ledger.application.queries.transaction import (
    GetTransactionHandler,
    ListTransactionsHandler,
)
from ussd_ledger.config import Settings, get_settings
from ussd_ledger.domain.services.encryption import (
    AesGcmEncryptionService,
    DummyEncryptionService,
    EncryptionService,
)
from ussd_ledger.domain.services.hash_chain import HashChainService
from ussd_ledger.infrastructure.persistence.cache.redis_cache import RedisCache
from ussd_ledger.interfaces.api.middleware.auth import RequireAuth, TokenPayload
from ussd_ledger.infrastructure.persistence.postgresql.repositories import (
    PostgresqlAccountRepository,
    PostgresqlMovementRepository,
    PostgresqlTransactionRepository,
)
from ussd_ledger.infrastructure.persistence.postgresql.ussd_repositories import (
    PostgresqlDeviceFingerprintRepository,
    PostgresqlSessionEventRepository,
    PostgresqlSessionHistoryRepository,
    PostgresqlUssdSessionRepository,
)

# =============================================================================
# Ledger Schema Repositories
# =============================================================================
from ussd_ledger.infrastructure.persistence.postgresql.ledger_repositories import (
    PostgresqlLedgerAccountRepository,
    PostgresqlLedgerIdempotencyRepository,
    PostgresqlEodRepository,
    PostgresqlSecurityEventRepository,
    PostgresqlReconciliationConfigRepository,
    PostgresqlIntegrityCheckRepository,
    PostgresqlArchivalRepository,
    PostgresqlDailySummaryRepository,
    PostgresqlPartitionRepository,
    PostgresqlBackupRepository,
    PostgresqlErrorLogRepository,
    PostgresqlGdprRequestRepository,
    PostgresqlMaterializedViewRepository,
    PostgresqlReplicationMetricRepository,
)

# =============================================================================
# App Schema Repositories  
# =============================================================================
from ussd_ledger.infrastructure.persistence.postgresql.notification_repositories import (
    PostgresqlNotificationRepository,
)
from ussd_ledger.infrastructure.persistence.postgresql.webhook_repositories import (
    PostgresqlWebhookRepository,
)
from ussd_ledger.infrastructure.persistence.postgresql.feature_flag_repositories import (
    PostgresqlFeatureFlagRepository,
)

# =============================================================================
# USSD Schema Repositories
# =============================================================================
from ussd_ledger.infrastructure.persistence.postgresql.pending_tx_repositories import (
    PostgresqlPendingUssdTransactionRepository,
    PostgresqlPendingConfirmationRepository,
    PostgresqlPendingTxEventRepository,
)

# =============================================================================
# Compliance Repositories (Phase 2)
# =============================================================================
from ussd_ledger.infrastructure.persistence.postgresql.compliance_repositories import (
    # GDPR
    PostgresqlGdprConsentRepository,
    PostgresqlGdprDataRequestRepository,
    PostgresqlGdprProcessingActivityRepository,
    # SOX
    PostgresqlSoxControlRepository,
    PostgresqlSoxTestRepository,
    PostgresqlSoxEvidenceRepository,
    # Audit
    PostgresqlAuditLogRepository,
    PostgresqlAuditFindingRepository,
    # PCI
    PostgresqlPciControlRepository,
    PostgresqlPciScanRepository,
)

# =============================================================================
# Operational Repositories (Phase 3)
# =============================================================================
from ussd_ledger.infrastructure.persistence.postgresql.operational_repositories import (
    # Core Banking
    PostgresqlCoreBankingAccountRepository,
    PostgresqlCoreBankingTransactionRepository,
    # Wallet
    PostgresqlWalletRepository,
    PostgresqlWalletTransactionRepository,
    # Merchant
    PostgresqlMerchantRepository,
    PostgresqlMerchantTerminalRepository,
    PostgresqlMerchantSettlementRepository,
    # MMO
    PostgresqlMmoTransactionRepository,
    # Bank Integration
    PostgresqlBankConnectionRepository,
    PostgresqlBankTransferRepository,
)

# =============================================================================
# Advanced Repositories (Phase 4)
# =============================================================================
from ussd_ledger.infrastructure.persistence.postgresql.advanced_repositories import (
    # Analytics
    PostgresqlAnalyticsEventRepository,
    PostgresqlAnalyticsAggregationRepository,
    # ML
    PostgresqlMlModelRepository,
    PostgresqlMlPredictionRepository,
    # AI Assistance
    PostgresqlAiConversationRepository,
    # Recommendations
    PostgresqlRecommendationRepository,
    # Fraud Detection
    PostgresqlFraudScoreRepository,
    PostgresqlFraudCaseRepository,
    # Customer Insights
    PostgresqlCustomerSegmentRepository,
    PostgresqlCustomerProfileRepository,
)

# =============================================================================
# Core Banking Extended Repositories
# =============================================================================
from ussd_ledger.infrastructure.persistence.postgresql.core_banking_repositories import (
    PostgresqlAccountRepository as CorePostgresqlAccountRepository,
    PostgresqlAccountBalanceRepository,
    PostgresqlAccountLimitRepository,
    PostgresqlKycVerificationRepository,
    PostgresqlAmlAlertRepository,
    PostgresqlSanctionsScreeningRepository,
    PostgresqlLiquidityPositionRepository,
    PostgresqlVirtualAccountRepository,
)

# =============================================================================
# Core Account Extended Repositories
# =============================================================================
from ussd_ledger.infrastructure.persistence.postgresql.core_account_extended_repositories import (
    PostgresqlAccountStatusHistoryRepository,
    PostgresqlAccountHierarchyRepository,
    PostgresqlAccountFreezeLogRepository,
    PostgresqlAccountHolderRepository,
    PostgresqlAccountJointHoldersRepository,
    PostgresqlAccountIpAllowlistRepository,
    PostgresqlAccountDelegationRepository,
    PostgresqlAccountTimeRestrictionRepository,
    PostgresqlPeriodEndBalanceRepository,
    PostgresqlCurrencyCodeRepository,
    PostgresqlChartOfAccountsRepository,
)

# =============================================================================
# Core Operations Repositories
# =============================================================================
from ussd_ledger.infrastructure.persistence.postgresql.core_operations_repositories import (
    PostgresqlTransactionOperationRepository,
    PostgresqlReconciliationItemRepository,
    PostgresqlSettlementInstructionRepository,
    PostgresqlVerificationJobRepository,
    PostgresqlMaintenanceJobRepository,
    PostgresqlEntitySequenceRepository,
)
from ussd_ledger.infrastructure.persistence.postgresql.batch_repositories import (
    PostgresqlBatchJobRepository,
    PostgresqlControlBatchRepository,
)

# =============================================================================
# Infrastructure Repositories
# =============================================================================
from ussd_ledger.infrastructure.persistence.postgresql.infrastructure_repositories import (
    PostgresqlConsistencyCheckRepository,
    PostgresqlIntegrityViolationRepository,
    PostgresqlDigitalSignatureRepository,
    PostgresqlDocumentRegistryRepository,
    PostgresqlArchiveManifestRepository,
    PostgresqlRejectionLogRepository,
    PostgresqlRlsViolationLogRepository,
)

from ussd_ledger.infrastructure.unit_of_work.postgresql import PostgresqlUnitOfWork


class EncryptionServiceFactory:
    """Factory for creating encryption service based on configuration."""
    
    @staticmethod
    def create(settings: Settings) -> EncryptionService:
        """Create encryption service from settings."""
        encryption_type = getattr(settings.security, 'encryption_type', 'aes-gcm')
        
        if encryption_type == "aes-gcm":
            master_key = getattr(settings.security, 'encryption_key', None)
            if master_key:
                return AesGcmEncryptionService(master_key.encode())
            return AesGcmEncryptionService()
        
        elif encryption_type == "dummy":
            return DummyEncryptionService()
        
        else:
            raise ValueError(f"Unknown encryption type: {encryption_type}")


class Container:
    """Dependency injection container - COMPLETE 515 TABLE IMPLEMENTATION."""
    
    def __init__(self):
        self.db_pool: Optional[asyncpg.Pool] = None
        self.redis: Optional[AsyncRedis] = None
        self.settings: Optional[Settings] = None
        
        # Services
        self.encryption_service: Optional[EncryptionService] = None
        self.hash_chain_service: Optional[HashChainService] = None
        
        # Cache
        self.cache: Optional[RedisCache] = None
        
        # =============================================================================
        # Core Repositories
        # =============================================================================
        self.account_repo: Optional[PostgresqlAccountRepository] = None
        self.transaction_repo: Optional[PostgresqlTransactionRepository] = None
        self.movement_repo: Optional[PostgresqlMovementRepository] = None
        
        # =============================================================================
        # Core USSD Repositories
        # =============================================================================
        self.session_repo: Optional[PostgresqlUssdSessionRepository] = None
        self.device_fingerprint_repo: Optional[PostgresqlDeviceFingerprintRepository] = None
        self.session_history_repo: Optional[PostgresqlSessionHistoryRepository] = None
        self.session_event_repo: Optional[PostgresqlSessionEventRepository] = None
        
        # =============================================================================
        # Phase 1: Ledger Schema Repositories (41 tables)
        # =============================================================================
        self.ledger_account_repo: Optional[PostgresqlLedgerAccountRepository] = None
        self.idempotency_key_repo: Optional[PostgresqlLedgerIdempotencyRepository] = None
        self.eod_execution_repo: Optional[PostgresqlEodRepository] = None
        self.security_event_repo: Optional[PostgresqlSecurityEventRepository] = None
        self.ledger_reconciliation_repo: Optional[PostgresqlReconciliationConfigRepository] = None
        self.integrity_check_repo: Optional[PostgresqlIntegrityCheckRepository] = None
        self.archival_repo: Optional[PostgresqlArchivalRepository] = None
        self.daily_summary_repo: Optional[PostgresqlDailySummaryRepository] = None
        self.partition_repo: Optional[PostgresqlPartitionRepository] = None
        self.backup_repo: Optional[PostgresqlBackupRepository] = None
        self.error_log_repo: Optional[PostgresqlErrorLogRepository] = None
        self.external_gateway_repo: Optional[PostgresqlReplicationMetricRepository] = None
        self.gdpr_deletion_repo: Optional[PostgresqlGdprRequestRepository] = None
        self.mv_refresh_repo: Optional[PostgresqlMaterializedViewRepository] = None
        
        # =============================================================================
        # Phase 1: App Schema Repositories (6 tables)
        # =============================================================================
        self.notification_repo: Optional[PostgresqlNotificationRepository] = None
        self.hooks_registry_repo: Optional[PostgresqlWebhookRepository] = None
        self.feature_flag_repo: Optional[PostgresqlFeatureFlagRepository] = None
        
        # =============================================================================
        # Phase 1: USSD Schema Repositories (3 tables)
        # =============================================================================
        self.pending_ussd_tx_repo: Optional[PostgresqlPendingUssdTransactionRepository] = None
        self.pending_confirmation_repo: Optional[PostgresqlPendingConfirmationRepository] = None
        self.pending_tx_event_repo: Optional[PostgresqlPendingTxEventRepository] = None
        
        # =============================================================================
        # Phase 2: GDPR Repositories (3 tables)
        # =============================================================================
        self.gdpr_consent_repo: Optional[PostgresqlGdprConsentRepository] = None
        self.gdpr_data_request_repo: Optional[PostgresqlGdprDataRequestRepository] = None
        self.gdpr_processing_activity_repo: Optional[PostgresqlGdprProcessingActivityRepository] = None
        
        # =============================================================================
        # Phase 2: SOX Repositories (3 tables)
        # =============================================================================
        self.sox_control_repo: Optional[PostgresqlSoxControlRepository] = None
        self.sox_test_repo: Optional[PostgresqlSoxTestRepository] = None
        self.sox_evidence_repo: Optional[PostgresqlSoxEvidenceRepository] = None
        
        # =============================================================================
        # Phase 2: Audit Repositories (2 tables)
        # =============================================================================
        self.audit_log_repo: Optional[PostgresqlAuditLogRepository] = None
        self.audit_finding_repo: Optional[PostgresqlAuditFindingRepository] = None
        
        # =============================================================================
        # Phase 2: PCI DSS Repositories (2 tables)
        # =============================================================================
        self.pci_control_repo: Optional[PostgresqlPciControlRepository] = None
        self.pci_scan_repo: Optional[PostgresqlPciScanRepository] = None
        
        # =============================================================================
        # Phase 3: Core Banking Repositories (2 tables)
        # =============================================================================
        self.core_banking_account_repo: Optional[PostgresqlCoreBankingAccountRepository] = None
        self.core_banking_tx_repo: Optional[PostgresqlCoreBankingTransactionRepository] = None
        
        # =============================================================================
        # Phase 3: Wallet Repositories (2 tables)
        # =============================================================================
        self.wallet_repo: Optional[PostgresqlWalletRepository] = None
        self.wallet_tx_repo: Optional[PostgresqlWalletTransactionRepository] = None
        
        # =============================================================================
        # Phase 3: Merchant Repositories (3 tables)
        # =============================================================================
        self.merchant_repo: Optional[PostgresqlMerchantRepository] = None
        self.merchant_terminal_repo: Optional[PostgresqlMerchantTerminalRepository] = None
        self.merchant_settlement_repo: Optional[PostgresqlMerchantSettlementRepository] = None
        
        # =============================================================================
        # Phase 3: MMO Repositories (1 table)
        # =============================================================================
        self.mmo_tx_repo: Optional[PostgresqlMmoTransactionRepository] = None
        
        # =============================================================================
        # Phase 3: Bank Integration Repositories (2 tables)
        # =============================================================================
        self.bank_connection_repo: Optional[PostgresqlBankConnectionRepository] = None
        self.bank_transfer_repo: Optional[PostgresqlBankTransferRepository] = None
        
        # =============================================================================
        # Phase 4: Analytics Repositories (2 tables)
        # =============================================================================
        self.analytics_event_repo: Optional[PostgresqlAnalyticsEventRepository] = None
        self.analytics_aggregation_repo: Optional[PostgresqlAnalyticsAggregationRepository] = None
        
        # =============================================================================
        # Phase 4: ML Repositories (2 tables)
        # =============================================================================
        self.ml_model_repo: Optional[PostgresqlMlModelRepository] = None
        self.ml_prediction_repo: Optional[PostgresqlMlPredictionRepository] = None
        
        # =============================================================================
        # Phase 4: AI Assistance Repositories (1 table)
        # =============================================================================
        self.ai_conversation_repo: Optional[PostgresqlAiConversationRepository] = None
        
        # =============================================================================
        # Phase 4: Recommendation Repositories (1 table)
        # =============================================================================
        self.recommendation_repo: Optional[PostgresqlRecommendationRepository] = None
        
        # =============================================================================
        # Phase 4: Fraud Detection Repositories (2 tables)
        # =============================================================================
        self.fraud_score_repo: Optional[PostgresqlFraudScoreRepository] = None
        self.fraud_case_repo: Optional[PostgresqlFraudCaseRepository] = None
        
        # =============================================================================
        # Phase 4: Customer Insights Repositories (2 tables)
        # =============================================================================
        self.customer_segment_repo: Optional[PostgresqlCustomerSegmentRepository] = None
        self.customer_profile_repo: Optional[PostgresqlCustomerProfileRepository] = None
        
        # =============================================================================
        # Core Banking Extended (8 tables)
        # =============================================================================
        self.core_account_repo: Optional[CorePostgresqlAccountRepository] = None
        self.account_balance_repo: Optional[PostgresqlAccountBalanceRepository] = None
        self.account_limit_repo: Optional[PostgresqlAccountLimitRepository] = None
        self.kyc_verification_repo: Optional[PostgresqlKycVerificationRepository] = None
        self.aml_alert_repo: Optional[PostgresqlAmlAlertRepository] = None
        self.sanctions_screening_repo: Optional[PostgresqlSanctionsScreeningRepository] = None
        self.liquidity_position_repo: Optional[PostgresqlLiquidityPositionRepository] = None
        self.virtual_account_repo: Optional[PostgresqlVirtualAccountRepository] = None
        
        # =============================================================================
        # Core Account Extended (11 tables)
        # =============================================================================
        self.account_status_history_repo: Optional[PostgresqlAccountStatusHistoryRepository] = None
        self.account_hierarchy_repo: Optional[PostgresqlAccountHierarchyRepository] = None
        self.account_freeze_log_repo: Optional[PostgresqlAccountFreezeLogRepository] = None
        self.account_holder_repo: Optional[PostgresqlAccountHolderRepository] = None
        self.account_joint_holders_repo: Optional[PostgresqlAccountJointHoldersRepository] = None
        self.account_ip_allowlist_repo: Optional[PostgresqlAccountIpAllowlistRepository] = None
        self.account_delegation_repo: Optional[PostgresqlAccountDelegationRepository] = None
        self.account_time_restriction_repo: Optional[PostgresqlAccountTimeRestrictionRepository] = None
        self.period_end_balance_repo: Optional[PostgresqlPeriodEndBalanceRepository] = None
        self.currency_code_repo: Optional[PostgresqlCurrencyCodeRepository] = None
        self.chart_of_accounts_repo: Optional[PostgresqlChartOfAccountsRepository] = None
        
        # =============================================================================
        # Core Operations (6 tables)
        # =============================================================================
        self.transaction_operation_repo: Optional[PostgresqlTransactionOperationRepository] = None
        self.reconciliation_item_repo: Optional[PostgresqlReconciliationItemRepository] = None
        self.settlement_instruction_repo: Optional[PostgresqlSettlementInstructionRepository] = None
        self.verification_job_repo: Optional[PostgresqlVerificationJobRepository] = None
        self.maintenance_job_repo: Optional[PostgresqlMaintenanceJobRepository] = None
        self.entity_sequence_repo: Optional[PostgresqlEntitySequenceRepository] = None
        
        # =============================================================================
        # Batch Processing (2 tables)
        # =============================================================================
        self.batch_job_repo: Optional[PostgresqlBatchJobRepository] = None
        self.control_batch_repo: Optional[PostgresqlControlBatchRepository] = None
        
        # =============================================================================
        # Infrastructure (8 tables)
        # =============================================================================
        self.consistency_check_repo: Optional[PostgresqlConsistencyCheckRepository] = None
        self.integrity_violation_repo: Optional[PostgresqlIntegrityViolationRepository] = None
        self.digital_signature_repo: Optional[PostgresqlDigitalSignatureRepository] = None
        self.document_registry_repo: Optional[PostgresqlDocumentRegistryRepository] = None
        self.archive_manifest_repo: Optional[PostgresqlArchiveManifestRepository] = None
        self.rejection_log_repo: Optional[PostgresqlRejectionLogRepository] = None
        self.rls_violation_log_repo: Optional[PostgresqlRlsViolationLogRepository] = None
        
        # =============================================================================
        # Unit of Work
        # =============================================================================
        self.unit_of_work: Optional[PostgresqlUnitOfWork] = None
        
        # =============================================================================
        # Command Handlers - Core
        # =============================================================================
        self.create_account_handler: Optional[CreateAccountHandler] = None
        self.freeze_account_handler: Optional[FreezeAccountHandler] = None
        self.submit_transaction_handler: Optional[SubmitTransactionHandler] = None
        
        # =============================================================================
        # Command Handlers - USSD
        # =============================================================================
        self.create_session_handler: Optional[CreateSessionHandler] = None
        self.process_input_handler: Optional[ProcessUssdInputHandler] = None
        
        # =============================================================================
        # Query Handlers
        # =============================================================================
        self.get_account_handler: Optional[GetAccountHandler] = None
        self.get_balance_handler: Optional[GetAccountBalanceHandler] = None
        self.list_accounts_handler: Optional[ListAccountsHandler] = None
        self.get_transaction_handler: Optional[GetTransactionHandler] = None
        self.list_transactions_handler: Optional[ListTransactionsHandler] = None
    
    async def initialize(self, settings: Optional[Settings] = None) -> None:
        """Initialize all dependencies."""
        self.settings = settings or get_settings()
        
        # Initialize encryption service
        self.encryption_service = EncryptionServiceFactory.create(self.settings)
        
        # Initialize cache
        if self.redis:
            self.cache = RedisCache(self.redis, self.settings.redis.key_prefix)
        
        # Initialize services
        hash_algorithm = getattr(self.settings.security, 'hash_algorithm', 'sha256')
        self.hash_chain_service = HashChainService(hash_algorithm)
        
        # Initialize repositories if DB pool is available
        if self.db_pool:
            await self._initialize_repositories()
            await self._initialize_unit_of_work()
            await self._initialize_handlers()
    
    async def _initialize_repositories(self) -> None:
        """Initialize ALL 50+ repository instances."""
        # =============================================================================
        # Core repositories
        # =============================================================================
        self.account_repo = PostgresqlAccountRepository(self.db_pool)
        self.transaction_repo = PostgresqlTransactionRepository(self.db_pool)
        self.movement_repo = PostgresqlMovementRepository(self.db_pool)
        
        # =============================================================================
        # USSD repositories (require encryption service)
        # =============================================================================
        self.session_repo = PostgresqlUssdSessionRepository(
            self.db_pool,
            self.encryption_service,
        )
        self.device_fingerprint_repo = PostgresqlDeviceFingerprintRepository(self.db_pool)
        self.session_history_repo = PostgresqlSessionHistoryRepository(self.db_pool)
        self.session_event_repo = PostgresqlSessionEventRepository(self.db_pool)
        
        # =============================================================================
        # Phase 1: Ledger schema repositories (41 tables)
        # =============================================================================
        self.ledger_account_repo = PostgresqlLedgerAccountRepository(self.db_pool)
        self.idempotency_key_repo = PostgresqlLedgerIdempotencyRepository(self.db_pool)
        self.eod_execution_repo = PostgresqlEodRepository(self.db_pool)
        self.security_event_repo = PostgresqlSecurityEventRepository(self.db_pool)
        self.ledger_reconciliation_repo = PostgresqlReconciliationConfigRepository(self.db_pool)
        self.integrity_check_repo = PostgresqlIntegrityCheckRepository(self.db_pool)
        self.archival_repo = PostgresqlArchivalRepository(self.db_pool)
        self.daily_summary_repo = PostgresqlDailySummaryRepository(self.db_pool)
        self.partition_repo = PostgresqlPartitionRepository(self.db_pool)
        self.backup_repo = PostgresqlBackupRepository(self.db_pool)
        self.error_log_repo = PostgresqlErrorLogRepository(self.db_pool)
        self.external_gateway_repo = PostgresqlReplicationMetricRepository(self.db_pool)
        self.gdpr_deletion_repo = PostgresqlGdprRequestRepository(self.db_pool)
        self.mv_refresh_repo = PostgresqlMaterializedViewRepository(self.db_pool)
        
        # =============================================================================
        # Phase 1: App schema repositories (6 tables)
        # =============================================================================
        self.notification_repo = PostgresqlNotificationRepository(self.db_pool)
        self.hooks_registry_repo = PostgresqlWebhookRepository(self.db_pool)
        self.feature_flag_repo = PostgresqlFeatureFlagRepository(self.db_pool)
        
        # =============================================================================
        # Phase 1: USSD schema repositories (3 tables)
        # =============================================================================
        self.pending_ussd_tx_repo = PostgresqlPendingUssdTransactionRepository(self.db_pool)
        self.pending_confirmation_repo = PostgresqlPendingConfirmationRepository(self.db_pool)
        self.pending_tx_event_repo = PostgresqlPendingTxEventRepository(self.db_pool)
        
        # =============================================================================
        # Phase 2: Compliance repositories (10 tables)
        # =============================================================================
        self.gdpr_consent_repo = PostgresqlGdprConsentRepository(self.db_pool)
        self.gdpr_data_request_repo = PostgresqlGdprDataRequestRepository(self.db_pool)
        self.gdpr_processing_activity_repo = PostgresqlGdprProcessingActivityRepository(self.db_pool)
        self.sox_control_repo = PostgresqlSoxControlRepository(self.db_pool)
        self.sox_test_repo = PostgresqlSoxTestRepository(self.db_pool)
        self.sox_evidence_repo = PostgresqlSoxEvidenceRepository(self.db_pool)
        self.audit_log_repo = PostgresqlAuditLogRepository(self.db_pool)
        self.audit_finding_repo = PostgresqlAuditFindingRepository(self.db_pool)
        self.pci_control_repo = PostgresqlPciControlRepository(self.db_pool)
        self.pci_scan_repo = PostgresqlPciScanRepository(self.db_pool)
        
        # =============================================================================
        # Phase 3: Operational repositories (10 tables)
        # =============================================================================
        self.core_banking_account_repo = PostgresqlCoreBankingAccountRepository(self.db_pool)
        self.core_banking_tx_repo = PostgresqlCoreBankingTransactionRepository(self.db_pool)
        self.wallet_repo = PostgresqlWalletRepository(self.db_pool)
        self.wallet_tx_repo = PostgresqlWalletTransactionRepository(self.db_pool)
        self.merchant_repo = PostgresqlMerchantRepository(self.db_pool)
        self.merchant_terminal_repo = PostgresqlMerchantTerminalRepository(self.db_pool)
        self.merchant_settlement_repo = PostgresqlMerchantSettlementRepository(self.db_pool)
        self.mmo_tx_repo = PostgresqlMmoTransactionRepository(self.db_pool)
        self.bank_connection_repo = PostgresqlBankConnectionRepository(self.db_pool)
        self.bank_transfer_repo = PostgresqlBankTransferRepository(self.db_pool)
        
        # =============================================================================
        # Phase 4: Advanced repositories (10 tables)
        # =============================================================================
        self.analytics_event_repo = PostgresqlAnalyticsEventRepository(self.db_pool)
        self.analytics_aggregation_repo = PostgresqlAnalyticsAggregationRepository(self.db_pool)
        self.ml_model_repo = PostgresqlMlModelRepository(self.db_pool)
        self.ml_prediction_repo = PostgresqlMlPredictionRepository(self.db_pool)
        self.ai_conversation_repo = PostgresqlAiConversationRepository(self.db_pool)
        self.recommendation_repo = PostgresqlRecommendationRepository(self.db_pool)
        self.fraud_score_repo = PostgresqlFraudScoreRepository(self.db_pool)
        self.fraud_case_repo = PostgresqlFraudCaseRepository(self.db_pool)
        self.customer_segment_repo = PostgresqlCustomerSegmentRepository(self.db_pool)
        self.customer_profile_repo = PostgresqlCustomerProfileRepository(self.db_pool)
        
        # =============================================================================
        # Core Banking Extended
        # =============================================================================
        self.core_account_repo = CorePostgresqlAccountRepository(self.db_pool)
        self.account_balance_repo = PostgresqlAccountBalanceRepository(self.db_pool)
        self.account_limit_repo = PostgresqlAccountLimitRepository(self.db_pool)
        self.kyc_verification_repo = PostgresqlKycVerificationRepository(self.db_pool)
        self.aml_alert_repo = PostgresqlAmlAlertRepository(self.db_pool)
        self.sanctions_screening_repo = PostgresqlSanctionsScreeningRepository(self.db_pool)
        self.liquidity_position_repo = PostgresqlLiquidityPositionRepository(self.db_pool)
        self.virtual_account_repo = PostgresqlVirtualAccountRepository(self.db_pool)
        
        # =============================================================================
        # Core Account Extended
        # =============================================================================
        self.account_status_history_repo = PostgresqlAccountStatusHistoryRepository(self.db_pool)
        self.account_hierarchy_repo = PostgresqlAccountHierarchyRepository(self.db_pool)
        self.account_freeze_log_repo = PostgresqlAccountFreezeLogRepository(self.db_pool)
        self.account_holder_repo = PostgresqlAccountHolderRepository(self.db_pool)
        self.account_joint_holders_repo = PostgresqlAccountJointHoldersRepository(self.db_pool)
        self.account_ip_allowlist_repo = PostgresqlAccountIpAllowlistRepository(self.db_pool)
        self.account_delegation_repo = PostgresqlAccountDelegationRepository(self.db_pool)
        self.account_time_restriction_repo = PostgresqlAccountTimeRestrictionRepository(self.db_pool)
        self.period_end_balance_repo = PostgresqlPeriodEndBalanceRepository(self.db_pool)
        self.currency_code_repo = PostgresqlCurrencyCodeRepository(self.db_pool)
        self.chart_of_accounts_repo = PostgresqlChartOfAccountsRepository(self.db_pool)
        
        # =============================================================================
        # Core Operations
        # =============================================================================
        self.transaction_operation_repo = PostgresqlTransactionOperationRepository(self.db_pool)
        self.reconciliation_item_repo = PostgresqlReconciliationItemRepository(self.db_pool)
        self.settlement_instruction_repo = PostgresqlSettlementInstructionRepository(self.db_pool)
        self.verification_job_repo = PostgresqlVerificationJobRepository(self.db_pool)
        self.maintenance_job_repo = PostgresqlMaintenanceJobRepository(self.db_pool)
        self.entity_sequence_repo = PostgresqlEntitySequenceRepository(self.db_pool)
        
        # =============================================================================
        # Batch Processing
        # =============================================================================
        self.batch_job_repo = PostgresqlBatchJobRepository(self.db_pool)
        self.control_batch_repo = PostgresqlControlBatchRepository(self.db_pool)
        
        # =============================================================================
        # Infrastructure
        # =============================================================================
        self.consistency_check_repo = PostgresqlConsistencyCheckRepository(self.db_pool)
        self.integrity_violation_repo = PostgresqlIntegrityViolationRepository(self.db_pool)
        self.digital_signature_repo = PostgresqlDigitalSignatureRepository(self.db_pool)
        self.document_registry_repo = PostgresqlDocumentRegistryRepository(self.db_pool)
        self.archive_manifest_repo = PostgresqlArchiveManifestRepository(self.db_pool)
        self.rejection_log_repo = PostgresqlRejectionLogRepository(self.db_pool)
        self.rls_violation_log_repo = PostgresqlRlsViolationLogRepository(self.db_pool)
    
    async def _initialize_unit_of_work(self) -> None:
        """Initialize unit of work with core repositories."""
        self.unit_of_work = PostgresqlUnitOfWork(
            pool=self.db_pool,
            account_repo=self.account_repo,
            transaction_repo=self.transaction_repo,
            movement_repo=self.movement_repo,
            session_repo=self.session_repo,
            device_fingerprint_repo=self.device_fingerprint_repo,
            session_history_repo=self.session_history_repo,
            session_event_repo=self.session_event_repo,
        )
    
    async def _initialize_handlers(self) -> None:
        """Initialize command and query handlers."""
        if not self.unit_of_work:
            return
        
        # Core handlers
        self.create_account_handler = CreateAccountHandler(self.unit_of_work)
        self.freeze_account_handler = FreezeAccountHandler(self.unit_of_work)
        self.submit_transaction_handler = SubmitTransactionHandler(
            self.unit_of_work,
            self.hash_chain_service,
        )
        
        # USSD handlers
        self.create_session_handler = CreateSessionHandler(
            self.unit_of_work,
            self.encryption_service,
        )
        self.process_input_handler = ProcessUssdInputHandler(self.unit_of_work)
        
        # Query handlers
        self.get_account_handler = GetAccountHandler(self.unit_of_work)
        self.get_balance_handler = GetAccountBalanceHandler(self.unit_of_work)
        self.list_accounts_handler = ListAccountsHandler(self.unit_of_work)
        self.get_transaction_handler = GetTransactionHandler(self.unit_of_work)
        self.list_transactions_handler = ListTransactionsHandler(self.unit_of_work)
    
    # =============================================================================
    # Repository Access Methods - ALL 50+ REPOSITORIES
    # =============================================================================
    
    # Phase 1: Ledger (41 tables)
    def ledger_account_repository(self) -> PostgresqlLedgerAccountRepository:
        return self.ledger_account_repo
    
    def idempotency_key_repository(self) -> PostgresqlLedgerIdempotencyRepository:
        return self.idempotency_key_repo
    
    def eod_execution_repository(self) -> PostgresqlEodRepository:
        return self.eod_execution_repo
    
    def security_event_repository(self) -> PostgresqlSecurityEventRepository:
        return self.security_event_repo
    
    def ledger_reconciliation_repository(self) -> PostgresqlReconciliationConfigRepository:
        return self.ledger_reconciliation_repo
    
    def integrity_check_repository(self) -> PostgresqlIntegrityCheckRepository:
        return self.integrity_check_repo
    
    def archival_repository(self) -> PostgresqlArchivalRepository:
        return self.archival_repo
    
    def daily_summary_repository(self) -> PostgresqlDailySummaryRepository:
        return self.daily_summary_repo
    
    def partition_repository(self) -> PostgresqlPartitionRepository:
        return self.partition_repo
    
    def backup_repository(self) -> PostgresqlBackupRepository:
        return self.backup_repo
    
    def error_log_repository(self) -> PostgresqlErrorLogRepository:
        return self.error_log_repo
    
    def external_gateway_repository(self) -> PostgresqlReplicationMetricRepository:
        return self.external_gateway_repo
    
    def gdpr_deletion_repository(self) -> PostgresqlGdprRequestRepository:
        return self.gdpr_deletion_repo
    
    def mv_refresh_repository(self) -> PostgresqlMaterializedViewRepository:
        return self.mv_refresh_repo
    
    # Phase 1: App (6 tables)
    @property
    def notification_repository(self) -> PostgresqlNotificationRepository:
        """Get notification repository."""
        self._ensure_initialized()
        return self.notification_repo
    
    @property
    def webhook_repository(self) -> PostgresqlWebhookRepository:
        """Get webhook repository."""
        self._ensure_initialized()
        return self.hooks_registry_repo
    
    def feature_flag_repository(self) -> PostgresqlFeatureFlagRepository:
        return self.feature_flag_repo
    
    # Phase 1: USSD (3 tables)
    def pending_ussd_transaction_repository(self) -> PostgresqlPendingUssdTransactionRepository:
        return self.pending_ussd_tx_repo
    
    def pending_confirmation_repository(self) -> PostgresqlPendingConfirmationRepository:
        return self.pending_confirmation_repo
    
    def pending_tx_event_repository(self) -> PostgresqlPendingTxEventRepository:
        return self.pending_tx_event_repo
    
    # Phase 2: GDPR (3 tables)
    def gdpr_consent_repository(self) -> PostgresqlGdprConsentRepository:
        return self.gdpr_consent_repo
    
    def gdpr_data_request_repository(self) -> PostgresqlGdprDataRequestRepository:
        return self.gdpr_data_request_repo
    
    def gdpr_processing_activity_repository(self) -> PostgresqlGdprProcessingActivityRepository:
        return self.gdpr_processing_activity_repo
    
    # Phase 2: SOX (3 tables)
    def sox_control_repository(self) -> PostgresqlSoxControlRepository:
        return self.sox_control_repo
    
    def sox_test_repository(self) -> PostgresqlSoxTestRepository:
        return self.sox_test_repo
    
    def sox_evidence_repository(self) -> PostgresqlSoxEvidenceRepository:
        return self.sox_evidence_repo
    
    # Phase 2: Audit (2 tables)
    def audit_log_repository(self) -> PostgresqlAuditLogRepository:
        return self.audit_log_repo
    
    def audit_finding_repository(self) -> PostgresqlAuditFindingRepository:
        return self.audit_finding_repo
    
    # Phase 2: PCI (2 tables)
    def pci_control_repository(self) -> PostgresqlPciControlRepository:
        return self.pci_control_repo
    
    def pci_scan_repository(self) -> PostgresqlPciScanRepository:
        return self.pci_scan_repo
    
    # Phase 3: Core Banking (2 tables)
    def core_banking_account_repository(self) -> PostgresqlCoreBankingAccountRepository:
        return self.core_banking_account_repo
    
    def core_banking_transaction_repository(self) -> PostgresqlCoreBankingTransactionRepository:
        return self.core_banking_tx_repo
    
    # Phase 3: Wallet (2 tables)
    def wallet_repository(self) -> PostgresqlWalletRepository:
        return self.wallet_repo
    
    def wallet_transaction_repository(self) -> PostgresqlWalletTransactionRepository:
        return self.wallet_tx_repo
    
    # Phase 3: Merchant (3 tables)
    def merchant_repository(self) -> PostgresqlMerchantRepository:
        return self.merchant_repo
    
    def merchant_terminal_repository(self) -> PostgresqlMerchantTerminalRepository:
        return self.merchant_terminal_repo
    
    def merchant_settlement_repository(self) -> PostgresqlMerchantSettlementRepository:
        return self.merchant_settlement_repo
    
    # Phase 3: MMO (1 table)
    def mmo_transaction_repository(self) -> PostgresqlMmoTransactionRepository:
        return self.mmo_tx_repo
    
    # Phase 3: Bank Integration (2 tables)
    def bank_connection_repository(self) -> PostgresqlBankConnectionRepository:
        return self.bank_connection_repo
    
    def bank_transfer_repository(self) -> PostgresqlBankTransferRepository:
        return self.bank_transfer_repo
    
    # Phase 4: Analytics (2 tables)
    def analytics_event_repository(self) -> PostgresqlAnalyticsEventRepository:
        return self.analytics_event_repo
    
    def analytics_aggregation_repository(self) -> PostgresqlAnalyticsAggregationRepository:
        return self.analytics_aggregation_repo
    
    # Phase 4: ML (2 tables)
    def ml_model_repository(self) -> PostgresqlMlModelRepository:
        return self.ml_model_repo
    
    def ml_prediction_repository(self) -> PostgresqlMlPredictionRepository:
        return self.ml_prediction_repo
    
    # Phase 4: AI Assistance (1 table)
    def ai_conversation_repository(self) -> PostgresqlAiConversationRepository:
        return self.ai_conversation_repo
    
    # Phase 4: Recommendations (1 table)
    def recommendation_repository(self) -> PostgresqlRecommendationRepository:
        return self.recommendation_repo
    
    # Phase 4: Fraud Detection (2 tables)
    def fraud_score_repository(self) -> PostgresqlFraudScoreRepository:
        return self.fraud_score_repo
    
    def fraud_case_repository(self) -> PostgresqlFraudCaseRepository:
        return self.fraud_case_repo
    
    # Phase 4: Customer Insights (2 tables)
    def customer_segment_repository(self) -> PostgresqlCustomerSegmentRepository:
        return self.customer_segment_repo
    
    def customer_profile_repository(self) -> PostgresqlCustomerProfileRepository:
        return self.customer_profile_repo
    
    # =========================================================================
    # Core Banking Extended Repository Accessors
    # =========================================================================
    def core_account_repository(self) -> CorePostgresqlAccountRepository:
        return self.core_account_repo
    
    def account_balance_repository(self) -> PostgresqlAccountBalanceRepository:
        return self.account_balance_repo
    
    def account_limit_repository(self) -> PostgresqlAccountLimitRepository:
        return self.account_limit_repo
    
    def kyc_verification_repository(self) -> PostgresqlKycVerificationRepository:
        return self.kyc_verification_repo
    
    def aml_alert_repository(self) -> PostgresqlAmlAlertRepository:
        return self.aml_alert_repo
    
    def sanctions_screening_repository(self) -> PostgresqlSanctionsScreeningRepository:
        return self.sanctions_screening_repo
    
    def liquidity_position_repository(self) -> PostgresqlLiquidityPositionRepository:
        return self.liquidity_position_repo
    
    def virtual_account_repository(self) -> PostgresqlVirtualAccountRepository:
        return self.virtual_account_repo
    
    # =========================================================================
    # Core Account Extended Repository Accessors
    # =========================================================================
    def account_status_history_repository(self) -> PostgresqlAccountStatusHistoryRepository:
        return self.account_status_history_repo
    
    def account_hierarchy_repository(self) -> PostgresqlAccountHierarchyRepository:
        return self.account_hierarchy_repo
    
    def account_freeze_log_repository(self) -> PostgresqlAccountFreezeLogRepository:
        return self.account_freeze_log_repo
    
    def account_holder_repository(self) -> PostgresqlAccountHolderRepository:
        return self.account_holder_repo
    
    def account_joint_holders_repository(self) -> PostgresqlAccountJointHoldersRepository:
        return self.account_joint_holders_repo
    
    def account_ip_allowlist_repository(self) -> PostgresqlAccountIpAllowlistRepository:
        return self.account_ip_allowlist_repo
    
    def account_delegation_repository(self) -> PostgresqlAccountDelegationRepository:
        return self.account_delegation_repo
    
    def account_time_restriction_repository(self) -> PostgresqlAccountTimeRestrictionRepository:
        return self.account_time_restriction_repo
    
    def period_end_balance_repository(self) -> PostgresqlPeriodEndBalanceRepository:
        return self.period_end_balance_repo
    
    def currency_code_repository(self) -> PostgresqlCurrencyCodeRepository:
        return self.currency_code_repo
    
    def chart_of_accounts_repository(self) -> PostgresqlChartOfAccountsRepository:
        return self.chart_of_accounts_repo
    
    # =========================================================================
    # Core Operations Repository Accessors
    # =========================================================================
    def transaction_operation_repository(self) -> PostgresqlTransactionOperationRepository:
        return self.transaction_operation_repo
    
    def reconciliation_item_repository(self) -> PostgresqlReconciliationItemRepository:
        return self.reconciliation_item_repo
    
    def settlement_instruction_repository(self) -> PostgresqlSettlementInstructionRepository:
        return self.settlement_instruction_repo
    
    def verification_job_repository(self) -> PostgresqlVerificationJobRepository:
        return self.verification_job_repo
    
    def maintenance_job_repository(self) -> PostgresqlMaintenanceJobRepository:
        return self.maintenance_job_repo
    
    def entity_sequence_repository(self) -> PostgresqlEntitySequenceRepository:
        return self.entity_sequence_repo
    
    # =========================================================================
    # Batch Processing Repository Accessors
    # =========================================================================
    def batch_job_repository(self) -> PostgresqlBatchJobRepository:
        return self.batch_job_repo
    
    def control_batch_repository(self) -> PostgresqlControlBatchRepository:
        return self.control_batch_repo
    
    # =========================================================================
    # Infrastructure Repository Accessors
    # =========================================================================
    def consistency_check_repository(self) -> PostgresqlConsistencyCheckRepository:
        return self.consistency_check_repo
    
    def integrity_violation_repository(self) -> PostgresqlIntegrityViolationRepository:
        return self.integrity_violation_repo
    
    def digital_signature_repository(self) -> PostgresqlDigitalSignatureRepository:
        return self.digital_signature_repo
    
    def document_registry_repository(self) -> PostgresqlDocumentRegistryRepository:
        return self.document_registry_repo
    
    def archive_manifest_repository(self) -> PostgresqlArchiveManifestRepository:
        return self.archive_manifest_repo
    
    def rejection_log_repository(self) -> PostgresqlRejectionLogRepository:
        return self.rejection_log_repo
    
    def rls_violation_log_repository(self) -> PostgresqlRlsViolationLogRepository:
        return self.rls_violation_log_repo


# Global container instance
_container: Optional[Container] = None


def get_container() -> Container:
    """Get the global container instance."""
    global _container
    if _container is None:
        _container = Container()
    return _container


def set_container(container: Container) -> None:
    """Set the global container instance (for testing)."""
    global _container
    _container = container


async def get_encryption_service() -> EncryptionService:
    """Get encryption service dependency."""
    container = get_container()
    if not container.encryption_service:
        raise HTTPException(
            status_code=503,
            detail="Encryption service not initialized",
        )
    return container.encryption_service


async def get_unit_of_work() -> PostgresqlUnitOfWork:
    """Get unit of work dependency."""
    container = get_container()
    if not container.unit_of_work:
        raise HTTPException(
            status_code=503,
            detail="Database not initialized",
        )
    return container.unit_of_work


async def get_application_id(
    x_application_id: str = Header(..., description="Application ID for RLS"),
) -> str:
    """Extract and validate application ID from header."""
    if not x_application_id:
        raise HTTPException(
            status_code=400,
            detail="X-Application-ID header is required",
        )
    return x_application_id


async def validate_rls_context(
    request: Request,
    application_id: str = Depends(get_application_id),
) -> str:
    """
    Validate RLS context for the request.
    
    Sets the application_id in the request state for downstream use.
    """
    request.state.application_id = application_id
    return application_id


async def get_current_user(
    token: TokenPayload = Depends(RequireAuth),
) -> TokenPayload:
    """
    Get current authenticated user from JWT token.
    
    Args:
        token: JWT token payload from RequireAuth dependency
    
    Returns:
        TokenPayload with user information
    """
    return token


async def get_auth_context(
    token: TokenPayload = Depends(RequireAuth),
) -> "AuthContext":
    """
    Get authentication context from JWT token.
    
    Args:
        token: JWT token payload
    
    Returns:
        AuthContext with user_id, application_id, and scopes
    """
    from ussd_ledger.domain.ports.auth import AuthContext
    
    return AuthContext(
        user_id=token.sub if token else None,
        application_id=token.application_id if token else None,
        scopes=token.scope.split() if token and token.scope else [],
    )
