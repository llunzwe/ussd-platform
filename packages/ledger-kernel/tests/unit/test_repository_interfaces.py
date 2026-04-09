"""
================================================================================
MODULE: test_repository_interfaces.py
PURPOSE: Unit Tests for Repository Interface Contract Verification
SCOPE: ISO 27001, PCI DSS 4.0, Clean Architecture Compliance
AUTHOR: USSD Platform Team
VERSION: 1.0.0
DATE: 2026-04-08
REVIEW CYCLE: Quarterly

TEST COVERAGE:
    - Repository interface method verification (25+ repository types)
    - Unit of Work pattern interface compliance
    - Pagination and result contract validation

REPOSITORIES TESTED:
    - Account, Transaction, Movement repositories (core ledger)
    - USSD Session, Device Fingerprint, Session History repositories
    - KYC, AML, Sanctions Screening repositories (compliance)
    - Fee Schedule, Interest Rate, Commission repositories
    - Application Registry, User, Role Permission repositories
    - Audit Trail, Encryption Key, Idempotency repositories
    - Settlement, Reconciliation, Batch Job repositories

DEPENDENCIES:
    - pytest
    - ussd_ledger.domain.ports.repositories
    - ussd_ledger.domain.ports.unit_of_work

SECURITY CLASSIFICATION: Internal/Confidential
================================================================================
"""

import pytest
from typing import get_type_hints
from uuid import UUID


class TestRepositoryInterfaces:
    """Test that all repository interfaces are properly defined."""
    
    def test_account_repository_interface(self):
        """Test AccountRepository interface."""
        from ussd_ledger.domain.ports.repositories import AccountRepository
        
        # Check required methods exist
        assert hasattr(AccountRepository, "get_by_id")
        assert hasattr(AccountRepository, "get_by_msisdn")
        assert hasattr(AccountRepository, "save")
        assert hasattr(AccountRepository, "list_by_application")
        assert hasattr(AccountRepository, "exists")
        assert hasattr(AccountRepository, "count_by_application")
        assert hasattr(AccountRepository, "update_balance")
        assert hasattr(AccountRepository, "get_balance_at_time")
    
    def test_transaction_repository_interface(self):
        """Test TransactionRepository interface."""
        from ussd_ledger.domain.ports.repositories import TransactionRepository
        
        assert hasattr(TransactionRepository, "get_by_id")
        assert hasattr(TransactionRepository, "get_by_reference")
        assert hasattr(TransactionRepository, "get_by_idempotency_key")
        assert hasattr(TransactionRepository, "save")
        assert hasattr(TransactionRepository, "list_by_account")
        assert hasattr(TransactionRepository, "get_last_by_account")
        assert hasattr(TransactionRepository, "verify_hash_chain")
    
    def test_movement_repository_interface(self):
        """Test MovementRepository interface."""
        from ussd_ledger.domain.ports.repositories import MovementRepository
        
        assert hasattr(MovementRepository, "get_by_id")
        assert hasattr(MovementRepository, "get_by_transaction_id")
        assert hasattr(MovementRepository, "save")
        assert hasattr(MovementRepository, "list_by_account")
        assert hasattr(MovementRepository, "list_legs_by_account")
        assert hasattr(MovementRepository, "get_account_balance")
        assert hasattr(MovementRepository, "get_trial_balance")
    
    def test_ussd_session_repository_interface(self):
        """Test UssdSessionRepository interface."""
        from ussd_ledger.domain.ports.repositories import UssdSessionRepository
        
        assert hasattr(UssdSessionRepository, "get_by_id")
        assert hasattr(UssdSessionRepository, "get_by_code")
        assert hasattr(UssdSessionRepository, "get_active_by_msisdn_hash")
        assert hasattr(UssdSessionRepository, "save")
        assert hasattr(UssdSessionRepository, "delete")
        assert hasattr(UssdSessionRepository, "cleanup_expired")
        assert hasattr(UssdSessionRepository, "count_active_by_msisdn_hash")
    
    def test_device_fingerprint_repository_interface(self):
        """Test DeviceFingerprintRepository interface."""
        from ussd_ledger.domain.ports.repositories import DeviceFingerprintRepository
        
        assert hasattr(DeviceFingerprintRepository, "get_by_id")
        assert hasattr(DeviceFingerprintRepository, "get_by_device_hash")
        assert hasattr(DeviceFingerprintRepository, "save")
        assert hasattr(DeviceFingerprintRepository, "blacklist")
        assert hasattr(DeviceFingerprintRepository, "whitelist")
    
    def test_session_history_repository_interface(self):
        """Test SessionHistoryRepository interface."""
        from ussd_ledger.domain.ports.repositories import SessionHistoryRepository
        
        assert hasattr(SessionHistoryRepository, "add_entry")
        assert hasattr(SessionHistoryRepository, "get_by_session")
        assert hasattr(SessionHistoryRepository, "get_by_time_range")
    
    def test_session_event_repository_interface(self):
        """Test SessionEventRepository interface."""
        from ussd_ledger.domain.ports.repositories import SessionEventRepository
        
        assert hasattr(SessionEventRepository, "add_event")
        assert hasattr(SessionEventRepository, "get_by_session")
        assert hasattr(SessionEventRepository, "get_critical_events")
    
    def test_kyc_verification_repository_interface(self):
        """Test KycVerificationRepository interface."""
        from ussd_ledger.domain.ports.repositories import KycVerificationRepository
        
        assert hasattr(KycVerificationRepository, "get_by_id")
        assert hasattr(KycVerificationRepository, "get_by_account_id")
        assert hasattr(KycVerificationRepository, "create_verification")
        assert hasattr(KycVerificationRepository, "update_status")
    
    def test_aml_alert_repository_interface(self):
        """Test AmlAlertRepository interface."""
        from ussd_ledger.domain.ports.repositories import AmlAlertRepository
        
        assert hasattr(AmlAlertRepository, "get_by_id")
        assert hasattr(AmlAlertRepository, "create_alert")
        assert hasattr(AmlAlertRepository, "update_status")
        assert hasattr(AmlAlertRepository, "list_open_alerts")
    
    def test_sanctions_screening_repository_interface(self):
        """Test SanctionsScreeningRepository interface."""
        from ussd_ledger.domain.ports.repositories import SanctionsScreeningRepository
        
        assert hasattr(SanctionsScreeningRepository, "screen_entity")
        assert hasattr(SanctionsScreeningRepository, "get_screening_result")
    
    def test_fee_schedule_repository_interface(self):
        """Test FeeScheduleRepository interface."""
        from ussd_ledger.domain.ports.repositories import FeeScheduleRepository
        
        assert hasattr(FeeScheduleRepository, "get_by_id")
        assert hasattr(FeeScheduleRepository, "calculate_fee")
        assert hasattr(FeeScheduleRepository, "list_active")
    
    def test_interest_rate_repository_interface(self):
        """Test InterestRateRepository interface."""
        from ussd_ledger.domain.ports.repositories import InterestRateRepository
        
        assert hasattr(InterestRateRepository, "get_current_rate")
        assert hasattr(InterestRateRepository, "calculate_interest")
    
    def test_commission_schedule_repository_interface(self):
        """Test CommissionScheduleRepository interface."""
        from ussd_ledger.domain.ports.repositories import CommissionScheduleRepository
        
        assert hasattr(CommissionScheduleRepository, "get_by_id")
        assert hasattr(CommissionScheduleRepository, "calculate_commission")
    
    def test_exchange_rate_repository_interface(self):
        """Test ExchangeRateRepository interface."""
        from ussd_ledger.domain.ports.repositories import ExchangeRateRepository
        
        assert hasattr(ExchangeRateRepository, "get_current_rate")
        assert hasattr(ExchangeRateRepository, "convert_amount")
        assert hasattr(ExchangeRateRepository, "update_rate")
    
    def test_application_registry_repository_interface(self):
        """Test ApplicationRegistryRepository interface."""
        from ussd_ledger.domain.ports.repositories import ApplicationRegistryRepository
        
        assert hasattr(ApplicationRegistryRepository, "get_by_id")
        assert hasattr(ApplicationRegistryRepository, "get_by_api_key")
        assert hasattr(ApplicationRegistryRepository, "create_application")
        assert hasattr(ApplicationRegistryRepository, "update_status")
        assert hasattr(ApplicationRegistryRepository, "list_all")
    
    def test_user_repository_interface(self):
        """Test UserRepository interface."""
        from ussd_ledger.domain.ports.repositories import UserRepository
        
        assert hasattr(UserRepository, "get_by_id")
        assert hasattr(UserRepository, "get_by_email")
        assert hasattr(UserRepository, "create_user")
        assert hasattr(UserRepository, "update_password")
        assert hasattr(UserRepository, "list_by_application")
    
    def test_role_permission_repository_interface(self):
        """Test RolePermissionRepository interface."""
        from ussd_ledger.domain.ports.repositories import RolePermissionRepository
        
        assert hasattr(RolePermissionRepository, "get_role_by_id")
        assert hasattr(RolePermissionRepository, "create_role")
        assert hasattr(RolePermissionRepository, "assign_role_to_user")
        assert hasattr(RolePermissionRepository, "check_permission")
        assert hasattr(RolePermissionRepository, "list_user_permissions")
    
    def test_configuration_store_repository_interface(self):
        """Test ConfigurationStoreRepository interface."""
        from ussd_ledger.domain.ports.repositories import ConfigurationStoreRepository
        
        assert hasattr(ConfigurationStoreRepository, "get_value")
        assert hasattr(ConfigurationStoreRepository, "set_value")
        assert hasattr(ConfigurationStoreRepository, "list_by_namespace")
    
    def test_audit_trail_repository_interface(self):
        """Test AuditTrailRepository interface."""
        from ussd_ledger.domain.ports.repositories import AuditTrailRepository
        
        assert hasattr(AuditTrailRepository, "log_event")
        assert hasattr(AuditTrailRepository, "get_by_record")
        assert hasattr(AuditTrailRepository, "get_by_time_range")
    
    def test_idempotency_key_repository_interface(self):
        """Test IdempotencyKeyRepository interface."""
        from ussd_ledger.domain.ports.repositories import IdempotencyKeyRepository
        
        assert hasattr(IdempotencyKeyRepository, "get_by_key")
        assert hasattr(IdempotencyKeyRepository, "store_key")
        assert hasattr(IdempotencyKeyRepository, "cleanup_expired")
    
    def test_encryption_key_repository_interface(self):
        """Test EncryptionKeyRepository interface."""
        from ussd_ledger.domain.ports.repositories import EncryptionKeyRepository
        
        assert hasattr(EncryptionKeyRepository, "get_active_key")
        assert hasattr(EncryptionKeyRepository, "rotate_key")
    
    def test_settlement_instruction_repository_interface(self):
        """Test SettlementInstructionRepository interface."""
        from ussd_ledger.domain.ports.repositories import SettlementInstructionRepository
        
        assert hasattr(SettlementInstructionRepository, "get_by_id")
        assert hasattr(SettlementInstructionRepository, "create_instruction")
        assert hasattr(SettlementInstructionRepository, "update_status")
        assert hasattr(SettlementInstructionRepository, "list_pending")
    
    def test_reconciliation_run_repository_interface(self):
        """Test ReconciliationRunRepository interface."""
        from ussd_ledger.domain.ports.repositories import ReconciliationRunRepository
        
        assert hasattr(ReconciliationRunRepository, "start_reconciliation")
        assert hasattr(ReconciliationRunRepository, "get_status")
        assert hasattr(ReconciliationRunRepository, "complete_reconciliation")
        assert hasattr(ReconciliationRunRepository, "list_discrepancies")
    
    def test_batch_job_repository_interface(self):
        """Test BatchJobRepository interface."""
        from ussd_ledger.domain.ports.repositories import BatchJobRepository
        
        assert hasattr(BatchJobRepository, "create_batch")
        assert hasattr(BatchJobRepository, "get_by_id")
        assert hasattr(BatchJobRepository, "update_status")
        assert hasattr(BatchJobRepository, "list_pending")
    
    def test_merkle_tree_repository_interface(self):
        """Test MerkleTreeRepository interface."""
        from ussd_ledger.domain.ports.repositories import MerkleTreeRepository
        
        assert hasattr(MerkleTreeRepository, "get_root_hash")
        assert hasattr(MerkleTreeRepository, "compute_root_hash")
        assert hasattr(MerkleTreeRepository, "verify_inclusion")
        assert hasattr(MerkleTreeRepository, "generate_proof")


class TestUnitOfWorkInterface:
    """Test Unit of Work interface."""
    
    def test_unit_of_work_has_required_repositories(self):
        """Test UnitOfWork has all required repository attributes."""
        from ussd_ledger.domain.ports.unit_of_work import UnitOfWork
        import typing
        
        # Get type hints from the Protocol
        hints = typing.get_type_hints(UnitOfWork)
        
        # Core repositories - check by type hints (Protocols use annotations)
        required_attrs = [
            "accounts", "transactions", "movements",
            "sessions", "device_fingerprints", "session_history", "session_events",
            "kyc_verifications", "aml_alerts", "sanctions_screening",
            "fee_schedules", "interest_rates", "commission_schedules", "exchange_rates",
            "applications", "users", "roles_permissions", "configuration",
            "audit_trail", "idempotency_keys", "encryption_keys",
            "settlement_instructions", "reconciliation_runs",
            "batch_jobs", "control_batches",
            "daily_summaries", "trial_balance",
            "hash_chain_verification", "merkle_trees",
        ]
        
        for attr in required_attrs:
            assert attr in hints, f"UnitOfWork missing attribute: {attr}"
    
    def test_unit_of_work_has_transaction_methods(self):
        """Test UnitOfWork has transaction management methods."""
        from ussd_ledger.domain.ports.unit_of_work import UnitOfWork
        
        assert hasattr(UnitOfWork, "__aenter__")
        assert hasattr(UnitOfWork, "__aexit__")
        assert hasattr(UnitOfWork, "commit")
        assert hasattr(UnitOfWork, "rollback")
        assert hasattr(UnitOfWork, "publish_events")
        assert hasattr(UnitOfWork, "execute_in_transaction")


class TestPagination:
    """Test pagination classes."""
    
    def test_pagination_defaults(self):
        """Test Pagination defaults."""
        from ussd_ledger.domain.ports.repositories import Pagination
        
        p = Pagination()
        assert p.cursor is None
        assert p.limit == 50
        assert p.offset == 0
    
    def test_pagination_custom_values(self):
        """Test Pagination with custom values."""
        from ussd_ledger.domain.ports.repositories import Pagination
        
        p = Pagination(cursor="abc123", limit=100, offset=50)
        assert p.cursor == "abc123"
        assert p.limit == 100
        assert p.offset == 50
    
    def test_paginated_result(self):
        """Test PaginatedResult."""
        from ussd_ledger.domain.ports.repositories import PaginatedResult
        
        result = PaginatedResult(
            items=[1, 2, 3],
            total_count=100,
            next_cursor="next123",
            previous_cursor="prev123",
        )
        
        assert len(result.items) == 3
        assert result.total_count == 100
        assert result.next_cursor == "next123"
        assert result.previous_cursor == "prev123"
