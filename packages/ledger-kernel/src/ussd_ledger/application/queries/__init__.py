"""
================================================================================
MODULE: queries
PURPOSE: CQRS Query handlers export module for the Application Layer.
         Aggregates all query classes for import convenience.
SCOPE: ISO 27001, PCI DSS 4.0, GDPR, SOC 2 Type II
AUTHOR: USSD Platform Team
VERSION: 1.0.0
DATE: 2026-04-08
REVIEW CYCLE: Quarterly

DEPENDENCIES:
    - account_queries (Account data retrieval queries)
    - transaction_queries (Transaction history queries)

SECURITY CLASSIFICATION: Internal/Confidential
================================================================================
"""

from .account import (
    # Queries
    GetAccountQuery,
    GetAccountBalanceQuery,
    ListAccountsQuery,
    # DTOs
    BalanceDTO,
    AccountSummaryDTO,
    # Handlers
    GetAccountHandler,
    GetAccountBalanceHandler,
    ListAccountsHandler,
)
from .transaction import (
    # Queries
    GetTransactionQuery,
    ListTransactionsQuery,
    GetHashChainInfoQuery,
    # DTOs
    TransactionSummaryDTO,
    HashChainInfoDTO,
    # Handlers
    GetTransactionHandler,
    ListTransactionsHandler,
    GetHashChainInfoHandler,
)

__all__ = [
    # Account Queries
    "GetAccountQuery",
    "GetAccountBalanceQuery",
    "ListAccountsQuery",
    # Account DTOs
    "BalanceDTO",
    "AccountSummaryDTO",
    # Account Handlers
    "GetAccountHandler",
    "GetAccountBalanceHandler",
    "ListAccountsHandler",
    # Transaction Queries
    "GetTransactionQuery",
    "ListTransactionsQuery",
    "GetHashChainInfoQuery",
    # Transaction DTOs
    "TransactionSummaryDTO",
    "HashChainInfoDTO",
    # Transaction Handlers
    "GetTransactionHandler",
    "ListTransactionsHandler",
    "GetHashChainInfoHandler",
]
