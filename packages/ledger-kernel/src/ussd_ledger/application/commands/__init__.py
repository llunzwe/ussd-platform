"""
================================================================================
MODULE: commands
PURPOSE: CQRS Command handlers export module for the Application Layer.
         Aggregates all command classes for import convenience.
SCOPE: ISO 27001, PCI DSS 4.0, GDPR, SOC 2 Type II
AUTHOR: USSD Platform Team
VERSION: 1.0.0
DATE: 2026-04-08
REVIEW CYCLE: Quarterly

DEPENDENCIES:
    - account_commands (Account lifecycle commands)
    - transaction_commands (Transaction processing commands)
    - ussd_commands (USSD session management commands)

SECURITY CLASSIFICATION: Internal/Confidential
================================================================================
"""

from .account import (
    # Commands
    CreateAccountCommand,
    ActivateAccountCommand,
    FreezeAccountCommand,
    UnfreezeAccountCommand,
    CloseAccountCommand,
    UpdateAccountCommand,
    UpdateKycCommand,
    VerifyKycCommand,
    # Handlers
    CreateAccountHandler,
    ActivateAccountHandler,
    FreezeAccountHandler,
    UnfreezeAccountHandler,
    CloseAccountHandler,
    UpdateAccountHandler,
    UpdateKycHandler,
    VerifyKycHandler,
)
from .transaction import (
    # Commands
    SubmitTransactionCommand,
    ConfirmTransactionCommand,
    VerifyTransactionCommand,
    FailTransactionCommand,
    ReverseTransactionCommand,
    ReverseTransactionResult,
    # Handlers
    SubmitTransactionHandler,
    ConfirmTransactionHandler,
    VerifyTransactionHandler,
    FailTransactionHandler,
    ReverseTransactionHandler,
)
from .ussd import (
    # Commands
    CreateSessionCommand,
    ProcessUssdInputCommand,
    NavigateSessionCommand,
    VerifyPinCommand,
    TerminateSessionCommand,
    FlagSuspiciousSessionCommand,
    # Handlers
    CreateSessionHandler,
    ProcessUssdInputHandler,
    NavigateSessionHandler,
    VerifyPinHandler,
    TerminateSessionHandler,
    FlagSuspiciousSessionHandler,
)

__all__ = [
    # Account Commands
    "CreateAccountCommand",
    "ActivateAccountCommand",
    "FreezeAccountCommand",
    "UnfreezeAccountCommand",
    "CloseAccountCommand",
    "UpdateAccountCommand",
    "UpdateKycCommand",
    "VerifyKycCommand",
    # Account Handlers
    "CreateAccountHandler",
    "ActivateAccountHandler",
    "FreezeAccountHandler",
    "UnfreezeAccountHandler",
    "CloseAccountHandler",
    "UpdateAccountHandler",
    "UpdateKycHandler",
    "VerifyKycHandler",
    # Transaction Commands
    "SubmitTransactionCommand",
    "ConfirmTransactionCommand",
    "VerifyTransactionCommand",
    "FailTransactionCommand",
    "ReverseTransactionCommand",
    "ReverseTransactionResult",
    # Transaction Handlers
    "SubmitTransactionHandler",
    "ConfirmTransactionHandler",
    "VerifyTransactionHandler",
    "FailTransactionHandler",
    "ReverseTransactionHandler",
    # USSD Commands
    "CreateSessionCommand",
    "ProcessUssdInputCommand",
    "NavigateSessionCommand",
    "VerifyPinCommand",
    "TerminateSessionCommand",
    "FlagSuspiciousSessionCommand",
    # USSD Handlers
    "CreateSessionHandler",
    "ProcessUssdInputHandler",
    "NavigateSessionHandler",
    "VerifyPinHandler",
    "TerminateSessionHandler",
    "FlagSuspiciousSessionHandler",
]
