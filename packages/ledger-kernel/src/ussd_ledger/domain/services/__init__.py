"""Domain services for the USSD platform.

This package contains domain services that encapsulate business logic
that doesn't naturally fit within domain entities.
"""

from ussd_ledger.domain.services.encryption import (
    EncryptionService,
    AesGcmEncryptionService,
    FernetEncryptionService,
    HashService,
)
from ussd_ledger.domain.services.idempotency import (
    IdempotencyStore,
    InMemoryIdempotencyStore,
)
from ussd_ledger.domain.services.key_management import (
    DatabaseKeyService,
    HSMKeyService,
)
from ussd_ledger.domain.services.pin_service import (
    PinService,
)

__all__ = [
    # Encryption
    "EncryptionService",
    "AesGcmEncryptionService",
    "FernetEncryptionService",
    "HashService",
    # Idempotency
    "IdempotencyStore",
    "InMemoryIdempotencyStore",
    # Key Management
    "DatabaseKeyService",
    "HSMKeyService",
    # PIN
    "PinService",
]
