"""
================================================================================
MODULE: shared.value_objects
PURPOSE: Domain value objects for the USSD ledger. Implements Money, Hash,
         PhoneNumber, MerkleProof, and Period value objects with validation,
         immutability, and comprehensive business rules.
SCOPE: ISO 27001 (A.8.1, A.12.4), PCI DSS 4.0 (Req 3, 4), SOC 2 Type II
AUTHOR: USSD Platform Team
VERSION: 1.0.0
DATE: 2024-04-08
REVIEW CYCLE: Quarterly

DEPENDENCIES:
    - hashlib: SHA-256 for Hash value object
    - json: Canonical JSON serialization
    - dataclasses: Immutable value object support
    - decimal: Precise monetary calculations
    - phonenumbers: Phone number parsing and validation

SECURITY CLASSIFICATION: Internal
================================================================================
"""

import hashlib
import json
import re
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from typing import Any, Dict, List, Optional, Self

import phonenumbers
from phonenumbers import NumberParseException

from ussd_ledger.domain.exceptions.base import ValidationError


@dataclass(frozen=True)
class Money:
    """Money value object with currency."""
    
    amount: Decimal
    currency: str = "USD"
    
    # Supported currencies and their decimal places
    CURRENCY_PRECISION = {
        "USD": 2,
        "EUR": 2,
        "GBP": 2,
        "ZWL": 2,
        "JPY": 0,
    }
    
    def __post_init__(self):
        """Validate and normalize the amount."""
        if not isinstance(self.amount, Decimal):
            object.__setattr__(self, "amount", Decimal(str(self.amount)))
        
        # Normalize to currency precision
        precision = self.CURRENCY_PRECISION.get(self.currency, 2)
        quantized = self.amount.quantize(
            Decimal(10) ** -precision,
            rounding=ROUND_HALF_UP,
        )
        object.__setattr__(self, "amount", quantized)
    
    @classmethod
    def from_string(cls, amount: str, currency: str = "USD") -> "Money":
        """Create Money from string amount."""
        try:
            return cls(Decimal(amount), currency)
        except InvalidOperation as e:
            raise ValidationError(f"Invalid amount: {amount}", "amount") from e
    
    @classmethod
    def zero(cls, currency: str = "USD") -> "Money":
        """Create zero money."""
        return cls(Decimal("0"), currency)
    
    @classmethod
    def from_int_cents(cls, cents: int, currency: str = "USD") -> "Money":
        """Create Money from integer cents."""
        precision = cls.CURRENCY_PRECISION.get(currency, 2)
        amount = Decimal(cents) / (Decimal(10) ** precision)
        return cls(amount, currency)
    
    def to_int_cents(self) -> int:
        """Convert to integer cents."""
        precision = self.CURRENCY_PRECISION.get(self.currency, 2)
        return int(self.amount * (Decimal(10) ** precision))
    
    def add(self, other: "Money") -> "Money":
        """Add money (same currency only)."""
        self._ensure_same_currency(other)
        return Money(self.amount + other.amount, self.currency)
    
    def subtract(self, other: "Money") -> "Money":
        """Subtract money (same currency only)."""
        self._ensure_same_currency(other)
        return Money(self.amount - other.amount, self.currency)
    
    def negate(self) -> "Money":
        """Negate amount."""
        return Money(-self.amount, self.currency)
    
    def abs(self) -> "Money":
        """Absolute value."""
        return Money(abs(self.amount), self.currency)
    
    def is_zero(self) -> bool:
        """Check if amount is zero."""
        return self.amount == Decimal("0")
    
    def is_positive(self) -> bool:
        """Check if amount is positive."""
        return self.amount > Decimal("0")
    
    def is_negative(self) -> bool:
        """Check if amount is negative."""
        return self.amount < Decimal("0")
    
    def greater_than(self, other: "Money") -> bool:
        """Compare if greater than."""
        self._ensure_same_currency(other)
        return self.amount > other.amount
    
    def greater_than_or_equal(self, other: "Money") -> bool:
        """Compare if greater than or equal."""
        self._ensure_same_currency(other)
        return self.amount >= other.amount
    
    def less_than(self, other: "Money") -> bool:
        """Compare if less than."""
        self._ensure_same_currency(other)
        return self.amount < other.amount
    
    def less_than_or_equal(self, other: "Money") -> bool:
        """Compare if less than or equal."""
        self._ensure_same_currency(other)
        return self.amount <= other.amount
    
    def _ensure_same_currency(self, other: "Money") -> None:
        """Ensure currencies match."""
        if self.currency != other.currency:
            raise ValidationError(
                f"Cannot operate on different currencies: {self.currency} and {other.currency}",
                "currency",
            )
    
    def __str__(self) -> str:
        """String representation."""
        return f"{self.amount} {self.currency}"
    
    def __repr__(self) -> str:
        """Detailed representation."""
        return f"Money(amount={self.amount}, currency='{self.currency}')"


@dataclass(frozen=True)
class Hash:
    """Cryptographic hash value object."""
    
    value: str
    algorithm: str = "SHA-256"
    
    def __post_init__(self):
        """Validate hash format."""
        if not self.value:
            raise ValidationError("Hash value cannot be empty", "hash")
        
        # Validate hex format for SHA-256
        if self.algorithm == "SHA-256":
            if len(self.value) != 64 or not all(c in "0123456789abcdef" for c in self.value.lower()):
                raise ValidationError(f"Invalid SHA-256 hash format: {self.value}", "hash")
    
    @classmethod
    def compute(cls, data: bytes, algorithm: str = "SHA-256") -> "Hash":
        """Compute hash from data."""
        if algorithm == "SHA-256":
            hash_value = hashlib.sha256(data).hexdigest()
        else:
            raise ValidationError(f"Unsupported hash algorithm: {algorithm}", "algorithm")
        return cls(hash_value, algorithm)
    
    @classmethod
    def compute_json(cls, data: Dict[str, Any], algorithm: str = "SHA-256") -> "Hash":
        """Compute hash from JSON-serializable data."""
        # Create canonical JSON representation
        canonical = json.dumps(data, sort_keys=True, separators=(",", ":"))
        return cls.compute(canonical.encode("utf-8"), algorithm)
    
    def verify(self, data: bytes) -> bool:
        """Verify hash against data."""
        computed = Hash.compute(data, self.algorithm)
        return computed.value == self.value
    
    def verify_json(self, data: Dict[str, Any]) -> bool:
        """Verify hash against JSON data."""
        computed = Hash.compute_json(data, self.algorithm)
        return computed.value == self.value
    
    def __str__(self) -> str:
        """String representation."""
        return f"{self.algorithm}:{self.value[:16]}..."


@dataclass(frozen=True)
class PhoneNumber:
    """Validated phone number value object."""
    
    raw: str
    e164_format: str = field(init=False)
    country_code: str = field(init=False)
    national_number: str = field(init=False)
    region: str = field(init=False)
    is_valid: bool = field(init=False)
    
    def __post_init__(self):
        """Parse and validate phone number."""
        try:
            parsed = phonenumbers.parse(self.raw, None)
            self._validate_and_set(parsed)
        except NumberParseException:
            # Try with default region
            try:
                parsed = phonenumbers.parse(self.raw, "US")
                self._validate_and_set(parsed)
            except NumberParseException as e:
                raise ValidationError(
                    f"Invalid phone number: {self.raw}",
                    "phone_number",
                ) from e
    
    def _validate_and_set(self, parsed) -> None:
        """Validate and set phone number attributes."""
        object.__setattr__(self, "is_valid", phonenumbers.is_valid_number(parsed))
        object.__setattr__(self, "e164_format", phonenumbers.format_number(
            parsed, phonenumbers.PhoneNumberFormat.E164
        ))
        object.__setattr__(self, "country_code", str(parsed.country_code))
        object.__setattr__(
            self,
            "national_number",
            str(parsed.national_number),
        )
        
        region = phonenumbers.region_code_for_number(parsed)
        object.__setattr__(self, "region", region if region else "UNKNOWN")
    
    @classmethod
    def parse(cls, raw: str) -> "PhoneNumber":
        """Parse and validate phone number."""
        return cls(raw)
    
    def format_national(self) -> str:
        """Format as national number."""
        parsed = phonenumbers.parse(self.e164_format)
        return phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.NATIONAL)
    
    def format_international(self) -> str:
        """Format as international number."""
        parsed = phonenumbers.parse(self.e164_format)
        return phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
    
    def mask(self) -> str:
        """Return masked version (e.g., +123****890)."""
        if len(self.e164_format) < 8:
            return "****"
        return self.e164_format[:4] + "****" + self.e164_format[-3:]
    
    def __str__(self) -> str:
        """String representation."""
        return self.e164_format
    
    def __repr__(self) -> str:
        """Detailed representation."""
        return f"PhoneNumber(e164='{self.e164_format}', region='{self.region}')"


@dataclass(frozen=True)
class MerkleProof:
    """Merkle tree inclusion proof."""
    
    root_hash: str
    leaf_hash: str
    proof_path: List[str]
    leaf_index: int
    total_leaves: int
    
    def verify(self) -> bool:
        """Verify inclusion proof."""
        current_hash = self.leaf_hash
        
        for sibling_hash in self.proof_path:
            # Determine order based on index
            if self.leaf_index % 2 == 0:
                # Current is left, sibling is right
                combined = bytes.fromhex(current_hash) + bytes.fromhex(sibling_hash)
            else:
                # Sibling is left, current is right
                combined = bytes.fromhex(sibling_hash) + bytes.fromhex(current_hash)
            
            current_hash = hashlib.sha256(combined).hexdigest()
            self.leaf_index //= 2
        
        return current_hash == self.root_hash
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "root_hash": self.root_hash,
            "leaf_hash": self.leaf_hash,
            "proof_path": self.proof_path,
            "leaf_index": self.leaf_index,
            "total_leaves": self.total_leaves,
        }


@dataclass(frozen=True)
class Period:
    """Time period value object."""
    
    start: Any  # datetime
    end: Any  # datetime
    
    def __post_init__(self):
        from datetime import datetime
        if not isinstance(self.start, datetime):
            raise ValidationError("Period start must be datetime", "start")
        if not isinstance(self.end, datetime):
            raise ValidationError("Period end must be datetime", "end")
        if self.start >= self.end:
            raise ValidationError("Period start must be before end", "period")
    
    def contains(self, timestamp: Any) -> bool:
        """Check if timestamp is within period."""
        return self.start <= timestamp < self.end
    
    def overlaps(self, other: "Period") -> bool:
        """Check if periods overlap."""
        return self.start < other.end and other.start < self.end
    
    def duration_seconds(self) -> float:
        """Get duration in seconds."""
        return (self.end - self.start).total_seconds()
