"""USSD Ledger Schema Package.

PostgreSQL schema and migrations for the USSD Kernel Engine with Immutable Ledger support.

This package provides:
    - Database schema definitions (49 schemas, 282 tables)
    - Version-controlled SQL migrations (V001-V276+)
    - Stored procedures and functions
    - Triggers for data integrity
    - Row-Level Security (RLS) policies

Example:
    >>> from ussd_ledger_schema import get_migration_path
    >>> path = get_migration_path()
    >>> print(path)
    PosixPath('/path/to/migrations')

Version: 2.0.0
"""

import os
from pathlib import Path
from typing import List, Optional

__version__ = "2.0.0"
__author__ = "Platform Team"
__license__ = "Proprietary"


def get_package_root() -> Path:
    """Return the package root directory."""
    return Path(__file__).parent


def get_migration_path() -> Path:
    """Return the path to SQL migration files."""
    return get_package_root() / "migrations"


def get_migration_files() -> List[Path]:
    """Return a sorted list of migration files.
    
    Returns:
        List of Path objects sorted by version number.
    """
    migrations_dir = get_migration_path()
    if not migrations_dir.exists():
        return []
    
    files = sorted(migrations_dir.glob("V*.sql"))
    return files


def get_migration_version(filename: str) -> Optional[int]:
    """Extract version number from migration filename.
    
    Args:
        filename: Migration filename (e.g., "V001__initial.sql")
        
    Returns:
        Version number as integer, or None if invalid format.
        
    Example:
        >>> get_migration_version("V001__initial.sql")
        1
        >>> get_migration_version("V123__feature.sql")
        123
    """
    try:
        # Extract number between V and __
        version_str = filename.split("__")[0][1:]
        return int(version_str)
    except (IndexError, ValueError):
        return None


def validate_migration_sequence() -> tuple[bool, List[str]]:
    """Validate that migration sequence has no gaps.
    
    Returns:
        Tuple of (is_valid, list of error messages)
    """
    files = get_migration_files()
    errors = []
    
    if not files:
        return False, ["No migration files found"]
    
    versions = []
    for f in files:
        version = get_migration_version(f.name)
        if version is None:
            errors.append(f"Invalid filename format: {f.name}")
        else:
            versions.append(version)
    
    if not versions:
        return False, errors
    
    # Check for gaps
    versions.sort()
    expected = list(range(versions[0], versions[-1] + 1))
    
    missing = set(expected) - set(versions)
    if missing:
        errors.append(f"Missing migrations: {sorted(missing)}")
    
    return len(errors) == 0, errors


# Schema names used in the database
SCHEMA_NAMES = [
    "core",           # Core ledger (accounts, transactions, blocks)
    "app",            # Application layer
    "ussd",           # USSD session management
    "audit",          # Audit trail
    "compliance",     # Regulatory compliance
    "financial",      # Financial operations
    "infrastructure", # Infrastructure tables
    "ai",             # AI/ML tables
]

# Required PostgreSQL extensions
REQUIRED_EXTENSIONS = [
    "pgcrypto",
    "uuid-ossp",
    "timescaledb",
    "pg_trgm",
    "pg_stat_statements",
]


def check_prerequisites() -> tuple[bool, List[str]]:
    """Check that all prerequisites are met.
    
    Returns:
        Tuple of (all_met, list of missing items)
    """
    issues = []
    
    # Check migrations exist
    migrations = get_migration_files()
    if not migrations:
        issues.append("No migration files found in package")
    
    # Check key migrations exist
    first_migration = get_migration_path() / "V001__extensions_and_schemas.sql"
    if not first_migration.exists():
        issues.append(f"First migration not found: {first_migration.name}")
    
    return len(issues) == 0, issues
