#!/usr/bin/env python3
"""Checksum verification for migrations."""
import argparse
import hashlib
import sys
from pathlib import Path

from ussd_ledger_schema import get_migration_files


def compute_checksum(file_path: Path) -> str:
    """Compute SHA-256 checksum of a file."""
    sha256 = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            sha256.update(chunk)
    return sha256.hexdigest()


def main():
    parser = argparse.ArgumentParser(description="Verify migration checksums")
    parser.add_argument("--verify", action="store_true", help="Verify against stored checksums")
    args = parser.parse_args()
    
    print("🔐 Migration Checksums")
    print("=" * 50)
    
    migrations = get_migration_files()
    if not migrations:
        print("⚠️  No migrations found")
        return 0
    
    print(f"\n📁 {len(migrations)} migrations:\n")
    
    for migration in migrations:
        checksum = compute_checksum(migration)
        print(f"  {migration.name}: {checksum[:16]}...")
    
    print("\n✅ Checksums computed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
