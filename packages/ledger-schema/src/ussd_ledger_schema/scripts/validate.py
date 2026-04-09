#!/usr/bin/env python3
"""Schema validation script."""
import argparse
import sys
from ussd_ledger_schema import (
    get_migration_files,
    validate_migration_sequence,
    check_prerequisites,
)


def main():
    parser = argparse.ArgumentParser(description="Validate schema migrations")
    parser.add_argument("--migration", type=str, help="Validate specific file")
    parser.add_argument("--strict", action="store_true", help="Strict mode")
    args = parser.parse_args()
    
    print("🔍 Schema Validation")
    print("=" * 50)
    
    prereq_ok, prereq_issues = check_prerequisites()
    if not prereq_ok:
        print("\n❌ Prerequisites not met:")
        for issue in prereq_issues:
            print(f"  - {issue}")
        return 1
    
    print("✓ Prerequisites met")
    
    migrations = get_migration_files()
    print(f"\n📁 Found {len(migrations)} migration files")
    
    if not migrations:
        print("\n⚠️  No migration files! Run code migration first.")
        return 0
    
    print("\n🔗 Validating sequence...")
    sequence_ok, errors = validate_migration_sequence()
    
    if sequence_ok:
        print("✓ Sequence valid")
    else:
        print("\n❌ Sequence errors:")
        for error in errors:
            print(f"  - {error}")
        if args.strict:
            return 1
    
    print("\n✅ Validation complete")
    return 0


if __name__ == "__main__":
    sys.exit(main())
