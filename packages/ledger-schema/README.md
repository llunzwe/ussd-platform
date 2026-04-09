# USSD Ledger Schema

PostgreSQL schema package for the USSD Kernel Engine with Immutable Ledger support.

## Overview

This package contains the complete database schema for the USSD Platform, including:

- **271+ migration files** - Version-controlled schema evolution
- **49 schemas** - Domain-organized database structure
- **Stored procedures** - Business logic at the database layer
- **Triggers** - Automated data integrity and audit logging
- **RLS policies** - Row-Level Security for multi-tenancy
- **Extension support** - TimescaleDB, pg_crypto, and more

## Installation

```bash
# Install from source
cd packages/ledger-schema
poetry install

# Or install as a package
pip install ussd-ledger-schema
```

## Usage

### Validate Schema

```bash
# Validate SQL syntax and migration sequence
poetry run schema-validate

# Check specific migration
poetry run schema-validate --migration V001__extensions_and_schemas.sql
```

### Deploy Migrations

```bash
# Deploy to local database
poetry run schema-deploy --url postgresql://user:pass@localhost/db

# Deploy specific version
poetry run schema-deploy --target-version 276

# Dry run (validate without applying)
poetry run schema-deploy --dry-run
```

### Generate Checksum

```bash
# Verify migration integrity
poetry run schema-checksum
```

## Schema Organization

```
src/ussd_ledger_schema/
├── migrations/                 # Flyway-compatible migrations
│   ├── V001__extensions_and_schemas.sql
│   ├── V002__core_utilities.sql
│   ├── ...
│   └── V276__add_pin_security_to_accounts.sql
│
├── functions/                  # Stored procedures by domain
│   ├── core/                   # Core ledger functions
│   ├── application/            # App management functions
│   ├── security/               # Auth and security functions
│   └── ussd/                   # USSD session functions
│
├── triggers/                   # Database triggers
├── policies/                   # RLS policies
└── seeds/                      # Reference data
```

## Key Schemas

| Schema | Purpose | Tables |
|--------|---------|--------|
| `core` | Ledger foundation | accounts, transaction_log, movement_postings, blocks |
| `app` | Application management | application_registry, roles, permissions, users |
| `ussd` | USSD handling | session_state, shortcode_routing, menu_configurations |
| `audit` | Compliance tracking | audit_trail, document_access_log |
| `compliance` | Regulatory | pci_dss, aml_kyc, kyc_verifications |
| `infrastructure` | Operations | partitions, replication, security |

## Migration Naming Convention

```
V{version}__{description}.sql

Examples:
- V001__extensions_and_schemas.sql
- V100__improvements_master_deployment.sql
- V276__add_pin_security_to_accounts.sql
```

## Best Practices

### Creating New Migrations

1. **Always make migrations backward-compatible**
   ```sql
   -- Good: Add nullable column
   ALTER TABLE core.accounts ADD COLUMN new_field VARCHAR(255) NULL;
   
   -- Bad: Add NOT NULL without default
   ALTER TABLE core.accounts ADD COLUMN new_field VARCHAR(255) NOT NULL;
   ```

2. **Use transactions for atomicity**
   ```sql
   BEGIN;
   -- Migration statements
   COMMIT;
   ```

3. **Include rollback logic**
   ```sql
   -- In U{version}__undo_description.sql
   ALTER TABLE core.accounts DROP COLUMN new_field;
   ```

### Testing Migrations

```bash
# Run all tests
pytest tests/

# Run migration tests only
pytest tests/unit/test_migrations.py -v

# Test specific migration
pytest tests/unit/test_migrations.py::test_v277_migration -v
```

## Contributing

See [CONTRIBUTING.md](../../CONTRIBUTING.md) for schema contribution guidelines.

## License

Proprietary - Copyright © 2026 Company Name. All rights reserved.
