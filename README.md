# USSD Platform

Enterprise-grade USSD Kernel Engine with Immutable Ledger for any USSD-based business application.

[![Schema CI](https://github.com/company/ussd-platform/workflows/Schema%20CI/badge.svg)](https://github.com/company/ussd-platform/actions)
[![Kernel CI](https://github.com/company/ussd-platform/workflows/Kernel%20CI/badge.svg)](https://github.com/company/ussd-platform/actions)
[![Integration Tests](https://github.com/company/ussd-platform/workflows/Integration%20Tests/badge.svg)](https://github.com/company/ussd-platform/actions)
[![License](https://img.shields.io/badge/License-Proprietary-blue.svg)](LICENSE)

## Overview

The USSD Platform is a comprehensive kernel engine with an immutable ledger system designed for building any USSD-based business applications - from banking and payments to healthcare, agriculture, education, and beyond. It combines an immutable PostgreSQL ledger with a high-performance FastAPI application layer.

### Key Features

- **USSD Kernel Engine** - Complete framework for USSD application development
- **Immutable Ledger** - Cryptographically verifiable event history
- **Multi-Tenant Architecture** - Support for multiple USSD applications
- **Session Management** - Robust USSD session handling with state machines
- **Application Framework** - Menu-driven navigation and input handling
- **Enterprise Security** - AES-256-GCM encryption, audit trails, compliance ready
- **High Availability** - 99.99% uptime with automatic failover
- **Extensible** - Plugin architecture for custom business logic

## Quick Start

```bash
# Clone the repository
git clone git@github.com:company/ussd-platform.git
cd ussd-platform

# Setup local development environment
./scripts/setup-local.sh

# Start all services
./scripts/run-local.sh

# Run tests
./scripts/run-tests.sh
```

## Repository Structure

```
ussd-platform/
├── packages/
│   ├── ledger-schema/          # Database schema and migrations
│   │   ├── migrations/         # SQL migration files (V001-V276+)
│   │   ├── functions/          # Stored procedures organized by domain
│   │   └── tests/              # SQL unit tests (pgTAP)
│   │
│   └── ledger-kernel/          # FastAPI application
│       ├── src/ussd_ledger/    # Python source code
│       │   ├── domain/         # Domain entities and aggregates
│       │   ├── application/    # Use cases and services
│       │   ├── infrastructure/ # Repositories and adapters
│       │   └── interfaces/     # API routes and middleware
│       └── tests/              # Python test suites
│
├── .github/workflows/          # CI/CD pipelines
├── docker/                     # Docker configurations
├── docs/                       # Documentation
├── scripts/                    # Automation scripts
├── tools/                      # Development tools
└── infrastructure/             # Terraform and Kubernetes
```

## Packages

### ledger-schema

PostgreSQL schema package containing database migrations, stored procedures, triggers, and policies.

```bash
cd packages/ledger-schema
poetry install
poetry run schema-validate
```

**Key Files:**
- `migrations/V001__extensions_and_schemas.sql` - Initial schema setup
- `migrations/V276__add_pin_security_to_accounts.sql` - Security enhancement migration
- `functions/` - Domain-organized stored procedures
- `policies/` - Row-Level Security (RLS) policies

### ledger-kernel

FastAPI application providing the business logic and API layer.

```bash
cd packages/ledger-kernel
poetry install
poetry run uvicorn ussd_ledger.main:app --reload
```

**Key Files:**
- `src/ussd_ledger/main.py` - FastAPI application entry point
- `src/ussd_ledger/domain/` - Domain-driven design entities
- `src/ussd_ledger/infrastructure/persistence/` - Repository implementations
- `tests/security/` - Comprehensive security test suite

## Development Workflow

### Making Changes

1. **Create a feature branch**
   ```bash
   git checkout -b feature/my-feature
   ```

2. **Make your changes**
   - Edit schema files in `packages/ledger-schema/`
   - Edit application code in `packages/ledger-kernel/`

3. **Run tests locally**
   ```bash
   ./scripts/run-tests.sh
   ```

4. **Commit with conventional commits**
   ```bash
   git commit -m "feat(schema): add new transaction type
   
   - Add V277__new_transaction_type.sql
   - Update kernel models
   - Add integration tests"
   ```

5. **Create a Pull Request**
   - CI will run appropriate tests based on changed files
   - Request review from CODEOWNERS

### Coordinated Schema + Code Changes

For changes that require both schema and code updates:

```bash
# Both changes in a single PR
packages/ledger-schema/migrations/V277__new_feature.sql
packages/ledger-kernel/src/ussd_ledger/domain/new_feature.py
```

The CI pipeline will:
1. Validate SQL syntax
2. Test migrations
3. Check schema-code compatibility
4. Run integration tests

## Deployment

### Environments

| Environment | URL | Deployment Method |
|-------------|-----|-------------------|
| Local | http://localhost:8000 | Docker Compose |
| Staging | https://api.staging.company.com | Automated on merge |
| Production | https://api.company.com | Manual approval |

### Staging Deployment

```bash
./scripts/deploy-staging.sh v2.1.0
```

### Production Deployment

```bash
./scripts/deploy-production.sh v2.1.0
```

### Rollback

```bash
./scripts/rollback.sh --environment production --to-version 2.0.9
```

## Architecture

### High-Level Design

```
┌─────────────────────────────────────────────────────────────┐
│                      API Gateway                            │
│              (Rate Limiting, Authentication)                │
└──────────────────────┬──────────────────────────────────────┘
                       │
        ┌──────────────┼──────────────┐
        ▼              ▼              ▼
┌──────────────┐ ┌──────────┐ ┌──────────────┐
│   Sessions   │ │ Accounts │ │ Transactions │
│    API       │ │   API    │ │     API      │
└──────┬───────┘ └────┬─────┘ └──────┬───────┘
       │              │              │
       └──────────────┼──────────────┘
                      │
        ┌─────────────▼─────────────┐
        │      Domain Layer         │
        │  (Entities, Aggregates)   │
        └─────────────┬─────────────┘
                      │
        ┌─────────────▼─────────────┐
        │   Infrastructure Layer    │
        │  (Repositories, Adapters) │
        └─────────────┬─────────────┘
                      │
        ┌─────────────▼─────────────┐
        │     PostgreSQL 15+        │
        │   (Immutable Ledger)      │
        └───────────────────────────┘
```

### Database Schema

- **49 schemas** organized by domain
- **282 tables** with TimescaleDB hypertables for time-series data
- **Row-Level Security (RLS)** policies for multi-tenancy
- **Immutable event log** with cryptographic verification
- **USSD session state management** with device fingerprinting
- **Application routing** and menu configuration tables

See [Database Schema Documentation](docs/architecture/database-schema.md) for details.

## Security

The platform implements enterprise-grade security:

- **Authentication** - JWT tokens with refresh token rotation
- **Authorization** - RBAC with fine-grained permissions
- **Encryption** - AES-256-GCM for data at rest, TLS 1.3 in transit
- **Audit Logging** - Comprehensive audit trail with HMAC integrity
- **PCI DSS** - Level 1 compliance for cardholder data
- **Data Privacy** - GDPR-compliant data handling

See [Security Documentation](docs/security/security-model.md) for details.

## Monitoring

- **Metrics** - Prometheus metrics exposed at `/metrics`
- **Logging** - Structured JSON logging with correlation IDs
- **Tracing** - Distributed tracing with OpenTelemetry
- **Alerting** - PagerDuty integration for critical alerts

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

### Code Owners

- `@db-team` - Database schema changes
- `@backend-team` - Application code changes
- `@platform-team` - Infrastructure and tooling changes
- `@security-team` - Security-related changes

## Support

- **Technical Issues:** platform-team@company.com
- **Security Issues:** security@company.com (PGP key available)
- **On-Call:** +1-800-PLATFORM (for production emergencies)

## License

Proprietary - Copyright © 2026 Company Name. All rights reserved.

---

**Version:** 2.0.0  
**Last Updated:** April 2026
