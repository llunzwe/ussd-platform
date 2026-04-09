# USSD Ledger Kernel

FastAPI-based kernel engine for building USSD-based business applications with immutable ledger support.

## Overview

This package provides the application layer for the USSD Platform, implementing:

- **USSD Application Framework** - Menu-driven navigation and session management
- **Domain-Driven Design** - Clean architecture with entities, aggregates, and services
- **RESTful API** - FastAPI-based HTTP endpoints
- **Security Layer** - JWT authentication, RBAC authorization, encryption
- **Event Handling** - Async event processing with Kafka support
- **Caching** - Redis-based caching with circuit breaker patterns

## Installation

```bash
# Install from source
cd packages/ledger-kernel
poetry install

# Or install as a package
pip install ussd-ledger-kernel
```

## Quick Start

```bash
# Start the development server
poetry run kernel-serve

# Or with uvicorn directly
poetry run uvicorn ussd_ledger.main:app --reload

# Run migrations
poetry run kernel-migrate

# Seed test data
poetry run kernel-seed
```

## Architecture

The kernel follows Clean Architecture / Hexagonal Architecture principles:

```
src/ussd_ledger/
├── domain/                     # Domain Layer (Enterprise Logic)
│   ├── ussd/                   # USSD domain entities
│   │   ├── session.py          # Session aggregate
│   │   ├── menu.py             # Menu entity
│   │   └── events.py           # Domain events
│   ├── account/                # Account domain
│   ├── transaction/            # Transaction domain
│   └── services/               # Domain services
│       ├── key_management.py   # Encryption service
│       └── pin_service.py      # PIN verification
│
├── application/                # Application Layer (Use Cases)
│   ├── services/               # Application services
│   ├── ports/                  # Input/output ports
│   └── events/                 # Event handlers
│
├── infrastructure/             # Infrastructure Layer
│   ├── persistence/            # Data access
│   │   ├── postgresql/         # PostgreSQL repositories
│   │   └── cache/              # Redis cache
│   ├── messaging/              # Kafka producers/consumers
│   ├── security/               # Auth implementations
│   └── observability/          # Logging, metrics
│
└── interfaces/                 # Interface Layer
    ├── api/                    # REST API
    │   ├── routes/             # FastAPI routers
    │   ├── middleware/         # Auth, rate limiting
    │   └── dependencies.py     # FastAPI dependencies
    └── cli/                    # Command-line interface
```

## API Endpoints

### Health & Status
- `GET /health` - Health check
- `GET /ready` - Readiness probe
- `GET /metrics` - Prometheus metrics

### Authentication
- `POST /auth/login` - User login
- `POST /auth/refresh` - Refresh token
- `POST /auth/logout` - User logout

### USSD Sessions
- `POST /sessions` - Create session
- `GET /sessions/{id}` - Get session
- `POST /sessions/{id}/input` - Process input
- `DELETE /sessions/{id}` - Terminate session

### Accounts
- `GET /accounts` - List accounts
- `POST /accounts` - Create account
- `GET /accounts/{id}` - Get account
- `GET /accounts/{id}/balance` - Get balance

### Ledger
- `GET /ledger/transactions` - List transactions
- `POST /ledger/transactions` - Create transaction
- `GET /ledger/transactions/{id}` - Get transaction

## Configuration

Configuration is handled via environment variables or `.env` file:

```bash
# Database
DB_URL=postgresql://user:password@localhost:5432/ussd_ledger
DB_POOL_SIZE=20

# Redis
REDIS_URL=redis://localhost:6379/0
REDIS_POOL_SIZE=50

# Security
SECURITY_JWT_SECRET=your-secret-key
SECURITY_ENCRYPTION_KEY=your-encryption-key

# Application
APP_NAME=ussd-ledger
APP_DEBUG=false
APP_LOG_LEVEL=info
```

## Testing

```bash
# Run all tests
poetry run pytest

# Run unit tests only
poetry run pytest tests/unit -v

# Run integration tests
poetry run pytest tests/integration -v

# Run security tests
poetry run pytest tests/security -v

# Run with coverage
poetry run pytest --cov=src/ussd_ledger --cov-report=html
```

## Development

### Code Quality

```bash
# Format code
poetry run black src/ tests/

# Lint code
poetry run ruff check src/ tests/

# Type check
poetry run mypy src/

# Security scan
poetry run bandit -r src/
```

### Pre-commit Hooks

```bash
# Install hooks
poetry run pre-commit install

# Run manually
poetry run pre-commit run --all-files
```

## Contributing

See [CONTRIBUTING.md](../../CONTRIBUTING.md) for contribution guidelines.

## License

Proprietary - Copyright © 2026 Company Name. All rights reserved.
