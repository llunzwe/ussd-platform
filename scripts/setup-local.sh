#!/bin/bash
#
# USSD Platform - Local Development Setup
# Usage: ./scripts/setup-local.sh
#

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"

echo -e "${BLUE}╔════════════════════════════════════════════════════════════╗${NC}"
echo -e "${BLUE}║         USSD Platform - Local Development Setup            ║${NC}"
echo -e "${BLUE}╚════════════════════════════════════════════════════════════╝${NC}"
echo ""

# Check prerequisites
echo -e "${YELLOW}▶ Checking prerequisites...${NC}"

# Check Docker
if ! command -v docker &> /dev/null; then
    echo -e "${RED}❌ Docker is required but not installed.${NC}"
    echo "Please install Docker: https://docs.docker.com/get-docker/"
    exit 1
fi
echo -e "${GREEN}✓ Docker found${NC}"

# Check Docker Compose
if ! command -v docker-compose &> /dev/null && ! docker compose version &> /dev/null; then
    echo -e "${RED}❌ Docker Compose is required but not installed.${NC}"
    exit 1
fi
echo -e "${GREEN}✓ Docker Compose found${NC}"

# Check Python
if ! command -v python3 &> /dev/null; then
    echo -e "${RED}❌ Python 3.11+ is required but not installed.${NC}"
    exit 1
fi

PYTHON_VERSION=$(python3 --version 2>&1 | grep -oP '\d+\.\d+')
REQUIRED_VERSION="3.11"
if [ "$(printf '%s\n' "$REQUIRED_VERSION" "$PYTHON_VERSION" | sort -V | head -n1)" != "$REQUIRED_VERSION" ]; then
    echo -e "${RED}❌ Python 3.11+ is required, found $PYTHON_VERSION${NC}"
    exit 1
fi
echo -e "${GREEN}✓ Python $PYTHON_VERSION found${NC}"

# Check Poetry
if ! command -v poetry &> /dev/null; then
    echo -e "${YELLOW}⚠ Poetry not found. Installing...${NC}"
    curl -sSL https://install.python-poetry.org | python3 -
    export PATH="$HOME/.local/bin:$PATH"
fi
echo -e "${GREEN}✓ Poetry found${NC}"

echo ""

# Setup root project
echo -e "${YELLOW}▶ Setting up root project...${NC}"
cd "$PROJECT_ROOT"
poetry config virtualenvs.create false 2>/dev/null || true
echo -e "${GREEN}✓ Root project configured${NC}"

# Setup ledger-schema
echo -e "${YELLOW}▶ Setting up ledger-schema package...${NC}"
cd "$PROJECT_ROOT/packages/ledger-schema"
poetry install --no-interaction
poetry run schema-validate --help > /dev/null 2>&1 && echo -e "${GREEN}✓ Schema package installed${NC}"

# Setup ledger-kernel
echo -e "${YELLOW}▶ Setting up ledger-kernel package...${NC}"
cd "$PROJECT_ROOT/packages/ledger-kernel"
poetry install --no-interaction
echo -e "${GREEN}✓ Kernel package installed${NC}"

echo ""

# Create environment file
echo -e "${YELLOW}▶ Creating environment file...${NC}"
cd "$PROJECT_ROOT"

if [ ! -f .env ]; then
    cat > .env << 'EOF'
# USSD Platform - Local Development Environment
# ⚠️  DO NOT USE THESE VALUES IN PRODUCTION!

# Database Configuration
DB_HOST=localhost
DB_PORT=5432
DB_NAME=ussd_ledger
DB_USER=ussd
DB_PASSWORD=ussd
DB_URL=postgresql://ussd:ussd@localhost:5432/ussd_ledger
DB_POOL_SIZE=20

# Redis Configuration
REDIS_HOST=localhost
REDIS_PORT=6379
REDIS_DB=0
REDIS_URL=redis://localhost:6379/0
REDIS_POOL_SIZE=50

# Security (CHANGE IN PRODUCTION!)
SECURITY_JWT_SECRET=dev-jwt-secret-do-not-use-in-production-32bytes
SECURITY_ENCRYPTION_KEY=dev-encryption-key-32-bytes-long!
SECURITY_KEY_ID=default

# Application Configuration
APP_NAME=ussd-ledger
APP_VERSION=2.0.0
APP_DEBUG=true
APP_LOG_LEVEL=debug

# API Configuration
API_HOST=0.0.0.0
API_PORT=8000
API_WORKERS=1

# CORS Configuration
CORS_ORIGINS=["http://localhost:3000","http://localhost:8080"]
CORS_ALLOW_CREDENTIALS=true
CORS_ALLOW_METHODS=["GET","POST","PUT","DELETE","OPTIONS"]
CORS_ALLOW_HEADERS=["*"]

# Feature Flags
ENABLE_RATE_LIMITING=false
ENABLE_AUDIT_LOGGING=true
ENABLE_METRICS=true

# USSD Configuration
USSD_TIMEOUT_SECONDS=30
USSD_MAX_PIN_ATTEMPTS=3
USSD_SESSION_TTL=180
EOF
    echo -e "${GREEN}✓ Created .env file${NC}"
else
    echo -e "${YELLOW}⚠ .env file already exists, skipping${NC}"
fi

echo ""

# Setup pre-commit hooks
echo -e "${YELLOW}▶ Setting up pre-commit hooks...${NC}"
cd "$PROJECT_ROOT/packages/ledger-kernel"
poetry run pre-commit install 2>/dev/null || echo -e "${YELLOW}⚠ Pre-commit hooks not installed (optional)${NC}"

echo ""
echo -e "${GREEN}╔════════════════════════════════════════════════════════════╗${NC}"
echo -e "${GREEN}║              Setup Complete! ✓                             ║${NC}"
echo -e "${GREEN}╚════════════════════════════════════════════════════════════╝${NC}"
echo ""
echo -e "Next steps:"
echo -e "  1. ${BLUE}Start the platform:${NC}     ./scripts/run-local.sh"
echo -e "  2. ${BLUE}Run tests:${NC}              ./scripts/run-tests.sh"
echo -e "  3. ${BLUE}View API docs:${NC}         http://localhost:8000/docs"
echo ""
echo -e "Documentation: ${BLUE}docs/architecture/system-overview.md${NC}"
echo ""
