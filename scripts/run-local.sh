#!/bin/bash
#
# USSD Platform - Local Development Runner
# Usage: ./scripts/run-local.sh
#

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
COMPOSE_FILE="$PROJECT_ROOT/docker/docker compose.yml"

echo -e "${BLUE}╔════════════════════════════════════════════════════════════╗${NC}"
echo -e "${BLUE}║         USSD Platform - Local Development                  ║${NC}"
echo -e "${BLUE}╚════════════════════════════════════════════════════════════╝${NC}"
echo ""

# Check if .env exists
if [ ! -f "$PROJECT_ROOT/.env" ]; then
    echo -e "${YELLOW}⚠ Environment file not found. Running setup...${NC}"
    "$SCRIPT_DIR/setup-local.sh"
fi

# Load environment variables
export $(grep -v '^#' "$PROJECT_ROOT/.env" | xargs)

echo -e "${YELLOW}▶ Starting infrastructure services...${NC}"
echo ""

# Start PostgreSQL and Redis
docker compose -f "$COMPOSE_FILE" up -d postgres redis

# Wait for PostgreSQL
echo -e "${YELLOW}⏳ Waiting for PostgreSQL to be ready...${NC}"
RETRIES=30
while [ $RETRIES -gt 0 ]; do
    if docker compose -f "$COMPOSE_FILE" exec -T postgres pg_isready -U "$DB_USER" > /dev/null 2>&1; then
        echo -e "${GREEN}✓ PostgreSQL is ready${NC}"
        break
    fi
    sleep 1
    RETRIES=$((RETRIES - 1))
done

if [ $RETRIES -eq 0 ]; then
    echo -e "${RED}❌ PostgreSQL failed to start${NC}"
    docker compose -f "$COMPOSE_FILE" logs postgres --tail=50
    exit 1
fi

# Wait for Redis
echo -e "${YELLOW}⏳ Waiting for Redis to be ready...${NC}"
RETRIES=10
while [ $RETRIES -gt 0 ]; do
    if docker compose -f "$COMPOSE_FILE" exec -T redis redis-cli ping > /dev/null 2>&1; then
        echo -e "${GREEN}✓ Redis is ready${NC}"
        break
    fi
    sleep 1
    RETRIES=$((RETRIES - 1))
done

if [ $RETRIES -eq 0 ]; then
    echo -e "${RED}❌ Redis failed to start${NC}"
    exit 1
fi

echo ""
echo -e "${YELLOW}▶ Running database migrations...${NC}"
docker compose -f "$COMPOSE_FILE" run --rm migrate
if [ $? -eq 0 ]; then
    echo -e "${GREEN}✓ Migrations completed${NC}"
else
    echo -e "${RED}❌ Migrations failed${NC}"
    exit 1
fi

echo ""
echo -e "${YELLOW}▶ Starting USSD Kernel...${NC}"
echo ""

# Start kernel in foreground
cd "$PROJECT_ROOT/packages/ledger-kernel"

# Check if we're in a poetry environment
if [ -d ".venv" ]; then
    source .venv/bin/activate
fi

echo -e "${CYAN}═══════════════════════════════════════════════════════════${NC}"
echo -e "${GREEN}  Platform is starting!${NC}"
echo ""
echo -e "  ${YELLOW}API Documentation:${NC} http://localhost:8000/docs"
echo -e "  ${YELLOW}Health Check:${NC}      http://localhost:8000/health"
echo -e "  ${YELLOW}Metrics:${NC}           http://localhost:8000/metrics"
echo ""
echo -e "  ${YELLOW}PostgreSQL:${NC}        localhost:5432"
echo -e "  ${YELLOW}Redis:${NC}             localhost:6379"
echo ""
echo -e "  ${YELLOW}Press Ctrl+C to stop${NC}"
echo -e "${CYAN}═══════════════════════════════════════════════════════════${NC}"
echo ""

# Run kernel with auto-reload
exec uvicorn ussd_ledger.main:app \
    --host "${API_HOST:-0.0.0.0}" \
    --port "${API_PORT:-8000}" \
    --reload \
    --reload-dir "$PROJECT_ROOT/packages/ledger-kernel/src" \
    --log-level "${APP_LOG_LEVEL:-info}"
