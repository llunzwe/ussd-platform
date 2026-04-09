#!/bin/bash
#
# USSD Platform - Test Runner
# Usage: ./scripts/run-tests.sh [unit|integration|security|all]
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
COMPOSE_FILE="$PROJECT_ROOT/docker/docker-compose.test.yml"

TEST_TYPE="${1:-all}"

echo -e "${BLUE}╔════════════════════════════════════════════════════════════╗${NC}"
echo -e "${BLUE}║         USSD Platform - Test Runner                        ║${NC}"
echo -e "${BLUE}╚════════════════════════════════════════════════════════════╝${NC}"
echo ""
echo -e "Test type: ${CYAN}$TEST_TYPE${NC}"
echo ""

# Function to cleanup
cleanup() {
    echo ""
    echo -e "${YELLOW}▶ Cleaning up...${NC}"
    docker-compose -f "$COMPOSE_FILE" down -v 2>/dev/null || true
}
trap cleanup EXIT

# Start test infrastructure
echo -e "${YELLOW}▶ Starting test infrastructure...${NC}"
docker-compose -f "$COMPOSE_FILE" up -d postgres redis

# Wait for PostgreSQL
echo -e "${YELLOW}⏳ Waiting for PostgreSQL...${NC}"
RETRIES=30
while [ $RETRIES -gt 0 ]; do
    if docker-compose -f "$COMPOSE_FILE" exec -T postgres pg_isready -U postgres > /dev/null 2>&1; then
        echo -e "${GREEN}✓ PostgreSQL is ready${NC}"
        break
    fi
    sleep 1
    RETRIES=$((RETRIES - 1))
done

if [ $RETRIES -eq 0 ]; then
    echo -e "${RED}❌ PostgreSQL failed to start${NC}"
    exit 1
fi

# Run migrations
echo -e "${YELLOW}▶ Running migrations...${NC}"
docker-compose -f "$COMPOSE_FILE" run --rm migrate

# Setup environment
export DB_URL="postgresql://postgres:postgres@localhost:5432/ussd_test"
export REDIS_URL="redis://localhost:6379/1"
export SECURITY_JWT_SECRET="test-jwt-secret-for-ci-only-32-bytes!"
export SECURITY_ENCRYPTION_KEY="test-encryption-key-32-bytes-long!"
export APP_DEBUG="true"
export APP_LOG_LEVEL="warning"

# Track test results
TESTS_PASSED=0
TESTS_FAILED=0

# Run schema tests
run_schema_tests() {
    echo ""
    echo -e "${CYAN}═══════════════════════════════════════════════════════════${NC}"
    echo -e "${YELLOW}▶ Running Schema Tests${NC}"
    echo -e "${CYAN}═══════════════════════════════════════════════════════════${NC}"
    
    cd "$PROJECT_ROOT/packages/ledger-schema"
    
    if poetry run pytest tests/unit -v --tb=short; then
        echo -e "${GREEN}✓ Schema tests passed${NC}"
        TESTS_PASSED=$((TESTS_PASSED + 1))
    else
        echo -e "${RED}✗ Schema tests failed${NC}"
        TESTS_FAILED=$((TESTS_FAILED + 1))
    fi
}

# Run kernel unit tests
run_unit_tests() {
    echo ""
    echo -e "${CYAN}═══════════════════════════════════════════════════════════${NC}"
    echo -e "${YELLOW}▶ Running Kernel Unit Tests${NC}"
    echo -e "${CYAN}═══════════════════════════════════════════════════════════${NC}"
    
    cd "$PROJECT_ROOT/packages/ledger-kernel"
    
    if poetry run pytest tests/unit -v --tb=short; then
        echo -e "${GREEN}✓ Unit tests passed${NC}"
        TESTS_PASSED=$((TESTS_PASSED + 1))
    else
        echo -e "${RED}✗ Unit tests failed${NC}"
        TESTS_FAILED=$((TESTS_FAILED + 1))
    fi
}

# Run security tests
run_security_tests() {
    echo ""
    echo -e "${CYAN}═══════════════════════════════════════════════════════════${NC}"
    echo -e "${YELLOW}▶ Running Security Tests${NC}"
    echo -e "${CYAN}═══════════════════════════════════════════════════════════${NC}"
    
    cd "$PROJECT_ROOT/packages/ledger-kernel"
    
    if poetry run pytest tests/security -v --tb=short; then
        echo -e "${GREEN}✓ Security tests passed${NC}"
        TESTS_PASSED=$((TESTS_PASSED + 1))
    else
        echo -e "${RED}✗ Security tests failed${NC}"
        TESTS_FAILED=$((TESTS_FAILED + 1))
    fi
}

# Run integration tests
run_integration_tests() {
    echo ""
    echo -e "${CYAN}═══════════════════════════════════════════════════════════${NC}"
    echo -e "${YELLOW}▶ Running Integration Tests${NC}"
    echo -e "${CYAN}═══════════════════════════════════════════════════════════${NC}"
    
    cd "$PROJECT_ROOT/packages/ledger-kernel"
    
    if poetry run pytest tests/integration -v --tb=short; then
        echo -e "${GREEN}✓ Integration tests passed${NC}"
        TESTS_PASSED=$((TESTS_PASSED + 1))
    else
        echo -e "${RED}✗ Integration tests failed${NC}"
        TESTS_FAILED=$((TESTS_FAILED + 1))
    fi
}

# Run tests based on type
case "$TEST_TYPE" in
    unit)
        run_unit_tests
        ;;
    schema)
        run_schema_tests
        ;;
    security)
        run_security_tests
        ;;
    integration)
        run_integration_tests
        ;;
    all)
        run_schema_tests
        run_unit_tests
        run_security_tests
        run_integration_tests
        ;;
    *)
        echo -e "${RED}Unknown test type: $TEST_TYPE${NC}"
        echo "Usage: $0 [unit|schema|security|integration|all]"
        exit 1
        ;;
esac

# Summary
echo ""
echo -e "${CYAN}═══════════════════════════════════════════════════════════${NC}"
echo -e "${BLUE}                    Test Summary${NC}"
echo -e "${CYAN}═══════════════════════════════════════════════════════════${NC}"
echo ""
echo -e "Test Suites Passed: ${GREEN}$TESTS_PASSED${NC}"
echo -e "Test Suites Failed: ${RED}$TESTS_FAILED${NC}"
echo ""

if [ $TESTS_FAILED -eq 0 ]; then
    echo -e "${GREEN}╔════════════════════════════════════════════════════════════╗${NC}"
    echo -e "${GREEN}║              All Tests Passed! ✓                           ║${NC}"
    echo -e "${GREEN}╚════════════════════════════════════════════════════════════╝${NC}"
    exit 0
else
    echo -e "${RED}╔════════════════════════════════════════════════════════════╗${NC}"
    echo -e "${RED}║              Some Tests Failed ✗                           ║${NC}"
    echo -e "${RED}╚════════════════════════════════════════════════════════════╝${NC}"
    exit 1
fi
