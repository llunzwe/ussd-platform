#!/bin/bash
#
# USSD Platform - Staging Deployment
# Usage: ./scripts/deploy-staging.sh <version>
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

VERSION="${1:-}"
ENVIRONMENT="staging"
NAMESPACE="ussd-staging"

if [ -z "$VERSION" ]; then
    echo -e "${RED}Error: Version is required${NC}"
    echo "Usage: $0 <version>"
    echo "Example: $0 2.1.0"
    exit 1
fi

echo -e "${BLUE}╔════════════════════════════════════════════════════════════╗${NC}"
echo -e "${BLUE}║         USSD Platform - Staging Deployment                 ║${NC}"
echo -e "${BLUE}╚════════════════════════════════════════════════════════════╝${NC}"
echo ""
echo -e "Version:    ${CYAN}$VERSION${NC}"
echo -e "Environment: ${CYAN}$ENVIRONMENT${NC}"
echo -e "Namespace:  ${CYAN}$NAMESPACE${NC}"
echo ""

# Verify we're on a valid git state
if [ -n "$(git status --porcelain)" ]; then
    echo -e "${RED}Error: Working directory is not clean${NC}"
    echo "Please commit or stash your changes before deploying"
    exit 1
fi

# Verify the version tag exists
if ! git rev-parse "v$VERSION" >/dev/null 2>&1; then
    echo -e "${RED}Error: Version tag v$VERSION does not exist${NC}"
    echo "Please create the tag first: git tag -a v$VERSION -m 'Release $VERSION'"
    exit 1
fi

echo -e "${YELLOW}▶ Checking prerequisites...${NC}"

# Check kubectl
if ! command -v kubectl &> /dev/null; then
    echo -e "${RED}❌ kubectl is required${NC}"
    exit 1
fi

# Check Docker
if ! command -v docker &> /dev/null; then
    echo -e "${RED}❌ Docker is required${NC}"
    exit 1
fi

echo -e "${GREEN}✓ Prerequisites met${NC}"

# Step 1: Run CI checks locally
echo ""
echo -e "${YELLOW}▶ Running local CI checks...${NC}"
"$SCRIPT_DIR/run-tests.sh" all
if [ $? -ne 0 ]; then
    echo -e "${RED}❌ Tests failed, aborting deployment${NC}"
    exit 1
fi

# Step 2: Build Docker image
echo ""
echo -e "${YELLOW}▶ Building Docker image...${NC}"
cd "$PROJECT_ROOT/packages/ledger-kernel"

docker build \
    -t ussd-kernel:$VERSION \
    -f ../../docker/Dockerfile.kernel \
    --target production \
    .

docker tag ussd-kernel:$VERSION registry.company.com/ussd-kernel:$VERSION
docker tag ussd-kernel:$VERSION registry.company.com/ussd-kernel:$ENVIRONMENT-latest

echo -e "${GREEN}✓ Docker image built${NC}"

# Step 3: Push Docker image
echo ""
echo -e "${YELLOW}▶ Pushing Docker image...${NC}"
docker push registry.company.com/ussd-kernel:$VERSION
docker push registry.company.com/ussd-kernel:$ENVIRONMENT-latest

echo -e "${GREEN}✓ Docker image pushed${NC}"

# Step 4: Deploy schema migrations
echo ""
echo -e "${YELLOW}▶ Deploying schema migrations...${NC}"

# Get database URL from Kubernetes secret
DB_URL=$(kubectl get secret ussd-db-credentials -n $NAMESPACE -o jsonpath='{.data.url}' | base64 -d)

cd "$PROJECT_ROOT/packages/ledger-schema"
poetry run schema-deploy \
    --url "$DB_URL" \
    --target-version "$VERSION" \
    --environment "$ENVIRONMENT"

if [ $? -ne 0 ]; then
    echo -e "${RED}❌ Schema deployment failed${NC}"
    exit 1
fi

echo -e "${GREEN}✓ Schema migrations deployed${NC}"

# Step 5: Deploy kernel
echo ""
echo -e "${YELLOW}▶ Deploying kernel to Kubernetes...${NC}"

# Update deployment image
kubectl set image deployment/ussd-kernel \
    kernel=registry.company.com/ussd-kernel:$VERSION \
    -n $NAMESPACE

# Wait for rollout
echo -e "${YELLOW}⏳ Waiting for rollout to complete...${NC}"
if kubectl rollout status deployment/ussd-kernel -n $NAMESPACE --timeout=300s; then
    echo -e "${GREEN}✓ Kernel deployed successfully${NC}"
else
    echo -e "${RED}❌ Rollout failed${NC}"
    echo "Rolling back..."
    kubectl rollout undo deployment/ussd-kernel -n $NAMESPACE
    exit 1
fi

# Step 6: Run smoke tests
echo ""
echo -e "${YELLOW}▶ Running smoke tests...${NC}"

STAGING_URL="https://api.staging.company.com"
RETRIES=10
while [ $RETRIES -gt 0 ]; do
    if curl -sf "$STAGING_URL/health" > /dev/null 2>&1; then
        echo -e "${GREEN}✓ Health check passed${NC}"
        break
    fi
    sleep 3
    RETRIES=$((RETRIES - 1))
done

if [ $RETRIES -eq 0 ]; then
    echo -e "${RED}❌ Health check failed${NC}"
    exit 1
fi

# Run additional smoke tests
curl -sf "$STAGING_URL/ready" > /dev/null 2>&1 && echo -e "${GREEN}✓ Readiness check passed${NC}"

echo ""
echo -e "${GREEN}╔════════════════════════════════════════════════════════════╗${NC}"
echo -e "${GREEN}║              Staging Deployment Complete! ✓                ║${NC}"
echo -e "${GREEN}╚════════════════════════════════════════════════════════════╝${NC}"
echo ""
echo -e "Version ${CYAN}$VERSION${NC} is now deployed to ${CYAN}$ENVIRONMENT${NC}"
echo ""
echo -e "URLs:"
echo -e "  ${YELLOW}API:${NC}        $STAGING_URL"
echo -e "  ${YELLOW}Health:${NC}     $STAGING_URL/health"
echo -e "  ${YELLOW}Docs:${NC}       $STAGING_URL/docs"
echo ""
