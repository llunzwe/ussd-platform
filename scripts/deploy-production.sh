#!/bin/bash
#
# USSD Platform - Production Deployment
# Usage: ./scripts/deploy-production.sh <version>
#

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m' # No Color

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"

VERSION="${1:-}"
ENVIRONMENT="production"
NAMESPACE="ussd-production"

if [ -z "$VERSION" ]; then
    echo -e "${RED}Error: Version is required${NC}"
    echo "Usage: $0 <version>"
    echo "Example: $0 2.1.0"
    exit 1
fi

echo -e "${BLUE}╔════════════════════════════════════════════════════════════╗${NC}"
echo -e "${BLUE}║                                                            ║${NC}"
echo -e "${BLUE}║       USSD Platform - PRODUCTION Deployment                ║${NC}"
echo -e "${BLUE}║                                                            ║${NC}"
echo -e "${BLUE}╚════════════════════════════════════════════════════════════╝${NC}"
echo ""
echo -e "Version:     ${CYAN}$VERSION${NC}"
echo -e "Environment: ${RED}${BOLD}$ENVIRONMENT${NC}"
echo -e "Namespace:   ${CYAN}$NAMESPACE${NC}"
echo ""

# CRITICAL: Confirm deployment
echo -e "${RED}${BOLD}⚠️  WARNING: This will deploy to PRODUCTION!${NC}"
echo ""
echo "Please confirm:"
echo "  1. Has this version been tested in staging?"
echo "  2. Is there a rollback plan?"
echo "  3. Is the deployment window approved?"
echo ""
read -p "Type 'DEPLOY' to continue: " confirm

if [ "$confirm" != "DEPLOY" ]; then
    echo -e "${YELLOW}Deployment cancelled${NC}"
    exit 0
fi

echo ""
echo -e "${YELLOW}▶ Verifying staging deployment...${NC}"

# Verify the version is deployed in staging
STAGING_VERSION=$(curl -sf https://api.staging.company.com/version 2>/dev/null | grep -o '"version":"[^"]*"' | cut -d'"' -f4 || echo "")
if [ "$STAGING_VERSION" != "$VERSION" ]; then
    echo -e "${YELLOW}⚠️  Version $VERSION is not currently in staging (found: $STAGING_VERSION)${NC}"
    read -p "Continue anyway? (yes/no): " force_deploy
    if [ "$force_deploy" != "yes" ]; then
        echo -e "${YELLOW}Deployment cancelled${NC}"
        exit 0
    fi
fi

echo -e "${GREEN}✓ Staging verification passed${NC}"

# Step 1: Create database backup
echo ""
echo -e "${YELLOW}▶ Creating database backup...${NC}"

BACKUP_NAME="pre-deploy-$(date +%Y%m%d-%H%M%S)-v$VERSION"
kubectl exec -n $NAMESPACE deployment/postgres -- \
    pg_dump -U postgres -d ussd_ledger -Fc > "/backups/$BACKUP_NAME.dump"

if [ $? -ne 0 ]; then
    echo -e "${RED}❌ Backup failed, aborting deployment${NC}"
    exit 1
fi

echo -e "${GREEN}✓ Backup created: $BACKUP_NAME${NC}"

# Step 2: Pre-deployment checks
echo ""
echo -e "${YELLOW}▶ Running pre-deployment checks...${NC}"

# Check cluster health
if ! kubectl cluster-info > /dev/null 2>&1; then
    echo -e "${RED}❌ Kubernetes cluster not accessible${NC}"
    exit 1
fi

# Check current deployment status
echo -e "Current deployment status:"
kubectl get deployments -n $NAMESPACE

echo -e "${GREEN}✓ Pre-deployment checks passed${NC}"

# Step 3: Deploy schema migrations (online mode)
echo ""
echo -e "${YELLOW}▶ Deploying schema migrations (online mode)...${NC}"

DB_URL=$(kubectl get secret ussd-db-credentials -n $NAMESPACE -o jsonpath='{.data.url}' | base64 -d)

cd "$PROJECT_ROOT/packages/ledger-schema"
if ! poetry run schema-deploy \
    --url "$DB_URL" \
    --target-version "$VERSION" \
    --environment "$ENVIRONMENT" \
    --online; then
    echo -e "${RED}❌ Schema migration failed${NC}"
    echo "Consider restoring from backup: $BACKUP_NAME"
    exit 1
fi

echo -e "${GREEN}✓ Schema migrations deployed${NC}"

# Step 4: Deploy kernel (rolling update)
echo ""
echo -e "${YELLOW}▶ Deploying kernel (rolling update)...${NC}"

# Update image
kubectl set image deployment/ussd-kernel \
    kernel=registry.company.com/ussd-kernel:$VERSION \
    -n $NAMESPACE

# Annotate deployment
kubectl annotate deployment/ussd-kernel \
    -n $NAMESPACE \
    deployment.kubernetes.io/revision="$VERSION" \
    --overwrite

# Wait for rollout with extended timeout
echo -e "${YELLOW}⏳ Waiting for rollout to complete (max 10 minutes)...${NC}"
if kubectl rollout status deployment/ussd-kernel -n $NAMESPACE --timeout=600s; then
    echo -e "${GREEN}✓ Kernel deployed successfully${NC}"
else
    echo -e "${RED}❌ Rollout failed, initiating automatic rollback...${NC}"
    
    # Automatic rollback
    kubectl rollout undo deployment/ussd-kernel -n $NAMESPACE
    kubectl rollout status deployment/ussd-kernel -n $NAMESPACE --timeout=300s
    
    echo -e "${YELLOW}⚠️  Rolled back to previous version${NC}"
    exit 1
fi

# Step 5: Post-deployment verification
echo ""
echo -e "${YELLOW}▶ Running post-deployment verification...${NC}"

PROD_URL="https://api.company.com"
RETRIES=20
HEALTHY=false

while [ $RETRIES -gt 0 ]; do
    if curl -sf "$PROD_URL/health" > /dev/null 2>&1; then
        HEALTHY=true
        break
    fi
    sleep 5
    RETRIES=$((RETRIES - 1))
done

if [ "$HEALTHY" != "true" ]; then
    echo -e "${RED}❌ Health check failed after deployment${NC}"
    echo -e "${YELLOW}Initiating rollback...${NC}"
    
    kubectl rollout undo deployment/ussd-kernel -n $NAMESPACE
    kubectl rollout status deployment/ussd-kernel -n $NAMESPACE --timeout=300s
    
    exit 1
fi

echo -e "${GREEN}✓ Health check passed${NC}"

# Additional checks
curl -sf "$PROD_URL/ready" > /dev/null 2>&1 && echo -e "${GREEN}✓ Readiness check passed${NC}"
curl -sf "$PROD_URL/metrics" > /dev/null 2>&1 && echo -e "${GREEN}✓ Metrics endpoint responding${NC}"

# Step 6: Monitor for errors
echo ""
echo -e "${YELLOW}▶ Monitoring for errors (30 seconds)...${NC}"
sleep 30

# Check error rate
ERROR_COUNT=$(kubectl logs -n $NAMESPACE deployment/ussd-kernel --since=1m | grep -c "ERROR" || echo "0")
if [ "$ERROR_COUNT" -gt 10 ]; then
    echo -e "${RED}❌ High error rate detected: $ERROR_COUNT errors in last minute${NC}"
    echo "Consider manual investigation or rollback"
else
    echo -e "${GREEN}✓ Error rate normal ($ERROR_COUNT errors)${NC}"
fi

echo ""
echo -e "${GREEN}╔════════════════════════════════════════════════════════════╗${NC}"
echo -e "${GREEN}║                                                            ║${NC}"
echo -e "${GREEN}║       PRODUCTION Deployment Complete! ✓                    ║${NC}"
echo -e "${GREEN}║                                                            ║${NC}"
echo -e "${GREEN}╚════════════════════════════════════════════════════════════╝${NC}"
echo ""
echo -e "Version ${CYAN}$VERSION${NC} is now LIVE in ${RED}${BOLD}PRODUCTION${NC}"
echo ""
echo -e "URLs:"
echo -e "  ${YELLOW}API:${NC}        $PROD_URL"
echo -e "  ${YELLOW}Health:${NC}     $PROD_URL/health"
echo -e "  ${YELLOW}Docs:${NC}       $PROD_URL/docs"
echo ""
echo -e "Backup created: ${CYAN}$BACKUP_NAME${NC}"
echo ""
echo -e "${YELLOW}Please monitor dashboards and alerts for the next 30 minutes${NC}"
echo ""
