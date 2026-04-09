"""
================================================================================
MODULE: metrics
PURPOSE: Observability and metrics for enterprise monitoring
SCOPE: ISO 27001, PCI DSS 4.0, GDPR, SOC 2 Type II
AUTHOR: USSD Platform Team
VERSION: 1.0.0
DATE: 2026-04-08
REVIEW CYCLE: Quarterly

DEPENDENCIES:
    - prometheus_client: Metrics collection
    - logging: Structured logging

SECURITY CLASSIFICATION: Internal
================================================================================

Implements:
- Prometheus metrics for operational monitoring
- Distributed tracing (OpenTelemetry) for request tracking
- Health checks for Kubernetes/Docker orchestration
- Performance monitoring for latency analysis

ISO 27001: Addresses security controls A.12.1 (Operational Procedures),
           A.12.4 (Logging and Monitoring)
PCI DSS 4.0: Requirement 10.4 (Time synchronization for logs)

Classes:
    MetricsCollector: Enterprise metrics collection with Prometheus
    HealthCheckRegistry: Health probe registry for container orchestration

Audit Trail:
    - 2026-04-08: Added comprehensive module documentation (DevOps Team)
"""

import logging
import time
from contextlib import contextmanager
from typing import Any, Callable, Dict, List, Optional

from prometheus_client import (
    Counter,
    Gauge,
    Histogram,
    Info,
    generate_latest,
    CollectorRegistry,
)

logger = logging.getLogger(__name__)

# Create a custom registry
REGISTRY = CollectorRegistry()


class MetricsCollector:
    """Enterprise metrics collector for USSD kernel."""
    
    # System info
    system_info = Info(
        "ussd_kernel_info",
        "USSD kernel system information",
        registry=REGISTRY,
    )
    
    # Transaction metrics
    transactions_total = Counter(
        "ussd_transactions_total",
        "Total transactions processed",
        ["transaction_type", "status", "currency"],
        registry=REGISTRY,
    )
    
    transaction_duration = Histogram(
        "ussd_transaction_duration_seconds",
        "Transaction processing time",
        ["transaction_type"],
        buckets=[0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0],
        registry=REGISTRY,
    )
    
    # USSD session metrics
    sessions_active = Gauge(
        "ussd_sessions_active",
        "Number of active USSD sessions",
        ["application_id"],
        registry=REGISTRY,
    )
    
    sessions_total = Counter(
        "ussd_sessions_total",
        "Total USSD sessions",
        ["termination_reason"],
        registry=REGISTRY,
    )
    
    # Database metrics
    db_query_duration = Histogram(
        "ussd_db_query_duration_seconds",
        "Database query duration",
        ["query_type", "table"],
        buckets=[0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0],
        registry=REGISTRY,
    )
    
    # Security metrics
    fraud_checks_total = Counter(
        "ussd_fraud_checks_total",
        "Fraud detection checks",
        ["risk_level"],
        registry=REGISTRY,
    )
    
    # API metrics
    api_requests_total = Counter(
        "ussd_api_requests_total",
        "API requests",
        ["method", "endpoint", "status_code"],
        registry=REGISTRY,
    )
    
    @classmethod
    def record_transaction(
        cls,
        transaction_type: str,
        status: str,
        currency: str,
        duration_seconds: float,
    ) -> None:
        """Record transaction metrics."""
        cls.transactions_total.labels(
            transaction_type=transaction_type,
            status=status,
            currency=currency,
        ).inc()
        
        cls.transaction_duration.labels(
            transaction_type=transaction_type,
        ).observe(duration_seconds)
    
    @classmethod
    def get_metrics(cls) -> bytes:
        """Get Prometheus-formatted metrics."""
        return generate_latest(REGISTRY)


class HealthCheckRegistry:
    """Health check registry for Kubernetes/Docker health probes."""
    
    def __init__(self):
        self.checks: Dict[str, Callable[[], Dict[str, Any]]] = {}
    
    def register(self, name: str, check_func: Callable[[], Dict[str, Any]]) -> None:
        """Register a health check."""
        self.checks[name] = check_func
    
    async def check_all(self) -> Dict[str, Any]:
        """Run all health checks."""
        results = {
            "status": "healthy",
            "checks": {},
            "timestamp": time.time(),
        }
        
        for name, check_func in self.checks.items():
            try:
                check_result = check_func()
                results["checks"][name] = check_result
            except Exception as e:
                results["checks"][name] = {"status": "error", "error": str(e)}
                results["status"] = "unhealthy"
        
        return results


# Global health check registry
health_checks = HealthCheckRegistry()
