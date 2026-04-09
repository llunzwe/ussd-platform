"""USSD Ledger Kernel Package.

FastAPI-based kernel engine for building USSD-based business applications
with immutable ledger support.

This package provides:
    - USSD Application Framework with menu-driven navigation
    - Domain-driven architecture (DDD)
    - RESTful API endpoints
    - Session management and state machines
    - Security layer (JWT, RBAC, encryption)
    - Event handling and caching

Example:
    >>> from ussd_ledger import create_app
    >>> app = create_app()
    >>> # Use with uvicorn
    >>> # uvicorn ussd_ledger.main:app

Version: 2.0.0
"""

import os
from pathlib import Path
from typing import Optional, Dict, Any

__version__ = "2.0.0"
__author__ = "Platform Team"
__license__ = "Proprietary"


def get_package_root() -> Path:
    """Return the package root directory."""
    return Path(__file__).parent


# Import key components for convenient access
try:
    from ussd_ledger.main import create_app, app
    from ussd_ledger.config import get_settings, Settings
    
    __all__ = [
        "create_app",
        "app",
        "get_settings",
        "Settings",
        "get_package_root",
        "check_health",
    ]
except ImportError:
    # Package not fully installed yet
    __all__ = ["get_package_root", "check_health"]


def check_health() -> Dict[str, Any]:
    """Perform a basic health check of the package.
    
    Returns:
        Dictionary with health status information.
    """
    result = {
        "status": "healthy",
        "version": __version__,
        "checks": {},
    }
    
    # Check if main module can be imported
    try:
        from ussd_ledger.main import create_app
        result["checks"]["main_module"] = "ok"
    except ImportError as e:
        result["checks"]["main_module"] = f"error: {e}"
        result["status"] = "unhealthy"
    
    # Check if config can be loaded
    try:
        from ussd_ledger.config import get_settings
        settings = get_settings()
        result["checks"]["config"] = "ok"
    except ImportError as e:
        result["checks"]["config"] = f"error: {e}"
        result["status"] = "unhealthy"
    except Exception as e:
        result["checks"]["config"] = f"warning: {e}"
    
    return result
