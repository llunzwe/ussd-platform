#!/usr/bin/env python3
"""
USSD Platform Startup Script
Starts the USSD platform with Africa's Talking and Groq AI integration
"""

import os
import sys
import subprocess
import asyncio
import logging
from pathlib import Path

# Add ledger-kernel to path
sys.path.insert(0, str(Path(__file__).parent.parent / "packages" / "ledger-kernel" / "src"))

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


def check_services():
    """Check if required services are running."""
    logger.info("Checking services...")
    
    # Check PostgreSQL
    try:
        import asyncpg
        logger.info("✅ PostgreSQL driver available")
    except ImportError:
        logger.warning("⚠️  asyncpg not installed")
    
    # Check Redis
    try:
        import redis.asyncio
        logger.info("✅ Redis driver available")
    except ImportError:
        logger.warning("⚠️  redis not installed")
    
    # Check FastAPI
    try:
        import fastapi
        logger.info("✅ FastAPI available")
    except ImportError:
        logger.error("❌ FastAPI not installed")
        sys.exit(1)


def setup_environment():
    """Set up environment variables."""
    logger.info("Setting up environment...")
    
    env_file = Path(__file__).parent.parent / ".env"
    if env_file.exists():
        logger.info(f"Loading environment from {env_file}")
        # Load .env file
        with open(env_file) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith('#') and '=' in line:
                    key, value = line.split('=', 1)
                    os.environ[key] = value
        logger.info("✅ Environment loaded")
    else:
        logger.warning("⚠️  No .env file found")


def print_config():
    """Print configuration summary."""
    logger.info("=" * 60)
    logger.info("USSD Platform Configuration")
    logger.info("=" * 60)
    
    at_username = os.getenv("AT_USERNAME", "sandbox")
    at_env = os.getenv("AT_ENVIRONMENT", "sandbox")
    shortcode = os.getenv("AT_DEFAULT_SHORTCODE", "N/A")
    
    logger.info(f"Africa's Talking:")
    logger.info(f"  Username: {at_username}")
    logger.info(f"  Environment: {at_env}")
    logger.info(f"  Shortcode: {shortcode}")
    
    groq_key = os.getenv("GROQ_API_KEY", "")
    if groq_key:
        logger.info(f"Groq AI: ✅ Configured (key: {groq_key[:10]}...)")
    else:
        logger.info(f"Groq AI: ❌ Not configured")
    
    api_port = os.getenv("API_PORT", "8000")
    logger.info(f"API Port: {api_port}")
    
    logger.info("=" * 60)


def start_server():
    """Start the FastAPI server."""
    logger.info("Starting USSD Platform Server...")
    
    os.chdir(Path(__file__).parent.parent / "packages" / "ledger-kernel")
    
    cmd = [
        sys.executable, "-m", "uvicorn",
        "src.ussd_ledger.main:app",
        "--host", "0.0.0.0",
        "--port", os.getenv("API_PORT", "8000"),
        "--reload",
        "--log-level", "info"
    ]
    
    logger.info(f"Running: {' '.join(cmd)}")
    subprocess.run(cmd)


if __name__ == "__main__":
    check_services()
    setup_environment()
    print_config()
    start_server()
