"""
MAIN APPLICATION: USSD Kernel Engine
PURPOSE: Enterprise-grade USSD middleware platform with AI enhancements
VERSION: 2.0.0
DATE: 2026-04-09

FEATURES:
- Multi-tenant USSD application hosting
- AI-powered natural language understanding
- State machine orchestration engine
- Multi-channel support (USSD, Voice, WhatsApp, SMS)
- Predictive analytics and personalization
- Enterprise security and compliance
"""

import logging
from contextlib import asynccontextmanager
from typing import AsyncGenerator

from redis.asyncio import from_url as redis_from_url
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from ussd_ledger.config import get_settings
from ussd_ledger.interfaces.api.dependencies import Container, set_container

# Import all route modules (non-financial)
from ussd_ledger.interfaces.api.routes import (
    ai,
    applications,
    audit,
    auth,
    compliance,
    feature_flags,
    gdpr,
    health,
    messaging,
    pin,
    routing,
    sessions_debug,
    sox,
    ussd,
    webhooks,
)

# Import enterprise-grade components (non-financial)
from ussd_ledger.domain.state_machine.engine import StateMachineEngine
from ussd_ledger.ai.middleware.nlu_engine import NLUEngine
from ussd_ledger.ai.middleware.predictive_engine import PredictiveEngine
from ussd_ledger.infrastructure.channels.orchestrator import ChannelOrchestrator

# Global container and enterprise components
container = Container()
state_machine_engine: StateMachineEngine = None
nlu_engine: NLUEngine = None
predictive_engine: PredictiveEngine = None
channel_orchestrator: ChannelOrchestrator = None


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator:
    """
    Application lifespan manager for startup and shutdown.
    
    Initializes all enterprise-grade components:
    - Database connection pool
    - Redis cache and session store
    - State machine engine for USSD flows
    - AI/ML middleware (NLU, predictive analytics)
    - Multi-channel orchestrator
    """
    global state_machine_engine, nlu_engine, predictive_engine, channel_orchestrator
    
    settings = get_settings()
    logger = logging.getLogger(__name__)
    
    logger.info("=" * 60)
    logger.info("USSD Kernel Engine - Starting Up")
    logger.info("=" * 60)
    
    # Initialize Database Pool
    try:
        import asyncpg
        container.db_pool = await asyncpg.create_pool(
            str(settings.database.url),
            min_size=settings.database.pool_size // 2,
            max_size=settings.database.pool_size,
            command_timeout=60,
            server_settings={
                'jit': 'off',
                'application_name': 'ussd_kernel'
            }
        )
        logger.info("✅ Database connected")
        
        # Validate schema version (fail fast on mismatch)
        try:
            from ussd_ledger.infrastructure.database.schema_validator import (
                validate_schema_or_fail, SchemaVersionError
            )
            await validate_schema_or_fail(container.db_pool)
        except SchemaVersionError as e:
            logger.error(f"❌ Schema validation failed: {e}")
            logger.error("Database schema is incompatible with application version.")
            logger.error("Run migrations: docker-compose --profile migrate up migrate")
            await container.db_pool.close()
            container.db_pool = None
            raise RuntimeError(f"Schema version mismatch: {e}") from e
        except ImportError as e:
            logger.warning(f"⚠️  Schema validator not available: {e}")
        except Exception as e:
            logger.warning(f"⚠️  Schema validation skipped: {e}")
        
    except Exception as e:
        logger.warning(f"⚠️  Database not available: {e}")
        container.db_pool = None
    
    # Initialize Redis
    try:
        container.redis = await redis_from_url(
            str(settings.redis.url),
            max_connections=settings.redis.pool_size,
            decode_responses=True,
        )
        logger.info("✅ Redis connected")
    except Exception as e:
        logger.warning(f"⚠️  Redis not available: {e}")
        container.redis = None
    
    # Initialize Enterprise Components (if Redis available)
    if container.redis:
        try:
            # State Machine Engine
            state_machine_engine = StateMachineEngine(
                redis_client=container.redis,
                metrics_collector=None,
                ai_middleware=None
            )
            logger.info("✅ State Machine Engine initialized")
            
            # NLU Engine
            nlu_engine = NLUEngine(
                redis_client=container.redis,
                ml_service_url=settings.ml_service_url if hasattr(settings, 'ml_service_url') else None,
                ml_api_key=settings.ml_api_key if hasattr(settings, 'ml_api_key') else None,
                use_ml_fallback=True,
                confidence_threshold=0.7
            )
            logger.info("✅ NLU Engine initialized")
            
            # Connect NLU to State Machine
            state_machine_engine.ai = nlu_engine
            
            # Predictive Engine
            predictive_engine = PredictiveEngine(
                redis_client=container.redis
            )
            logger.info("✅ Predictive Engine initialized")
            
            # Channel Orchestrator
            channel_config = {
                "ussd": {
                    "at_api_key": settings.africastalking_api_key if hasattr(settings, 'africastalking_api_key') else "",
                    "at_username": settings.africastalking_username if hasattr(settings, 'africastalking_username') else "",
                },
                "sms": {
                    "at_api_key": settings.africastalking_api_key if hasattr(settings, 'africastalking_api_key') else "",
                    "at_username": settings.africastalking_username if hasattr(settings, 'africastalking_username') else "",
                }
            }
            channel_orchestrator = ChannelOrchestrator(
                redis_client=container.redis,
                config=channel_config
            )
            logger.info("✅ Channel Orchestrator initialized")
            
        except Exception as e:
            logger.error(f"⚠️  Enterprise component initialization failed: {e}")
    
    # Initialize base services
    if container.db_pool:
        try:
            await container.initialize()
            logger.info("✅ Base services initialized")
        except Exception as e:
            logger.warning(f"⚠️  Service initialization failed: {e}")
    
    # Set as global container for dependency injection
    set_container(container)
    logger.info("✅ Global container set")
    
    logger.info("=" * 60)
    logger.info("USSD Kernel Engine - Ready")
    logger.info("=" * 60)
    
    yield
    
    # Shutdown
    logger.info("Shutting down USSD Kernel Engine...")
    
    if container.db_pool:
        await container.db_pool.close()
        logger.info("Database connection closed")
    
    if container.redis:
        await container.redis.close()
        logger.info("Redis connection closed")


def create_app() -> FastAPI:
    """
    Create FastAPI application with enterprise-grade USSD capabilities.
    
    Returns:
        FastAPI: Configured application instance
    """
    settings = get_settings()
    
    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description="""
        Enterprise-grade USSD Kernel Engine with AI enhancements.
        
        ## Features
        - Multi-tenant USSD application hosting
        - AI-powered natural language understanding
        - State machine orchestration engine
        - Multi-channel support (USSD, Voice, WhatsApp, SMS)
        - Predictive analytics and personalization
        
        ## Authentication
        All API endpoints require JWT authentication via Bearer token.
        """,
        lifespan=lifespan,
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url="/openapi.json",
    )
    
    # CORS middleware
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=settings.cors_allow_credentials,
        allow_methods=settings.cors_allow_methods,
        allow_headers=settings.cors_allow_headers,
    )
    
    # ==========================================================================
    # V1 API - All endpoints under /v1/ prefix for initial version
    # ==========================================================================
    
    # Health check (no version prefix)
    app.include_router(health.router)
    
    # Authentication
    app.include_router(auth.router, prefix="/v1/auth")
    
    # USSD Sessions
    app.include_router(ussd.router, prefix="/v1/sessions")
    
    # Webhooks
    app.include_router(webhooks.router, prefix="/v1/webhook")
    
    # Application & Routing Management
    app.include_router(applications.router, prefix="/v1/applications")
    app.include_router(routing.router, prefix="/v1/routing")
    
    # Session Debug & Support Tools
    app.include_router(sessions_debug.router, prefix="/v1")
    
    # Multi-channel Messaging (SMS, WhatsApp)
    app.include_router(messaging.router)
    
    # AI/ML
    app.include_router(ai.router, prefix="/v1/ai")
    
    # Audit & Compliance
    app.include_router(audit.router, prefix="/v1/audit")
    app.include_router(compliance.router, prefix="/v1/compliance")
    
    # Feature flags
    app.include_router(feature_flags.router, prefix="/v1/feature-flags")
    
    # PIN Management
    app.include_router(pin.router, prefix="/v1/pin")
    
    # Compliance (GDPR, SOX)
    app.include_router(gdpr.router, prefix="/v1/gdpr")
    app.include_router(sox.router, prefix="/v1/sox")
    
    # ==========================================================================
    # ENTERPRISE API ENDPOINTS (New in v2.0)
    # ==========================================================================
    
    # State Machine & Flow Management
    @app.post("/v1/flows/register", tags=["flows"])
    async def register_flow(flow_def: dict):
        """Register a new USSD flow definition."""
        from ussd_ledger.domain.state_machine.engine import FlowDefinition
        try:
            flow = FlowDefinition.model_validate(flow_def)
            if state_machine_engine:
                state_machine_engine.register_flow(flow)
                return {"status": "success", "flow_id": flow.flow_id, "version": flow.version}
            return JSONResponse(
                status_code=503,
                content={"error": "State machine engine not available"}
            )
        except Exception as e:
            return JSONResponse(
                status_code=400,
                content={"error": str(e)}
            )
    
    @app.get("/v1/flows/{flow_id}", tags=["flows"])
    async def get_flow(flow_id: str, version: str = None):
        """Retrieve a flow definition."""
        if state_machine_engine:
            flow = state_machine_engine.get_flow(flow_id, version)
            if flow:
                return flow.model_dump()
            return JSONResponse(status_code=404, content={"error": "Flow not found"})
        return JSONResponse(status_code=503, content={"error": "State machine engine not available"})
    
    # AI/NLU Endpoints
    @app.post("/v1/ai/nlu/parse", tags=["ai-nlu"])
    async def parse_intent(request: dict):
        """Parse natural language intent from user input."""
        if nlu_engine:
            result = await nlu_engine.parse_intent(
                text=request.get("text", ""),
                context=request.get("context", {}),
                language=request.get("language")
            )
            return {
                "intent": result.intent,
                "confidence": result.confidence,
                "entities": [
                    {
                        "type": e.entity_type.value,
                        "value": e.value,
                        "confidence": e.confidence
                    }
                    for e in result.entities
                ],
                "suggested_response": result.suggested_response,
                "processing_time_ms": result.processing_time_ms
            }
        return JSONResponse(status_code=503, content={"error": "NLU engine not available"})
    
    @app.post("/v1/ai/predict/menu", tags=["ai-predictive"])
    async def predict_menu_order(request: dict):
        """Get AI-optimized menu ordering for a user."""
        if predictive_engine:
            optimized = await predictive_engine.optimize_menu(
                user_id=request.get("user_id"),
                menu_options=request.get("menu_options", []),
                context=request.get("context", {})
            )
            return {"optimized_menu": optimized}
        return JSONResponse(status_code=503, content={"error": "Predictive engine not available"})
    
    @app.post("/v1/ai/predict/next-action", tags=["ai-predictive"])
    async def predict_next_action(request: dict):
        """Predict user's next likely action."""
        if predictive_engine:
            prediction = await predictive_engine.predict_next_action(
                user_id=request.get("user_id"),
                current_state=request.get("current_state"),
                context=request.get("context", {})
            )
            return prediction
        return JSONResponse(status_code=503, content={"error": "Predictive engine not available"})
    
    # State Machine Execution
    @app.post("/v1/state-machine/process", tags=["state-machine"])
    async def process_state_input(request: dict):
        """Process user input through state machine."""
        if state_machine_engine:
            result = await state_machine_engine.process_input(
                session_id=request.get("session_id"),
                user_input=request.get("user_input"),
                context=request.get("context", {}),
                flow_id=request.get("flow_id"),
                ai_context=request.get("ai_context")
            )
            return result
        return JSONResponse(status_code=503, content={"error": "State machine engine not available"})
    
    # Multi-Channel Operations
    @app.post("/v1/channels/send", tags=["channels"])
    async def send_multi_channel(request: dict):
        """Send message with automatic channel fallback."""
        from ussd_ledger.infrastructure.channels.orchestrator import ChannelMessage, ChannelType
        
        if channel_orchestrator:
            message = ChannelMessage(
                message_id=request.get("message_id", ""),
                session_id=request.get("session_id", ""),
                user_id=request.get("user_id"),
                phone_number=request.get("phone_number"),
                content=request.get("content"),
                channel=ChannelType[request.get("channel", "USSD")]
            )
            
            preferred = ChannelType[request.get("preferred_channel", "USSD")] if request.get("preferred_channel") else None
            fallbacks = [ChannelType[c] for c in request.get("fallback_channels", [])] if request.get("fallback_channels") else None
            
            result = await channel_orchestrator.send_with_fallback(
                message=message,
                preferred_channel=preferred,
                fallback_channels=fallbacks
            )
            return {
                "success": result.success,
                "channel": result.channel.value,
                "message_id": result.message_id,
                "error": result.error_message
            }
        return JSONResponse(status_code=503, content={"error": "Channel orchestrator not available"})
    
    # System Status
    @app.get("/v1/system/status", tags=["system"])
    async def system_status():
        """Get system component status."""
        return {
            "components": {
                "database": "connected" if container.db_pool else "disconnected",
                "redis": "connected" if container.redis else "disconnected",
                "state_machine": "initialized" if state_machine_engine else "unavailable",
                "nlu_engine": "initialized" if nlu_engine else "unavailable",
                "predictive_engine": "initialized" if predictive_engine else "unavailable",
                "channel_orchestrator": "initialized" if channel_orchestrator else "unavailable",
            },
            "version": settings.app_version,
            "environment": "production" if not settings.debug else "development"
        }
    
    return app


app = create_app()


if __name__ == "__main__":
    import uvicorn
    
    settings = get_settings()
    uvicorn.run(
        app,
        host=settings.api_host,
        port=settings.api_port,
        reload=settings.debug,
        workers=settings.api_workers if not settings.debug else 1,
    )
