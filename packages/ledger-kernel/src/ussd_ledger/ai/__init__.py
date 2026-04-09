"""
AI Module for USSD Kernel Engine

This module provides comprehensive AI capabilities for the USSD Kernel Engine,
including MCP servers, RAG systems, AI agents, fraud detection, predictive analytics,
and personalization engines.

Enterprise-grade features:
- Secure data access via MCP protocol
- Retrieval Augmented Generation (RAG) for intelligent responses
- AI agents for autonomous operations
- ML-powered fraud detection and risk scoring
- Predictive analytics and personalization
- Full audit logging and explainability

Author: Eng. llunzwe
Version: 1.0.0
"""

__version__ = "1.0.0"
__author__ = "Eng. llunzwe"

# Core AI Components
from .core.base_model import BaseAIModel, ModelVersion
from .core.model_registry import ModelRegistry
from .core.feature_store import FeatureStore
from .core.inference_engine import InferenceEngine
from .core.pipeline_manager import PipelineManager

# NLU Components
from .nlu.intent_classifier import IntentClassifier, IntentClassificationResult
from .nlu.entity_extractor import EntityExtractor, ExtractedEntity
from .nlu.menu_router import MenuRouter

# MCP Components
from .mcp.protocol.context_manager import MCPContext, MCPContextManager
from .mcp.protocol.permission_handler import PermissionHandler, PermissionLevel
from .mcp.client.mcp_client import MCPClient

# RAG Components
from .rag.embedders.query_embedder import QueryEmbedder
from .rag.embedders.document_embedder import DocumentEmbedder
from .rag.retrievers.transaction_retriever import TransactionRetriever
from .rag.retrievers.policy_retriever import PolicyRetriever
from .rag.retrievers.support_retriever import SupportRetriever
from .rag.generators.response_generator import ResponseGenerator
from .rag.orchestrator.rag_pipeline import RAGPipeline, RAGResult

# ML - Fraud
from .ml.fraud.behavioral_biometrics import BehavioralAnalyzer
from .ml.fraud.anomaly_detector import AnomalyDetector
from .ml.fraud.risk_scorer import RiskScorer, RiskScore

# ML - Predictive
from .ml.predictive.balance_predictor import BalancePredictor
from .ml.predictive.churn_predictor import ChurnPredictor

# ML - Personalization
from .ml.personalization.menu_personalizer import MenuPersonalizer
from .ml.personalization.recommendation_engine import RecommendationEngine



# Agent Components
from .agents.core.agent_runtime import AgentRuntime
from .agents.core.memory_system import MemorySystem
from .agents.core.planning_module import PlanningModule
from .agents.core.tool_registry import ToolRegistry

# AI Agents
from .agents.agents.customer_support_agent import CustomerSupportAgent
from .agents.agents.fraud_investigation_agent import FraudInvestigationAgent
from .agents.agents.reconciliation_agent import ReconciliationAgent
from .agents.agents.transaction_monitor_agent import TransactionMonitorAgent

# Interface Layer
from .interface.conversational_service import ConversationalService
from .interface.prediction_service import PredictionService



__all__ = [
    # Core
    "BaseAIModel",
    "ModelVersion",
    "ModelRegistry",
    "FeatureStore",
    "InferenceEngine",
    "PipelineManager",
    # NLU
    "IntentClassifier",
    "IntentClassificationResult",
    "EntityExtractor",
    "ExtractedEntity",
    "MenuRouter",
    # MCP
    "MCPContext",
    "MCPContextManager",
    "PermissionHandler",
    "PermissionLevel",
    "MCPClient",
    # RAG
    "QueryEmbedder",
    "DocumentEmbedder",
    "TransactionRetriever",
    "PolicyRetriever",
    "SupportRetriever",
    "ResponseGenerator",
    "RAGPipeline",
    "RAGResult",
    # ML - Fraud
    "BehavioralAnalyzer",
    "AnomalyDetector",
    "RiskScorer",
    "RiskScore",
    # ML - Predictive
    "BalancePredictor",
    "ChurnPredictor",
    # ML - Personalization
    "MenuPersonalizer",
    "RecommendationEngine",

    # Agents
    "AgentRuntime",
    "MemorySystem",
    "PlanningModule",
    "ToolRegistry",
    "CustomerSupportAgent",
    "FraudInvestigationAgent",
    "ReconciliationAgent",
    "TransactionMonitorAgent",
    # Interface
    "ConversationalService",
    "PredictionService",
    "RecommendationService",
    "AgentService",
]
