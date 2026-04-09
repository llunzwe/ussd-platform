"""
AI Configuration

Configuration settings for the AI module.
Loaded from YAML config file or environment variables.

Author: Eng. llunzwe
"""

import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class MCPConfig:
    """MCP server configuration."""
    enabled: bool = True
    max_contexts: int = 10000
    default_ttl_seconds: int = 3600
    audit_all_access: bool = True


@dataclass
class RAGConfig:
    """RAG system configuration."""
    enabled: bool = True
    vector_store: str = "pgvector"
    embedding_model: str = "text-embedding-3-small"
    embedding_dimension: int = 1536
    max_context_documents: int = 5
    min_similarity_score: float = 0.7
    response_max_tokens: int = 500


@dataclass
class NLUConfig:
    """NLU configuration."""
    enabled: bool = True
    intent_classifier: str = "hybrid"  # rule, ml, hybrid
    confidence_threshold: float = 0.75
    support_multilingual: bool = True


@dataclass
class FraudConfig:
    """Fraud detection configuration."""
    enabled: bool = True
    behavioral_biometrics: bool = True
    real_time_scoring: bool = True
    auto_block_threshold: int = 80
    review_threshold: int = 50


@dataclass
class AgentConfig:
    """AI agents configuration."""
    enabled: bool = True
    max_concurrent_tasks: int = 10
    task_timeout_seconds: int = 30
    auto_escalation: bool = True


@dataclass
class AIConfig:
    """Main AI configuration."""
    mcp: MCPConfig = field(default_factory=MCPConfig)
    rag: RAGConfig = field(default_factory=RAGConfig)
    nlu: NLUConfig = field(default_factory=NLUConfig)
    fraud: FraudConfig = field(default_factory=FraudConfig)
    agents: AgentConfig = field(default_factory=AgentConfig)
    
    # Global settings
    debug_mode: bool = False
    log_all_predictions: bool = True
    model_registry_path: str = "/tmp/ussd_ai_models"
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AIConfig":
        """Create from dictionary."""
        return cls(
            mcp=MCPConfig(**data.get("mcp", {})),
            rag=RAGConfig(**data.get("rag", {})),
            nlu=NLUConfig(**data.get("nlu", {})),
            fraud=FraudConfig(**data.get("fraud", {})),
            agents=AgentConfig(**data.get("agents", {})),
            debug_mode=data.get("debug_mode", False),
            log_all_predictions=data.get("log_all_predictions", True),
            model_registry_path=data.get("model_registry_path", "/tmp/ussd_ai_models"),
        )
    
    @classmethod
    def from_env(cls) -> "AIConfig":
        """Create from environment variables."""
        return cls(
            mcp=MCPConfig(
                enabled=os.getenv("AI_MCP_ENABLED", "true").lower() == "true",
            ),
            rag=RAGConfig(
                enabled=os.getenv("AI_RAG_ENABLED", "true").lower() == "true",
                embedding_model=os.getenv("AI_EMBEDDING_MODEL", "text-embedding-3-small"),
            ),
            nlu=NLUConfig(
                enabled=os.getenv("AI_NLU_ENABLED", "true").lower() == "true",
            ),
            fraud=FraudConfig(
                enabled=os.getenv("AI_FRAUD_ENABLED", "true").lower() == "true",
            ),
            agents=AgentConfig(
                enabled=os.getenv("AI_AGENTS_ENABLED", "true").lower() == "true",
            ),
            debug_mode=os.getenv("AI_DEBUG", "false").lower() == "true",
        )


# Global config instance
_config: Optional[AIConfig] = None


def get_config() -> AIConfig:
    """Get global AI configuration."""
    global _config
    if _config is None:
        _config = AIConfig.from_env()
    return _config


def set_config(config: AIConfig) -> None:
    """Set global AI configuration."""
    global _config
    _config = config
