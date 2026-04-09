"""
Infrastructure Configuration

Settings for AI infrastructure including:
- LLM provider configuration
- Event publisher settings
- Redis cache configuration
- Monitoring and observability

Author: Eng. llunzwe
"""

import os
from dataclasses import dataclass
from typing import Optional


@dataclass
class LLMSettings:
    """LLM provider settings."""
    provider: str = "groq"  # groq, openai, anthropic
    api_key: str = ""
    model: str = "llama-3.3-70b-versatile"
    fallback_model: str = "mixtral-8x7b-32768"
    max_tokens: int = 2048
    temperature: float = 0.7
    timeout: float = 30.0
    max_retries: int = 3
    
    @classmethod
    def from_env(cls) -> "LLMSettings":
        """Load settings from environment variables."""
        return cls(
            provider=os.getenv("LLM_PROVIDER", "groq"),
            api_key=os.getenv("GROQ_API_KEY", ""),
            model=os.getenv("LLM_MODEL", "llama-3.3-70b-versatile"),
            fallback_model=os.getenv("LLM_FALLBACK_MODEL", "mixtral-8x7b-32768"),
            max_tokens=int(os.getenv("LLM_MAX_TOKENS", "2048")),
            temperature=float(os.getenv("LLM_TEMPERATURE", "0.7")),
            timeout=float(os.getenv("LLM_TIMEOUT", "30.0")),
            max_retries=int(os.getenv("LLM_MAX_RETRIES", "3")),
        )


@dataclass
class EmbeddingSettings:
    """Embedding provider settings."""
    provider: str = "openai"  # openai, local
    api_key: str = ""
    model: str = "text-embedding-3-small"
    dimension: int = 1536
    local_model_name: str = "all-MiniLM-L6-v2"
    cache_ttl: int = 3600  # Cache embeddings for 1 hour
    
    @classmethod
    def from_env(cls) -> "EmbeddingSettings":
        """Load settings from environment variables."""
        return cls(
            provider=os.getenv("EMBEDDING_PROVIDER", "openai"),
            api_key=os.getenv("OPENAI_API_KEY", ""),
            model=os.getenv("EMBEDDING_MODEL", "text-embedding-3-small"),
            dimension=int(os.getenv("EMBEDDING_DIMENSION", "1536")),
            local_model_name=os.getenv("EMBEDDING_LOCAL_MODEL", "all-MiniLM-L6-v2"),
            cache_ttl=int(os.getenv("EMBEDDING_CACHE_TTL", "3600")),
        )


@dataclass
class EventPublisherSettings:
    """Event publisher settings."""
    backend: str = "memory"  # kafka, rabbitmq, memory
    kafka_bootstrap_servers: str = "localhost:9092"
    rabbitmq_url: str = "amqp://guest:guest@localhost:5672/"
    max_retries: int = 3
    retry_delay: float = 1.0
    
    @classmethod
    def from_env(cls) -> "EventPublisherSettings":
        """Load settings from environment variables."""
        return cls(
            backend=os.getenv("EVENT_PUBLISHER_BACKEND", "memory"),
            kafka_bootstrap_servers=os.getenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092"),
            rabbitmq_url=os.getenv("RABBITMQ_URL", "amqp://guest:guest@localhost:5672/"),
            max_retries=int(os.getenv("EVENT_PUBLISHER_MAX_RETRIES", "3")),
            retry_delay=float(os.getenv("EVENT_PUBLISHER_RETRY_DELAY", "1.0")),
        )


@dataclass
class RedisSettings:
    """Redis cache settings."""
    host: str = "localhost"
    port: int = 6379
    db: int = 0
    password: Optional[str] = None
    ssl: bool = False
    socket_timeout: float = 5.0
    socket_connect_timeout: float = 5.0
    max_connections: int = 50
    
    @classmethod
    def from_env(cls) -> "RedisSettings":
        """Load settings from environment variables."""
        return cls(
            host=os.getenv("REDIS_HOST", "localhost"),
            port=int(os.getenv("REDIS_PORT", "6379")),
            db=int(os.getenv("REDIS_DB", "0")),
            password=os.getenv("REDIS_PASSWORD") or None,
            ssl=os.getenv("REDIS_SSL", "false").lower() == "true",
            socket_timeout=float(os.getenv("REDIS_SOCKET_TIMEOUT", "5.0")),
            socket_connect_timeout=float(os.getenv("REDIS_SOCKET_CONNECT_TIMEOUT", "5.0")),
            max_connections=int(os.getenv("REDIS_MAX_CONNECTIONS", "50")),
        )
    
    @property
    def url(self) -> str:
        """Generate Redis connection URL."""
        scheme = "rediss" if self.ssl else "redis"
        if self.password:
            return f"{scheme}://:{self.password}@{self.host}:{self.port}/{self.db}"
        return f"{scheme}://{self.host}:{self.port}/{self.db}"


@dataclass
class MonitoringSettings:
    """Monitoring and observability settings."""
    enabled: bool = True
    metrics_endpoint: str = "/metrics"
    traces_endpoint: Optional[str] = None
    service_name: str = "ussd-kernel"
    environment: str = "development"
    log_level: str = "INFO"
    
    @classmethod
    def from_env(cls) -> "MonitoringSettings":
        """Load settings from environment variables."""
        return cls(
            enabled=os.getenv("MONITORING_ENABLED", "true").lower() == "true",
            metrics_endpoint=os.getenv("METRICS_ENDPOINT", "/metrics"),
            traces_endpoint=os.getenv("TRACES_ENDPOINT") or None,
            service_name=os.getenv("SERVICE_NAME", "ussd-kernel"),
            environment=os.getenv("ENVIRONMENT", "development"),
            log_level=os.getenv("LOG_LEVEL", "INFO"),
        )


@dataclass
class InfrastructureSettings:
    """Combined infrastructure settings."""
    llm: LLMSettings
    embedding: EmbeddingSettings
    event_publisher: EventPublisherSettings
    redis: RedisSettings
    monitoring: MonitoringSettings
    
    @classmethod
    def from_env(cls) -> "InfrastructureSettings":
        """Load all settings from environment variables."""
        return cls(
            llm=LLMSettings.from_env(),
            embedding=EmbeddingSettings.from_env(),
            event_publisher=EventPublisherSettings.from_env(),
            redis=RedisSettings.from_env(),
            monitoring=MonitoringSettings.from_env(),
        )


def get_settings() -> InfrastructureSettings:
    """
    Get infrastructure settings from environment.
    
    Returns:
        Configured infrastructure settings
    """
    return InfrastructureSettings.from_env()
