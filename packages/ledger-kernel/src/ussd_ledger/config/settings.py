"""Application settings with Pydantic."""

from functools import lru_cache
from typing import Any, Dict, List, Optional

from pydantic import Field, PostgresDsn, RedisDsn, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class DatabaseSettings(BaseSettings):
    """Database configuration."""
    
    model_config = SettingsConfigDict(env_prefix="DB_")
    
    url: PostgresDsn = PostgresDsn("postgresql://postgres:postgres@localhost:5432/ussd_ledger")
    pool_size: int = 20
    max_overflow: int = 10
    pool_timeout: int = 30
    pool_recycle: int = 1800
    echo: bool = False
    
    # Schema settings - aligned with PostgreSQL immutable ledger
    core_schema: str = "core"  # Core ledger tables (accounts, transactions)
    app_schema: str = "app"  # Application tables (users, roles)
    ussd_schema: str = "ussd"  # USSD tables (sessions, history)
    audit_schema: str = "audit"  # Audit trail tables
    event_schema: str = "events"  # Event sourcing tables


class RedisSettings(BaseSettings):
    """Redis configuration."""
    
    model_config = SettingsConfigDict(env_prefix="REDIS_")
    
    url: RedisDsn = RedisDsn("redis://localhost:6379/0")
    pool_size: int = 50
    socket_timeout: int = 5
    socket_connect_timeout: int = 5
    retry_on_timeout: bool = True
    
    # Key prefixes
    key_prefix: str = "ussd"
    
    # TTL settings (seconds)
    balance_ttl: int = 300  # 5 minutes
    session_ttl: int = 35   # USSD timeout + buffer
    idempotency_ttl: int = 86400  # 24 hours
    rate_limit_ttl: int = 60  # 1 minute


class KafkaSettings(BaseSettings):
    """Kafka configuration."""
    
    model_config = SettingsConfigDict(env_prefix="KAFKA_")
    
    bootstrap_servers: str = "localhost:9092"
    client_id: str = "ussd-ledger"
    
    # Topics
    transaction_topic: str = "ledger.transactions"
    account_topic: str = "ledger.accounts"
    audit_topic: str = "ledger.audit"
    ussd_topic: str = "ussd.sessions"
    
    # Producer settings
    acks: str = "all"
    retries: int = 3
    retry_backoff_ms: int = 1000
    
    # Consumer settings
    group_id: str = "ussd-ledger-consumers"
    auto_offset_reset: str = "earliest"
    enable_auto_commit: bool = True
    max_poll_records: int = 500


class SecuritySettings(BaseSettings):
    """Security configuration - aligned with PostgreSQL immutable ledger."""
    
    model_config = SettingsConfigDict(env_prefix="SECURITY_")
    
    # JWT - MUST be set via environment variable in production
    jwt_secret: str = Field(
        default="",
        description="JWT signing secret - MUST be set in production via SECURITY_JWT_SECRET"
    )
    jwt_algorithm: str = "HS256"
    jwt_access_token_expire_minutes: int = 60
    jwt_refresh_token_expire_days: int = 30
    
    # Encryption - aligned with ussd.encrypt_msisdn()
    encryption_type: str = "aes-gcm"  # aes-gcm, fernet, vault
    encryption_key: Optional[str] = Field(
        default=None,
        description="32-byte key for AES-256 - MUST be set in production"
    )
    encryption_key_id: str = "default"  # Key identifier for rotation
    hash_algorithm: str = "sha256"  # SHA-256 for hash chains
    
    # Vault integration (production)
    vault_enabled: bool = False
    vault_url: Optional[str] = None
    vault_token: Optional[str] = Field(
        default=None,
        description="Vault token - MUST be set via environment in production"
    )
    vault_transit_key: str = "ussd-msisdn"
    
    # Password hashing
    password_hash_algorithm: str = "bcrypt"
    bcrypt_rounds: int = 12
    
    # Rate limiting
    rate_limit_requests: int = 100
    rate_limit_window: int = 60
    
    # USSD PIN
    pin_max_attempts: int = 3
    pin_lockout_minutes: int = 30
    
    @field_validator('jwt_secret')
    @classmethod
    def validate_jwt_secret(cls, v: str) -> str:
        """Validate JWT secret is set in production."""
        if not v or v == "":
            import os
            if os.environ.get("ENVIRONMENT", "development").lower() == "production":
                raise ValueError(
                    "SECURITY_JWT_SECRET must be set in production. "
                    "Generate a secure key with: openssl rand -hex 32"
                )
            # In development, generate a temporary key
            import secrets
            return secrets.token_hex(32)
        if len(v) < 32:
            raise ValueError("JWT secret must be at least 32 characters long")
        return v
    
    @field_validator('encryption_key')
    @classmethod
    def validate_encryption_key(cls, v: Optional[str]) -> Optional[str]:
        """Validate encryption key is set in production."""
        if not v:
            import os
            if os.environ.get("ENVIRONMENT", "development").lower() == "production":
                raise ValueError(
                    "SECURITY_ENCRYPTION_KEY must be set in production. "
                    "Generate a secure key with: openssl rand -hex 32"
                )
        return v
    
    # Session security
    enforce_rls: bool = True  # Enable Row Level Security
    log_security_events: bool = True  # Log to session_events table


class VaultSettings(BaseSettings):
    """HashiCorp Vault configuration."""
    
    model_config = SettingsConfigDict(env_prefix="VAULT_")
    
    enabled: bool = False
    url: str = "http://localhost:8200"
    token: Optional[str] = None
    mount_point: str = "secret"
    
    # Key paths
    encryption_key_path: str = "ussd-ledger/encryption"
    database_creds_path: str = "ussd-ledger/database"


class USSDSettings(BaseSettings):
    """USSD-specific configuration."""
    
    model_config = SettingsConfigDict(env_prefix="USSD_")
    
    # Session settings
    session_timeout_seconds: int = 30
    session_cleanup_interval: int = 60
    
    # Input validation
    max_input_length: int = 20
    pin_length: int = 4
    
    # Menu settings
    default_language: str = "en"
    max_menu_options: int = 9
    
    # Security
    max_sessions_per_msisdn: int = 1
    velocity_check_window: int = 300  # 5 minutes
    max_transactions_per_window: int = 5


class AfricasTalkingSettings(BaseSettings):
    """Africa's Talking gateway configuration for Zimbabwe."""
    
    model_config = SettingsConfigDict(env_prefix="AT_")
    
    # API Credentials
    api_key: Optional[str] = None
    username: str = "sandbox"
    environment: str = "sandbox"  # or "production"
    
    # Webhook Configuration
    webhook_secret: Optional[str] = None
    webhook_path: str = "/webhook/africastalking"
    
    # Security
    # Zimbabwe-focused: AT Production IPs for Zimbabwe region
    allowed_ips: List[str] = [
        # Sandbox IPs
        "52.209.166.61",
        "52.209.166.62",
        "52.209.166.63",
        # Production IPs (AWS Ireland/Europe region for Africa)
        "52.208.132.146",
        "52.19.134.52",
        "52.208.162.92",
    ]
    verify_webhook_signature: bool = False
    
    # USSD Settings
    default_shortcode: Optional[str] = None  # Must be configured per application
    session_timeout: int = 180  # seconds
    
    # SMS Settings
    sms_enabled: bool = True
    sms_sender: Optional[str] = None  # Shortcode or sender ID
    
    # WhatsApp Settings
    whatsapp_enabled: bool = True
    whatsapp_verify_token: str = "default-token"  # For webhook verification
    
    # Zimbabwe Mobile Networks
    # Econet Wireless, NetOne, Telecel
    supported_networks: List[str] = ["Econet", "NetOne", "Telecel"]


class LedgerSettings(BaseSettings):
    """Ledger-specific configuration."""
    
    model_config = SettingsConfigDict(env_prefix="LEDGER_")
    
    # Immutability (WORM compliance)
    immutability_enforced: bool = True
    allow_compensating_transactions: bool = True
    
    # Settlement
    settlement_batch_auto_close: bool = True
    settlement_batch_close_time: str = "23:59:59"
    
    # Currencies - Zimbabwe focus
    supported_currencies: List[str] = ["USD", "ZWL", "ZIG"]  # USD, Zim Dollar, ZiG
    default_currency: str = "USD"
    
    # Decimal precision
    decimal_places: int = 2


class ObservabilitySettings(BaseSettings):
    """Observability configuration."""
    
    model_config = SettingsConfigDict(env_prefix="OBS_")
    
    # Logging
    log_level: str = "INFO"
    log_format: str = "json"
    
    # Metrics
    metrics_enabled: bool = True
    metrics_port: int = 9090
    
    # Tracing
    tracing_enabled: bool = True
    jaeger_endpoint: Optional[str] = None
    sampling_rate: float = 0.1
    
    # Sentry
    sentry_dsn: Optional[str] = None
    sentry_environment: str = "development"
    
    # Health checks
    health_check_interval: int = 30


class Settings(BaseSettings):
    """Main application settings."""
    
    model_config = SettingsConfigDict(
        extra="ignore",
    )
    
    # Application
    app_name: str = "USSD Ledger"
    app_version: str = "1.0.0"
    debug: bool = False
    environment: str = "development"
    
    # API
    api_host: str = "0.0.0.0"
    api_port: int = 8000
    api_workers: int = 4
    
    # CORS
    cors_origins: List[str] = ["*"]
    cors_allow_credentials: bool = True
    cors_allow_methods: List[str] = ["*"]
    cors_allow_headers: List[str] = ["*"]
    
    # Sub-configurations
    database: DatabaseSettings = DatabaseSettings()
    redis: RedisSettings = RedisSettings()
    kafka: KafkaSettings = KafkaSettings()
    security: SecuritySettings = SecuritySettings()
    vault: VaultSettings = VaultSettings()
    ussd: USSDSettings = USSDSettings()
    ledger: LedgerSettings = LedgerSettings()
    observability: ObservabilitySettings = ObservabilitySettings()
    africastalking: AfricasTalkingSettings = AfricasTalkingSettings()
    
    # Feature flags
    features: Dict[str, bool] = {}
    
    @field_validator("cors_origins", "cors_allow_methods", "cors_allow_headers", mode="before")
    @classmethod
    def parse_cors_list(cls, v: Any) -> List[str]:
        """Parse CORS list from environment variable."""
        if isinstance(v, str):
            import json
            try:
                return json.loads(v)
            except json.JSONDecodeError:
                # Handle comma-separated string format
                return [item.strip() for item in v.split(",") if item.strip()]
        return v or ["*"]
    
    @field_validator("features", mode="before")
    @classmethod
    def parse_features(cls, v: Any) -> Dict[str, bool]:
        """Parse feature flags from environment."""
        if isinstance(v, str):
            import json
            return json.loads(v)
        return v or {}
    
    def is_feature_enabled(self, feature_name: str) -> bool:
        """Check if a feature is enabled."""
        return self.features.get(feature_name, False)


@lru_cache()
def get_settings() -> Settings:
    """Get cached settings instance."""
    return Settings()
