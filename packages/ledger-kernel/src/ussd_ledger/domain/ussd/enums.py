"""USSD domain enumerations aligned with PostgreSQL ledger schema."""

from enum import Enum


class SessionStatus(str, Enum):
    """USSD session status - aligned with ussd.ussd_sessions.status."""
    
    ACTIVE = "ACTIVE"
    SUSPENDED = "SUSPENDED"
    ENDED = "ENDED"
    TIMEOUT = "TIMEOUT"
    ERROR = "ERROR"


class InteractionType(str, Enum):
    """Session interaction types - aligned with ussd.session_history.interaction_type."""
    
    MENU_DISPLAY = "menu_display"
    INPUT = "input"
    ERROR = "error"
    NAVIGATE = "navigate"
    ACTION = "action"


class EventType(str, Enum):
    """Session event types - aligned with ussd.session_events.event_type."""
    
    SESSION_CREATED = "session_created"
    SESSION_ENDED = "session_ended"
    SESSION_TIMEOUT = "session_timeout"
    SUSPICIOUS_ACTIVITY = "suspicious_activity"
    FRAUD_ALERT = "fraud_alert"
    SIM_SWAP_DETECTED = "sim_swap_detected"
    PIN_VERIFICATION_FAILED = "pin_verification_failed"
    PIN_LOCKED = "pin_locked"


class EventSeverity(str, Enum):
    """Event severity levels - aligned with ussd.session_events.event_severity."""
    
    DEBUG = "DEBUG"
    INFO = "INFO"
    WARNING = "WARNING"
    ERROR = "ERROR"
    CRITICAL = "CRITICAL"


class RoutingMethod(str, Enum):
    """Shortcode routing methods - aligned with shortcode_routing.routing_method."""
    
    DIRECT = "direct"
    LOAD_BALANCED = "load_balanced"
    CANARY = "canary"
    A_B_TEST = "a_b_test"
    FAILOVER = "failover"


class CircuitBreakerStatus(str, Enum):
    """Circuit breaker states - aligned with shortcode_routing.circuit_breaker_status."""
    
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class AuthLevel(str, Enum):
    """Authentication levels - aligned with shortcode_routing.required_auth_level."""
    
    NONE = "none"
    ANONYMOUS = "anonymous"
    PIN = "pin"
    OTP = "otp"
    BIOMETRIC = "biometric"
    HARDWARE_TOKEN = "hardware_token"


class AgentType(str, Enum):
    """AI agent types - aligned with app.agent_sessions.agent_type."""
    
    CONVERSATIONAL = "conversational"
    TASK_ORIENTED = "task_oriented"
    AUTONOMOUS = "autonomous"
    MULTI_AGENT = "multi_agent"
    CODE_ASSISTANT = "code_assistant"
    DATA_ANALYST = "data_analyst"
    SECURITY_ANALYST = "security_analyst"
    CUSTOM = "custom"


class SecurityLevel(str, Enum):
    """Security classification levels."""
    
    STANDARD = "standard"
    ELEVATED = "elevated"
    RESTRICTED = "restricted"
    CLASSIFIED = "classified"


class SessionTerminationReason(str, Enum):
    """Reasons for session termination."""
    
    USER_ENDED = "user_ended"
    AUTO_TIMEOUT = "auto_timeout"
    ERROR_OCCURRED = "error_occurred"
    FRAUD_DETECTED = "fraud_detected"
    SIM_SWAP_DETECTED = "sim_swap_detected"
    ADMIN_TERMINATED = "admin_terminated"
    MAX_PIN_ATTEMPTS = "max_pin_attempts"
