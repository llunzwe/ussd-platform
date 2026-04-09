"""Africa's Talking Infrastructure Adapters.

Enterprise-grade gateway adapters for Africa's Talking platform.

Version: 1.0.0
Author: USSD Platform Team

Supported Channels:
- USSD (synchronous, menu-driven)
- SMS (asynchronous, text-based)
- WhatsApp (asynchronous, rich media)

Zimbabwe Networks:
- Econet Wireless
- NetOne
- Telecel
"""

from ussd_ledger.infrastructure.adapters.at_base import (
    AfricaTalkingBaseClient,
    ATEnvironment,
    CircuitBreaker,
    CircuitBreakerOpen,
)
from ussd_ledger.infrastructure.adapters.africas_talking import (
    AfricasTalkingGatewayAdapter,
    AfricasTalkingSessionMapper,
    AfricasTalkingUssdRequest,
    AfricasTalkingUssdResponse,
)
from ussd_ledger.infrastructure.adapters.at_sms import (
    AfricasTalkingSmsAdapter,
    SmsMessage,
    SmsSendResult,
    SmsStatus,
)
from ussd_ledger.infrastructure.adapters.at_whatsapp import (
    AfricasTalkingWhatsAppAdapter,
    WhatsAppMessage,
    WhatsAppMessageType,
    WhatsAppMessageStatus,
    WhatsAppSendResult,
    WhatsAppTemplate,
)

__all__ = [
    # Base
    "AfricaTalkingBaseClient",
    "ATEnvironment",
    "CircuitBreaker",
    "CircuitBreakerOpen",
    
    # USSD
    "AfricasTalkingGatewayAdapter",
    "AfricasTalkingSessionMapper",
    "AfricasTalkingUssdRequest",
    "AfricasTalkingUssdResponse",
    
    # SMS
    "AfricasTalkingSmsAdapter",
    "SmsMessage",
    "SmsSendResult",
    "SmsStatus",
    
    # WhatsApp
    "AfricasTalkingWhatsAppAdapter",
    "WhatsAppMessage",
    "WhatsAppMessageType",
    "WhatsAppMessageStatus",
    "WhatsAppSendResult",
    "WhatsAppTemplate",
]
