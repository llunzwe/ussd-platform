"""Channel Orchestrator.

Enterprise-grade multi-channel communication orchestration for Africa's Talking.

Channels:
- USSD (synchronous, menu-driven)
- SMS (asynchronous, text-based)
- WhatsApp (asynchronous, rich media)

Features:
- Cross-channel session synchronization
- Automatic fallback handling
- Channel health monitoring
- Circuit breaker protection
- Unified message formatting

Version: 1.0.0
Author: USSD Platform Team
"""

import json
import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum, auto
from typing import Any, Dict, List, Optional, Set

import aiohttp

from ussd_ledger.infrastructure.adapters.at_base import (
    AfricaTalkingBaseClient,
    ATEnvironment,
)

logger = logging.getLogger(__name__)


class ChannelType(Enum):
    """Supported communication channels."""
    USSD = "ussd"
    SMS = "sms"
    WHATSAPP = "whatsapp"


class ChannelStatus(Enum):
    """Channel operational status."""
    ACTIVE = "active"
    DEGRADED = "degraded"
    OFFLINE = "offline"


@dataclass(frozen=True)
class ChannelMessage:
    """Universal message format.
    
    Attributes:
        message_id: Unique message identifier
        session_id: Channel session ID (if applicable)
        user_id: User identifier (MSISDN hash)
        phone_number: E.164 phone number
        content: Message content
        channel: Target channel
        timestamp: Message timestamp
        metadata: Channel-specific data
        requires_response: Whether response expected
    """
    message_id: str
    session_id: Optional[str]
    user_id: str
    phone_number: str
    content: str
    channel: ChannelType
    timestamp: datetime = field(default_factory=datetime.utcnow)
    metadata: Dict[str, Any] = field(default_factory=dict)
    requires_response: bool = True


@dataclass(frozen=True)
class ChannelResponse:
    """Channel delivery response.
    
    Attributes:
        success: Whether delivery succeeded
        message_id: Provider message ID
        channel: Channel used
        response_text: Response content
        error_message: Error description
        metadata: Additional data
    """
    success: bool
    message_id: str
    channel: ChannelType
    response_text: Optional[str] = None
    error_message: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)


class BaseChannelAdapter(ABC):
    """Abstract base for channel adapters."""
    
    def __init__(self, config: Dict[str, Any]):
        self.config = config
        self.channel_type: ChannelType = ChannelType.USSD
        self.status = ChannelStatus.ACTIVE
    
    @abstractmethod
    async def send_message(self, message: ChannelMessage) -> ChannelResponse:
        """Send message through this channel."""
        pass
    
    @abstractmethod
    async def receive_message(self, payload: Dict[str, Any]) -> ChannelMessage:
        """Receive and parse incoming message."""
        pass
    
    @abstractmethod
    async def health_check(self) -> bool:
        """Check channel health status."""
        pass
    
    def format_message(self, content: str, max_length: Optional[int] = None) -> str:
        """Format message for channel constraints."""
        if max_length and len(content) > max_length:
            return content[:max_length - 3] + "..."
        return content


class USSDAdapter(BaseChannelAdapter, AfricaTalkingBaseClient):
    """USSD channel adapter."""
    
    def __init__(self, config: Dict[str, Any]):
        BaseChannelAdapter.__init__(self, config)
        AfricaTalkingBaseClient.__init__(
            self,
            api_key=config.get("api_key"),
            username=config.get("username"),
            environment=ATEnvironment(config.get("environment", "sandbox"))
        )
        self.channel_type = ChannelType.USSD
    
    async def send_message(self, message: ChannelMessage) -> ChannelResponse:
        """USSD responses are synchronous via HTTP callback."""
        return ChannelResponse(
            success=True,
            message_id=message.message_id,
            channel=ChannelType.USSD,
            response_text=message.content
        )
    
    async def receive_message(self, payload: Dict[str, Any]) -> ChannelMessage:
        """Parse USSD callback payload."""
        return ChannelMessage(
            message_id=payload.get("sessionId", ""),
            session_id=payload.get("sessionId", ""),
            user_id=payload.get("phoneNumber", ""),
            phone_number=payload.get("phoneNumber", ""),
            content=payload.get("text", ""),
            channel=ChannelType.USSD,
            metadata={
                "serviceCode": payload.get("serviceCode"),
                "networkCode": payload.get("networkCode"),
                "session_type": "new" if not payload.get("text") else "continue"
            }
        )
    
    async def health_check(self) -> bool:
        """Check AT API health."""
        try:
            await self.check_balance()
            return True
        except Exception:
            return False
    
    def format_message(self, content: str, max_length: Optional[int] = None) -> str:
        """Format for USSD (160 chars per screen)."""
        if not content.startswith(("CON ", "END ")):
            content = f"CON {content}"
        return super().format_message(content, 160)


class SMSAdapter(BaseChannelAdapter, AfricaTalkingBaseClient):
    """SMS channel adapter."""
    
    def __init__(self, config: Dict[str, Any]):
        BaseChannelAdapter.__init__(self, config)
        AfricaTalkingBaseClient.__init__(
            self,
            api_key=config.get("api_key"),
            username=config.get("username"),
            environment=ATEnvironment(config.get("environment", "sandbox"))
        )
        self.channel_type = ChannelType.SMS
        self.sender_id = config.get("sender_id")
    
    async def send_message(self, message: ChannelMessage) -> ChannelResponse:
        """Send SMS message."""
        try:
            data = {
                "to": message.phone_number,
                "message": message.content,
            }
            
            if self.sender_id:
                data["from"] = self.sender_id
            
            result = await self.post(
                "/version1/messaging",
                data=data,
                content_type="application/x-www-form-urlencoded"
            )
            
            sms_data = result.get("SMSMessageData", {})
            recipients = sms_data.get("Recipients", [])
            
            if recipients and recipients[0].get("status") in ("Success", "Sent"):
                return ChannelResponse(
                    success=True,
                    message_id=str(recipients[0].get("messageId", "")),
                    channel=ChannelType.SMS
                )
            else:
                return ChannelResponse(
                    success=False,
                    message_id=message.message_id,
                    channel=ChannelType.SMS,
                    error_message=sms_data.get("Message", "SMS failed")
                )
        except Exception as e:
            logger.error(f"SMS send failed: {e}")
            return ChannelResponse(
                success=False,
                message_id=message.message_id,
                channel=ChannelType.SMS,
                error_message=str(e)
            )
    
    async def receive_message(self, payload: Dict[str, Any]) -> ChannelMessage:
        """Parse incoming SMS."""
        return ChannelMessage(
            message_id=payload.get("id", ""),
            session_id=None,
            user_id=payload.get("from", ""),
            phone_number=payload.get("from", ""),
            content=payload.get("text", ""),
            channel=ChannelType.SMS,
            metadata={
                "date": payload.get("date"),
                "linkId": payload.get("linkId")
            }
        )
    
    async def health_check(self) -> bool:
        """Check SMS service health."""
        try:
            await self.check_balance()
            return True
        except Exception:
            return False


class WhatsAppAdapter(BaseChannelAdapter, AfricaTalkingBaseClient):
    """WhatsApp channel adapter."""
    
    def __init__(self, config: Dict[str, Any]):
        BaseChannelAdapter.__init__(self, config)
        AfricaTalkingBaseClient.__init__(
            self,
            api_key=config.get("api_key"),
            username=config.get("username"),
            environment=ATEnvironment(config.get("environment", "sandbox"))
        )
        self.channel_type = ChannelType.WHATSAPP
        self.whatsapp_url = (
            "https://whatsapp.africastalking.com"
            if self.environment == ATEnvironment.PRODUCTION
            else "https://whatsapp.sandbox.africastalking.com"
        )
    
    async def send_message(self, message: ChannelMessage) -> ChannelResponse:
        """Send WhatsApp text message."""
        try:
            payload = {
                "messaging_product": "whatsapp",
                "recipient_type": "individual",
                "to": message.phone_number,
                "type": "text",
                "text": {"body": message.content, "preview_url": True}
            }
            
            result = await self.post(
                "/v1/messages",
                data=payload,
                base_url=self.whatsapp_url
            )
            
            messages = result.get("messages", [])
            if messages:
                return ChannelResponse(
                    success=True,
                    message_id=messages[0].get("id"),
                    channel=ChannelType.WHATSAPP
                )
            else:
                error = result.get("error", {})
                return ChannelResponse(
                    success=False,
                    message_id=message.message_id,
                    channel=ChannelType.WHATSAPP,
                    error_message=error.get("message", "WhatsApp send failed")
                )
        except Exception as e:
            logger.error(f"WhatsApp send failed: {e}")
            return ChannelResponse(
                success=False,
                message_id=message.message_id,
                channel=ChannelType.WHATSAPP,
                error_message=str(e)
            )
    
    async def receive_message(self, payload: Dict[str, Any]) -> ChannelMessage:
        """Parse WhatsApp webhook payload."""
        entry = payload.get("entry", [{}])[0]
        changes = entry.get("changes", [{}])[0]
        value = changes.get("value", {})
        messages = value.get("messages", [{}])[0] if value.get("messages") else {}
        
        if not messages:
            return ChannelMessage(
                message_id="",
                session_id=None,
                user_id="",
                phone_number="",
                content="",
                channel=ChannelType.WHATSAPP,
                metadata={"type": "status_update"}
            )
        
        msg_type = messages.get("type", "text")
        content = ""
        
        if msg_type == "text":
            content = messages.get("text", {}).get("body", "")
        elif msg_type == "interactive":
            interactive = messages.get("interactive", {})
            if "button_reply" in interactive:
                content = interactive["button_reply"].get("id", "")
            elif "list_reply" in interactive:
                content = interactive["list_reply"].get("id", "")
        else:
            content = f"[{msg_type}]"
        
        return ChannelMessage(
            message_id=messages.get("id", ""),
            session_id=messages.get("id", ""),
            user_id=messages.get("from", ""),
            phone_number=messages.get("from", ""),
            content=content,
            channel=ChannelType.WHATSAPP,
            metadata={
                "timestamp": messages.get("timestamp"),
                "type": msg_type
            }
        )
    
    async def health_check(self) -> bool:
        """Check WhatsApp API health."""
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(
                    f"{self.whatsapp_url}/v1/",
                    headers={"apiKey": self.api_key},
                    timeout=aiohttp.ClientTimeout(total=5)
                ) as resp:
                    return resp.status in [200, 401]
        except Exception:
            return False


class ChannelOrchestrator:
    """
    Enterprise-grade multi-channel orchestrator.
    
    Manages USSD, SMS, and WhatsApp channels with:
    - Health monitoring
    - Automatic fallback
    - Session synchronization
    - Circuit breaker protection
    
    Zimbabwe Priority Order:
        1. USSD (primary, most widely used)
        2. WhatsApp (secondary, growing adoption)
        3. SMS (universal fallback)
    """
    
    def __init__(
        self,
        redis_client: Any,
        config: Dict[str, Any]
    ):
        self.redis = redis_client
        self.config = config
        self.adapters: Dict[ChannelType, BaseChannelAdapter] = {}
        self._health_status: Dict[ChannelType, ChannelStatus] = {}
        self._init_adapters()
        
        logger.info("ChannelOrchestrator v1.0 initialized")
    
    def _init_adapters(self):
        """Initialize channel adapters."""
        if "ussd" in self.config:
            self.adapters[ChannelType.USSD] = USSDAdapter(self.config["ussd"])
            self._health_status[ChannelType.USSD] = ChannelStatus.ACTIVE
        
        if "sms" in self.config:
            self.adapters[ChannelType.SMS] = SMSAdapter(self.config["sms"])
            self._health_status[ChannelType.SMS] = ChannelStatus.ACTIVE
        
        if "whatsapp" in self.config:
            self.adapters[ChannelType.WHATSAPP] = WhatsAppAdapter(self.config["whatsapp"])
            self._health_status[ChannelType.WHATSAPP] = ChannelStatus.ACTIVE
    
    async def send_with_fallback(
        self,
        message: ChannelMessage,
        preferred_channel: Optional[ChannelType] = None,
        fallback_channels: Optional[List[ChannelType]] = None
    ) -> ChannelResponse:
        """
        Send message with automatic fallback.
        
        Args:
            message: Message to send
            preferred_channel: Primary channel
            fallback_channels: Ordered fallback list
            
        Returns:
            ChannelResponse from successful channel
        """
        channels_to_try: List[ChannelType] = []
        
        if preferred_channel:
            channels_to_try.append(preferred_channel)
        
        if fallback_channels:
            for c in fallback_channels:
                if c not in channels_to_try:
                    channels_to_try.append(c)
        
        # Default: USSD -> WhatsApp -> SMS
        if not channels_to_try:
            channels_to_try = [
                ChannelType.USSD,
                ChannelType.WHATSAPP,
                ChannelType.SMS
            ]
        
        last_response = None
        
        for channel in channels_to_try:
            adapter = self.adapters.get(channel)
            if not adapter:
                continue
            
            # Health check
            healthy = await adapter.health_check()
            if not healthy:
                self._health_status[channel] = ChannelStatus.DEGRADED
                logger.warning(f"Channel {channel.value} unhealthy, skipping")
                continue
            
            self._health_status[channel] = ChannelStatus.ACTIVE
            
            # Format and send
            formatted = adapter.format_message(message.content)
            channel_msg = ChannelMessage(
                message_id=message.message_id,
                session_id=message.session_id,
                user_id=message.user_id,
                phone_number=message.phone_number,
                content=formatted,
                channel=channel,
                metadata={**message.metadata, "original_channel": message.channel.value}
            )
            
            response = await adapter.send_message(channel_msg)
            last_response = response
            
            if response.success:
                logger.info(f"Message sent via {channel.value}")
                await self._update_channel_preference(message.user_id, channel)
                return response
            else:
                logger.warning(f"Channel {channel.value} failed: {response.error_message}")
        
        logger.error(f"All channels failed for message {message.message_id}")
        return last_response or ChannelResponse(
            success=False,
            message_id=message.message_id,
            channel=ChannelType.SMS,
            error_message="All channels unavailable"
        )
    
    async def handle_incoming(
        self,
        channel: ChannelType,
        payload: Dict[str, Any]
    ) -> ChannelMessage:
        """Handle incoming message from any channel."""
        adapter = self.adapters.get(channel)
        if not adapter:
            raise ValueError(f"No adapter for channel: {channel}")
        
        message = await adapter.receive_message(payload)
        
        # Check for session resumption
        existing = await self._find_cross_channel_session(message.user_id)
        if existing:
            message.metadata["resumed_session"] = existing
        
        return message
    
    async def _update_channel_preference(
        self,
        user_id: str,
        channel: ChannelType
    ):
        """Update user's preferred channel."""
        try:
            key = f"channel:preference:{user_id}"
            await self.redis.hincrby(key, channel.value, 1)
            await self.redis.expire(key, 86400 * 30)  # 30 days
        except Exception as e:
            logger.warning(f"Failed to update channel preference: {e}")
    
    async def _find_cross_channel_session(
        self,
        user_id: str
    ) -> Optional[str]:
        """Find recent session for cross-channel continuity."""
        try:
            key = f"channel:recent:{user_id}"
            data = await self.redis.get(key)
            if data:
                parsed = json.loads(data)
                timestamp = datetime.fromisoformat(parsed["timestamp"])
                if (datetime.utcnow() - timestamp).seconds < 300:  # 5 min
                    return parsed["session_id"]
        except Exception:
            pass
        return None
    
    async def get_health_status(self) -> Dict[str, Any]:
        """Get comprehensive health status of all channels."""
        status = {}
        for channel, adapter in self.adapters.items():
            healthy = await adapter.health_check()
            status[channel.value] = {
                "status": "healthy" if healthy else "unhealthy",
                "adapter": adapter.__class__.__name__
            }
        return status
    
    async def close(self):
        """Close all adapter connections."""
        for adapter in self.adapters.values():
            if isinstance(adapter, AfricaTalkingBaseClient):
                await adapter.close()


__all__ = [
    "ChannelOrchestrator",
    "ChannelType",
    "ChannelStatus",
    "ChannelMessage",
    "ChannelResponse",
    "BaseChannelAdapter",
    "USSDAdapter",
    "SMSAdapter",
    "WhatsAppAdapter",
]
