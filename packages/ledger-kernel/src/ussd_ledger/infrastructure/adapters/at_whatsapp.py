"""Africa's Talking WhatsApp Adapter.

Enterprise-grade WhatsApp Business API adapter for Africa's Talking.

Features:
- Text messages
- Template messages (24-hour window compliance)
- Interactive buttons and lists
- Media messages (images, documents)
- Incoming message handling
- Status callbacks

Version: 1.0.0
Author: USSD Platform Team
"""

import logging
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Dict, List, Optional, Any

from ussd_ledger.infrastructure.adapters.at_base import (
    AfricaTalkingBaseClient,
    ATEnvironment,
)

logger = logging.getLogger(__name__)


class WhatsAppMessageType(Enum):
    """WhatsApp message types."""
    TEXT = "text"
    IMAGE = "image"
    DOCUMENT = "document"
    AUDIO = "audio"
    VIDEO = "video"
    TEMPLATE = "template"
    INTERACTIVE = "interactive"
    LOCATION = "location"


class WhatsAppMessageStatus(Enum):
    """WhatsApp message delivery statuses."""
    SENT = "sent"
    DELIVERED = "delivered"
    READ = "read"
    FAILED = "failed"


@dataclass(frozen=True)
class WhatsAppMessage:
    """WhatsApp message data structure.
    
    Attributes:
        message_id: Provider message ID
        from_number: Sender phone number
        to_number: Recipient phone number
        content: Message content
        message_type: Type of message
        timestamp: Message timestamp
        status: Delivery status
        media_url: Media file URL
        caption: Media caption
        interactive_data: Interactive component data
        metadata: Additional metadata
    """
    message_id: Optional[str]
    from_number: str
    to_number: str
    content: str
    message_type: WhatsAppMessageType
    timestamp: datetime
    status: Optional[WhatsAppMessageStatus] = None
    media_url: Optional[str] = None
    caption: Optional[str] = None
    interactive_data: Optional[Dict] = None
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class WhatsAppTemplate:
    """WhatsApp template structure.
    
    Attributes:
        name: Template name
        language_code: Language code (e.g., 'en', 'en_US')
        components: Template components
    """
    name: str
    language_code: str
    components: Optional[List[Dict]] = None


@dataclass(frozen=True)
class WhatsAppSendResult:
    """Result of WhatsApp send operation.
    
    Attributes:
        success: Whether send was successful
        message_id: Provider message ID
        status: Provider status
        error_message: Error description
        error_code: Error code
    """
    success: bool
    message_id: Optional[str] = None
    status: Optional[str] = None
    error_message: Optional[str] = None
    error_code: Optional[str] = None


class AfricasTalkingWhatsAppAdapter(AfricaTalkingBaseClient):
    """
    Enterprise-grade WhatsApp adapter for Africa's Talking.
    
    Important Notes:
        - Business-initiated conversations require templates
        - User-initiated conversations allow free-form for 24 hours
        - Interactive messages enable rich UX
    
    Zimbabwe Networks:
        - Econet Wireless
        - NetOne
        - Telecel
    
    Example:
        adapter = AfricasTalkingWhatsAppAdapter()
        
        # Send text
        result = await adapter.send_text_message(
            to="+263712345678",
            text="Hello from Mobile Banking"
        )
        
        # Send interactive buttons
        result = await adapter.send_interactive_buttons(
            to="+263712345678",
            body_text="Select an option:",
            buttons=[
                {"id": "balance", "title": "Check Balance"},
                {"id": "history", "title": "History"}
            ]
        )
    """
    
    def __init__(
        self,
        api_key: Optional[str] = None,
        username: Optional[str] = None,
        environment: Optional[ATEnvironment] = None
    ):
        """
        Initialize WhatsApp adapter.
        
        Args:
            api_key: AT API key
            username: AT username
            environment: SANDBOX or PRODUCTION
        """
        super().__init__(api_key, username, environment)
        
        self.whatsapp_url = (
            "https://whatsapp.africastalking.com"
            if self.environment == ATEnvironment.PRODUCTION
            else "https://whatsapp.sandbox.africastalking.com"
        )
    
    async def send_text_message(
        self,
        to: str,
        text: str,
        preview_url: bool = True
    ) -> WhatsAppSendResult:
        """
        Send text message via WhatsApp.
        
        Args:
            to: Recipient phone number (E.164)
            text: Message text
            preview_url: Enable URL preview
            
        Returns:
            WhatsAppSendResult
        """
        try:
            payload = {
                "messaging_product": "whatsapp",
                "recipient_type": "individual",
                "to": to,
                "type": "text",
                "text": {
                    "body": text,
                    "preview_url": preview_url
                }
            }
            
            result = await self.post(
                "/v1/messages",
                data=payload,
                base_url=self.whatsapp_url
            )
            
            return self._parse_send_response(result)
            
        except Exception as e:
            logger.error(f"Failed to send WhatsApp message: {e}")
            return WhatsAppSendResult(success=False, error_message=str(e))
    
    async def send_template_message(
        self,
        to: str,
        template_name: str,
        language_code: str = "en",
        components: Optional[List[Dict]] = None
    ) -> WhatsAppSendResult:
        """
        Send WhatsApp template message.
        
        REQUIRED for business-initiated conversations outside 24-hour window.
        
        Args:
            to: Recipient phone number
            template_name: Registered template name
            language_code: Language code
            components: Template components
            
        Returns:
            WhatsAppSendResult
        """
        try:
            payload = {
                "messaging_product": "whatsapp",
                "recipient_type": "individual",
                "to": to,
                "type": "template",
                "template": {
                    "name": template_name,
                    "language": {"code": language_code}
                }
            }
            
            if components:
                payload["template"]["components"] = components
            
            result = await self.post(
                "/v1/messages",
                data=payload,
                base_url=self.whatsapp_url
            )
            
            return self._parse_send_response(result)
            
        except Exception as e:
            logger.error(f"Failed to send template: {e}")
            return WhatsAppSendResult(success=False, error_message=str(e))
    
    async def send_interactive_buttons(
        self,
        to: str,
        body_text: str,
        buttons: List[Dict[str, str]],
        header_text: Optional[str] = None,
        footer_text: Optional[str] = None
    ) -> WhatsAppSendResult:
        """
        Send interactive button message.
        
        Args:
            to: Recipient phone number
            body_text: Main message body
            buttons: List of {"id": str, "title": str} (max 3)
            header_text: Optional header
            footer_text: Optional footer
            
        Returns:
            WhatsAppSendResult
        """
        try:
            action = {
                "buttons": [
                    {
                        "type": "reply",
                        "reply": {
                            "id": btn["id"],
                            "title": btn["title"][:20]
                        }
                    }
                    for btn in buttons[:3]
                ]
            }
            
            interactive = {
                "type": "button",
                "body": {"text": body_text},
                "action": action
            }
            
            if header_text:
                interactive["header"] = {
                    "type": "text",
                    "text": header_text
                }
            
            if footer_text:
                interactive["footer"] = {"text": footer_text}
            
            payload = {
                "messaging_product": "whatsapp",
                "recipient_type": "individual",
                "to": to,
                "type": "interactive",
                "interactive": interactive
            }
            
            result = await self.post(
                "/v1/messages",
                data=payload,
                base_url=self.whatsapp_url
            )
            
            return self._parse_send_response(result)
            
        except Exception as e:
            logger.error(f"Failed to send buttons: {e}")
            return WhatsAppSendResult(success=False, error_message=str(e))
    
    async def send_interactive_list(
        self,
        to: str,
        body_text: str,
        button_text: str,
        sections: List[Dict],
        header_text: Optional[str] = None,
        footer_text: Optional[str] = None
    ) -> WhatsAppSendResult:
        """
        Send interactive list message.
        
        Args:
            to: Recipient phone number
            body_text: Main message body
            button_text: Button to open list (max 20 chars)
            sections: List of sections with rows
            header_text: Optional header
            footer_text: Optional footer
            
        Returns:
            WhatsAppSendResult
        """
        try:
            action = {
                "button": button_text[:20],
                "sections": sections
            }
            
            interactive = {
                "type": "list",
                "body": {"text": body_text},
                "action": action
            }
            
            if header_text:
                interactive["header"] = {
                    "type": "text",
                    "text": header_text
                }
            
            if footer_text:
                interactive["footer"] = {"text": footer_text}
            
            payload = {
                "messaging_product": "whatsapp",
                "recipient_type": "individual",
                "to": to,
                "type": "interactive",
                "interactive": interactive
            }
            
            result = await self.post(
                "/v1/messages",
                data=payload,
                base_url=self.whatsapp_url
            )
            
            return self._parse_send_response(result)
            
        except Exception as e:
            logger.error(f"Failed to send list: {e}")
            return WhatsAppSendResult(success=False, error_message=str(e))
    
    async def send_image(
        self,
        to: str,
        image_url: str,
        caption: Optional[str] = None
    ) -> WhatsAppSendResult:
        """
        Send image message.
        
        Args:
            to: Recipient phone number
            image_url: Publicly accessible image URL
            caption: Optional caption
            
        Returns:
            WhatsAppSendResult
        """
        try:
            image_data = {"link": image_url}
            if caption:
                image_data["caption"] = caption
            
            payload = {
                "messaging_product": "whatsapp",
                "recipient_type": "individual",
                "to": to,
                "type": "image",
                "image": image_data
            }
            
            result = await self.post(
                "/v1/messages",
                data=payload,
                base_url=self.whatsapp_url
            )
            
            return self._parse_send_response(result)
            
        except Exception as e:
            logger.error(f"Failed to send image: {e}")
            return WhatsAppSendResult(success=False, error_message=str(e))
    
    def parse_incoming_webhook(self, payload: Dict[str, Any]) -> List[WhatsAppMessage]:
        """
        Parse incoming WhatsApp webhook.
        
        Args:
            payload: JSON webhook payload from AT
            
        Returns:
            List of WhatsAppMessage objects
        """
        messages = []
        
        try:
            entry = payload.get("entry", [{}])[0]
            changes = entry.get("changes", [{}])[0]
            value = changes.get("value", {})
            
            for msg in value.get("messages", []):
                messages.append(self._parse_message(msg, value))
            
            return messages
            
        except Exception as e:
            logger.error(f"Failed to parse webhook: {e}")
            return []
    
    def parse_status_update(self, payload: Dict[str, Any]) -> List[WhatsAppMessage]:
        """
        Parse WhatsApp status update webhook.
        
        Args:
            payload: JSON webhook payload
            
        Returns:
            List of WhatsAppMessage with status
        """
        status_updates = []
        
        try:
            entry = payload.get("entry", [{}])[0]
            changes = entry.get("changes", [{}])[0]
            value = changes.get("value", {})
            
            for status in value.get("statuses", []):
                status_updates.append(self._parse_status(status))
            
            return status_updates
            
        except Exception as e:
            logger.error(f"Failed to parse status: {e}")
            return []
    
    def _parse_send_response(self, result: Dict[str, Any]) -> WhatsAppSendResult:
        """Parse send message response."""
        messages = result.get("messages", [])
        
        if messages:
            return WhatsAppSendResult(
                success=True,
                message_id=messages[0].get("id"),
                status="sent"
            )
        
        error = result.get("error", {})
        return WhatsAppSendResult(
            success=False,
            error_message=error.get("message", "Unknown error"),
            error_code=str(error.get("code", ""))
        )
    
    def _parse_message(
        self,
        msg: Dict[str, Any],
        value: Dict[str, Any]
    ) -> WhatsAppMessage:
        """Parse message from webhook."""
        msg_type = msg.get("type", "text")
        
        # Extract content
        content = ""
        media_url = None
        caption = None
        interactive_data = None
        
        if msg_type == "text":
            content = msg.get("text", {}).get("body", "")
        elif msg_type == "image":
            image = msg.get("image", {})
            media_url = image.get("link")
            caption = image.get("caption", "")
            content = caption or "[Image]"
        elif msg_type == "document":
            doc = msg.get("document", {})
            media_url = doc.get("link")
            caption = doc.get("caption", "")
            content = caption or f"[Document: {doc.get('filename', '')}]"
        elif msg_type == "interactive":
            interactive = msg.get("interactive", {})
            interactive_data = interactive
            if "button_reply" in interactive:
                content = interactive["button_reply"].get("id", "")
            elif "list_reply" in interactive:
                content = interactive["list_reply"].get("id", "")
            else:
                content = "[Interactive]"
        elif msg_type == "location":
            loc = msg.get("location", {})
            content = f"Location: {loc.get('latitude')}, {loc.get('longitude')}"
        else:
            content = f"[{msg_type}]"
        
        timestamp = msg.get("timestamp")
        try:
            dt = datetime.fromtimestamp(int(timestamp)) if timestamp else datetime.utcnow()
        except (ValueError, TypeError):
            dt = datetime.utcnow()
        
        return WhatsAppMessage(
            message_id=msg.get("id"),
            from_number=msg.get("from", ""),
            to_number=value.get("metadata", {}).get("phone_number_id", ""),
            content=content,
            message_type=WhatsAppMessageType(msg_type),
            timestamp=dt,
            media_url=media_url,
            caption=caption,
            interactive_data=interactive_data,
            metadata={
                "timestamp": timestamp,
                "type": msg_type,
                "contacts": value.get("contacts", [])
            }
        )
    
    def _parse_status(self, status: Dict[str, Any]) -> WhatsAppMessage:
        """Parse status update from webhook."""
        status_value = status.get("status", "")
        
        try:
            msg_status = WhatsAppMessageStatus(status_value)
        except ValueError:
            msg_status = None
        
        timestamp = status.get("timestamp")
        try:
            dt = datetime.fromtimestamp(int(timestamp)) if timestamp else datetime.utcnow()
        except (ValueError, TypeError):
            dt = datetime.utcnow()
        
        return WhatsAppMessage(
            message_id=status.get("id"),
            from_number=status.get("recipient_id", ""),
            to_number="",
            content="",
            message_type=WhatsAppMessageType.TEXT,
            timestamp=dt,
            status=msg_status,
            metadata={
                "conversation": status.get("conversation", {}),
                "pricing": status.get("pricing", {}),
                "errors": status.get("errors", [])
            }
        )
