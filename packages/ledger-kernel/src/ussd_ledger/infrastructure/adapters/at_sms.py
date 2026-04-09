"""Africa's Talking SMS Adapter.

Enterprise-grade SMS adapter for Africa's Talking platform.

Features:
- Single and bulk SMS sending
- Incoming SMS processing
- Delivery receipt handling
- Inbox fetching
- Premium SMS support

Version: 1.0.0
Author: USSD Platform Team
"""

import hashlib
import logging
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from typing import Dict, List, Optional, Any

from ussd_ledger.infrastructure.adapters.at_base import (
    AfricaTalkingBaseClient,
    ATEnvironment,
)

logger = logging.getLogger(__name__)


class SmsStatus(Enum):
    """SMS delivery status codes."""
    SENT = "Sent"
    DELIVERED = "Delivered"
    FAILED = "Failed"
    REJECTED = "Rejected"
    SUBMITTED = "Submitted"
    BUFFERED = "Buffered"
    SUCCESS = "Success"


@dataclass(frozen=True)
class SmsMessage:
    """SMS message data structure.
    
    Attributes:
        message_id: Provider message ID
        from_number: Sender phone number
        to_number: Recipient phone number
        text: Message content
        timestamp: Message timestamp
        status: Delivery status
        network_code: Mobile operator code
        link_id: Premium SMS link ID
        metadata: Additional metadata
    """
    message_id: Optional[str]
    from_number: str
    to_number: str
    text: str
    timestamp: datetime
    status: Optional[SmsStatus] = None
    network_code: Optional[str] = None
    link_id: Optional[str] = None
    metadata: Optional[Dict[str, Any]] = None


@dataclass(frozen=True)
class SmsSendResult:
    """Result of SMS send operation.
    
    Attributes:
        success: Whether send was successful
        message_id: Provider message ID
        status: Provider status
        cost: Message cost
        error_message: Error description if failed
        number: Recipient number
    """
    success: bool
    message_id: Optional[str] = None
    status: Optional[str] = None
    cost: Optional[str] = None
    error_message: Optional[str] = None
    number: Optional[str] = None


class AfricasTalkingSmsAdapter(AfricaTalkingBaseClient):
    """
    Enterprise-grade SMS adapter for Africa's Talking.
    
    Zimbabwe Networks Supported:
        - Econet Wireless
        - NetOne
        - Telecel
    
    Example:
        adapter = AfricasTalkingSmsAdapter()
        
        # Send single SMS
        result = await adapter.send_sms(
            to="+263712345678",
            message="Your balance is ZWL 5000"
        )
        
        # Send bulk SMS
        results = await adapter.send_bulk_sms(
            recipients=["+263712345678", "+263772345678"],
            message="System maintenance at 10PM"
        )
    """
    
    def __init__(
        self,
        api_key: Optional[str] = None,
        username: Optional[str] = None,
        environment: Optional[ATEnvironment] = None,
        sender_id: Optional[str] = None
    ):
        """
        Initialize SMS adapter.
        
        Args:
            api_key: AT API key
            username: AT username
            environment: SANDBOX or PRODUCTION
            sender_id: Default sender ID/shortcode
        """
        super().__init__(api_key, username, environment)
        
        from ussd_ledger.config.settings import get_settings
        self.sender_id = sender_id or get_settings().africastalking.sms_sender
    
    async def send_sms(
        self,
        to: str,
        message: str,
        sender: Optional[str] = None,
        enqueue: bool = False
    ) -> SmsSendResult:
        """
        Send single SMS message.
        
        Args:
            to: Recipient phone number (E.164 format)
            message: Message text (max 160 chars for single SMS)
            sender: Override sender ID
            enqueue: Queue for later delivery
            
        Returns:
            SmsSendResult with delivery details
        """
        try:
            data = {
                "to": to,
                "message": message,
            }
            
            sender_to_use = sender or self.sender_id
            if sender_to_use:
                data["from"] = sender_to_use
            
            if enqueue:
                data["enqueue"] = "1"
            
            result = await self.post(
                "/version1/messaging",
                data=data,
                content_type="application/x-www-form-urlencoded"
            )
            
            return self._parse_send_response(result, to)
            
        except Exception as e:
            logger.error(f"Failed to send SMS to {to}: {e}")
            return SmsSendResult(success=False, error_message=str(e))
    
    async def send_bulk_sms(
        self,
        recipients: List[str],
        message: str,
        sender: Optional[str] = None
    ) -> List[SmsSendResult]:
        """
        Send SMS to multiple recipients.
        
        Args:
            recipients: List of phone numbers
            message: Message text
            sender: Override sender ID
            
        Returns:
            List of SmsSendResult (one per recipient)
        """
        if not recipients:
            return []
        
        to_numbers = ",".join(recipients)
        
        try:
            data = {
                "to": to_numbers,
                "message": message,
            }
            
            sender_to_use = sender or self.sender_id
            if sender_to_use:
                data["from"] = sender_to_use
            
            result = await self.post(
                "/version1/messaging",
                data=data,
                content_type="application/x-www-form-urlencoded"
            )
            
            return self._parse_bulk_response(result, recipients)
            
        except Exception as e:
            logger.error(f"Failed to send bulk SMS: {e}")
            return [
                SmsSendResult(success=False, error_message=str(e), number=r)
                for r in recipients
            ]
    
    async def fetch_inbox(
        self,
        last_received_id: Optional[int] = None
    ) -> List[SmsMessage]:
        """
        Fetch SMS messages from AT inbox.
        
        Args:
            last_received_id: Fetch messages after this ID
            
        Returns:
            List of received messages
        """
        try:
            params = {}
            if last_received_id:
                params["lastReceivedId"] = last_received_id
            
            result = await self.get("/version1/messaging", params=params)
            
            messages = []
            sms_data = result.get("SMSMessageData", {})
            
            for msg in sms_data.get("Messages", []):
                messages.append(self._parse_inbox_message(msg))
            
            return messages
            
        except Exception as e:
            logger.error(f"Failed to fetch inbox: {e}")
            return []
    
    def parse_incoming_webhook(self, form_data: Dict[str, Any]) -> SmsMessage:
        """
        Parse incoming SMS webhook from Africa's Talking.
        
        Args:
            form_data: Form-encoded webhook data
            
        Returns:
            SmsMessage object
        """
        return SmsMessage(
            message_id=form_data.get("id"),
            from_number=form_data.get("from", ""),
            to_number=form_data.get("to", ""),
            text=form_data.get("text", ""),
            timestamp=datetime.utcnow(),
            link_id=form_data.get("linkId"),
            network_code=form_data.get("networkCode"),
            metadata={
                "date": form_data.get("date"),
                "keyword": form_data.get("keyword"),
            }
        )
    
    def parse_delivery_report(self, form_data: Dict[str, Any]) -> SmsMessage:
        """
        Parse SMS delivery report webhook.
        
        Args:
            form_data: Form-encoded delivery report
            
        Returns:
            SmsMessage with status info
        """
        status_str = form_data.get("status", "")
        
        try:
            status = SmsStatus(status_str)
        except ValueError:
            status = None
        
        return SmsMessage(
            message_id=form_data.get("id"),
            from_number="",
            to_number=form_data.get("phoneNumber", ""),
            text="",
            timestamp=datetime.utcnow(),
            status=status,
            network_code=form_data.get("networkCode"),
            metadata={
                "failureReason": form_data.get("failureReason"),
                "retryCount": form_data.get("retryCount"),
                "status": status_str,
            }
        )
    
    async def send_premium_sms(
        self,
        to: str,
        message: str,
        shortcode: str,
        keyword: str,
        link_id: Optional[str] = None
    ) -> SmsSendResult:
        """
        Send premium SMS (for shortcode services).
        
        Args:
            to: Recipient number
            message: Message text
            shortcode: Shortcode to send from
            keyword: Service keyword
            link_id: Link ID from incoming message
            
        Returns:
            SmsSendResult
        """
        try:
            data = {
                "to": to,
                "message": message,
                "from": shortcode,
                "keyword": keyword,
            }
            
            if link_id:
                data["linkId"] = link_id
            
            result = await self.post(
                "/version1/messaging",
                data=data,
                content_type="application/x-www-form-urlencoded"
            )
            
            return self._parse_send_response(result, to)
            
        except Exception as e:
            logger.error(f"Failed to send premium SMS: {e}")
            return SmsSendResult(success=False, error_message=str(e))
    
    def _parse_send_response(
        self,
        result: Dict[str, Any],
        recipient: str
    ) -> SmsSendResult:
        """Parse send SMS response."""
        sms_data = result.get("SMSMessageData", {})
        recipients = sms_data.get("Recipients", [])
        
        if recipients:
            r = recipients[0]
            return SmsSendResult(
                success=r.get("status") in ("Success", "Sent"),
                message_id=str(r.get("messageId", "")),
                status=r.get("status"),
                cost=r.get("cost"),
                number=r.get("number", recipient)
            )
        
        return SmsSendResult(
            success=False,
            error_message=sms_data.get("Message", "Unknown error"),
            number=recipient
        )
    
    def _parse_bulk_response(
        self,
        result: Dict[str, Any],
        expected_recipients: List[str]
    ) -> List[SmsSendResult]:
        """Parse bulk SMS response."""
        sms_data = result.get("SMSMessageData", {})
        at_recipients = sms_data.get("Recipients", [])
        
        results = []
        for i, r in enumerate(at_recipients):
            results.append(SmsSendResult(
                success=r.get("status") in ("Success", "Sent"),
                message_id=str(r.get("messageId", "")),
                status=r.get("status"),
                cost=r.get("cost"),
                number=r.get("number", expected_recipients[i] if i < len(expected_recipients) else "")
            ))
        
        return results
    
    def _parse_inbox_message(self, msg: Dict[str, Any]) -> SmsMessage:
        """Parse inbox message from API response."""
        date_str = msg.get("date", "")
        try:
            timestamp = datetime.strptime(date_str, "%Y-%m-%d %H:%M:%S")
        except ValueError:
            timestamp = datetime.utcnow()
        
        return SmsMessage(
            message_id=str(msg.get("id", "")),
            from_number=msg.get("from", ""),
            to_number=msg.get("to", ""),
            text=msg.get("text", ""),
            timestamp=timestamp,
            link_id=msg.get("linkId"),
            metadata={"date": date_str}
        )
