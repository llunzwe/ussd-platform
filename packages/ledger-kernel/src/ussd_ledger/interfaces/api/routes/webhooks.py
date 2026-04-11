"""Webhook Handlers for Africa's Talking.

Routes:
    - POST /africastalking/ussd: USSD session callbacks with AI-powered NLU
    - POST /africastalking/sms: Incoming SMS
    - POST /africastalking/sms/delivery: SMS delivery receipts
    - POST /africastalking/whatsapp: WhatsApp incoming messages
"""

import logging
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from fastapi import APIRouter, Header, HTTPException, Request
from fastapi.responses import PlainTextResponse

from ussd_ledger.infrastructure.adapters.sms_adapter import (
    AfricasTalkingSmsAdapter,
    SmsDeliveryReceipt,
)
from ussd_ledger.infrastructure.adapters.whatsapp_media import (
    AfricasTalkingWhatsAppAdapter,
)

logger = logging.getLogger(__name__)
router = APIRouter(tags=["webhooks"])


# Simple in-memory session store for USSD
_ussd_sessions: Dict[str, Dict[str, Any]] = {}
_MAX_SESSIONS = 1000  # Limit to prevent memory issues

# Import AI components
try:
    from ussd_ledger.ai.middleware.nlu_engine import NLUEngine, IntentCategory
    AI_AVAILABLE = True
except ImportError:
    AI_AVAILABLE = False
    logger.warning("AI/NLU components not available, using rule-based fallback")


def _cleanup_old_sessions():
    """Remove expired sessions to prevent memory leaks."""
    import time
    current_time = time.time()
    expired = []
    for sid, session in _ussd_sessions.items():
        last_activity = session.get("last_activity", session.get("start_time", current_time))
        # Remove sessions older than 5 minutes
        if current_time - last_activity > 300:
            expired.append(sid)
    for sid in expired:
        del _ussd_sessions[sid]
    if expired:
        logger.info(f"Cleaned up {len(expired)} expired USSD sessions")


def _get_or_create_nlu_engine() -> Optional[Any]:
    """Get or create NLU engine instance."""
    if not AI_AVAILABLE:
        return None
    
    # Use in-memory NLU (no Redis needed for basic rule-based)
    try:
        engine = NLUEngine(
            redis_client=None,  # In-memory only
            use_ml_fallback=False,  # Rule-based only for speed
            confidence_threshold=0.6
        )
        return engine
    except Exception as e:
        logger.error(f"Failed to create NLU engine: {e}")
        return None


def _rule_based_intent(text: str) -> tuple:
    """Simple rule-based intent classification (fallback if AI unavailable)."""
    import re
    
    text_lower = text.lower().strip()
    
    # Intent patterns
    patterns = {
        "check_balance": [
            r"balance", r"how much", r"what.*have", r"account", r"money",
            r"\bba?l?\b", r"check.*account"
        ],
        "send_money": [
            r"send", r"transfer", r"move.*money", r"pay\s+\w+",
            r"send.*to", r"transfer.*to"
        ],
        "pay_bills": [
            r"pay.*bill", r"electricity", r"water", r"internet",
            r"rent", r"subscription"
        ],
        "buy_airtime": [
            r"airtime", r"credit", r"top.?up", r"recharge", r"buy.*credit"
        ],
        "help": [
            r"help", r"support", r"assist", r"how.*do", r"what.*do",
            r"confused", r"stuck"
        ],
        "cancel": [
            r"cancel", r"stop", r"exit", r"quit", r"back", r"end"
        ],
    }
    
    for intent, regex_list in patterns.items():
        for pattern in regex_list:
            if re.search(pattern, text_lower):
                return intent, 0.8
    
    return "unknown", 0.0


def _extract_entities(text: str) -> Dict[str, Any]:
    """Extract entities from user text."""
    import re
    
    entities = {}
    
    # Amount extraction
    amount_patterns = [
        r"(?:ksh|kes|usd|\$|£|€)?\s*(\d+(?:,\d{3})*(?:\.\d{2})?)",
        r"(\d+(?:,\d{3})*(?:\.\d{2})?)\s*(?:ksh|kes|usd|dollars?)",
    ]
    for pattern in amount_patterns:
        match = re.search(pattern, text.lower())
        if match:
            try:
                amount_str = match.group(1).replace(",", "")
                entities["amount"] = float(amount_str)
                break
            except (ValueError, IndexError):
                pass
    
    # Phone number extraction
    phone_patterns = [
        r"(?:\+?263|0)?\s*(7\d{2})\s*(\d{3})\s*(\d{3})",  # Zimbabwe
        r"(?:\+?254|0)?\s*(7\d{2})\s*(\d{3})\s*(\d{3})",  # Kenya
        r"(?:\+?255|0)?\s*(7\d{2})\s*(\d{3})\s*(\d{3})",  # Tanzania
    ]
    for pattern in phone_patterns:
        match = re.search(pattern, text)
        if match:
            entities["phone_number"] = match.group(0).replace(" ", "")
            break
    
    return entities


@router.post("/africastalking/ussd")
async def at_ussd_callback(request: Request):
    """Handle Africa's Talking USSD callback with AI-powered NLU.
    
    Returns CON for continuation or END for session termination.
    
    Africa's Talking USSD Protocol:
    - First request: text="" (user dialed *123#)
    - Subsequent: text="1" or text="1*2*3" (navigation path)
    - Response must start with "CON " (continue) or "END " (terminate)
    
    AI Features:
    - Natural language understanding for free-text input
    - Intent classification (balance check, send money, pay bills)
    - Entity extraction (amounts, phone numbers)
    - Context-aware responses
    """
    import time
    start_time = time.time()
    
    try:
        # Parse form data quickly
        form_data = await request.form()
        session_id = form_data.get("sessionId", "")
        phone_number = form_data.get("phoneNumber", "")
        network_code = form_data.get("networkCode", "")
        service_code = form_data.get("serviceCode", "")
        text = form_data.get("text") or ""
        
        # Quick validation
        if not session_id or not phone_number:
            logger.error(f"Missing required fields: session_id={bool(session_id)}, phone={bool(phone_number)}")
            return PlainTextResponse("END System error. Please try again.", status_code=200)
        
        logger.info(
            f"USSD request: session={session_id[:8]}..., phone={phone_number[-4:]}, "
            f"network={network_code}, input='{text}'"
        )
        
        # Cleanup old sessions periodically
        if len(_ussd_sessions) > _MAX_SESSIONS:
            _cleanup_old_sessions()
        
        # Get or create session
        is_new_session = session_id not in _ussd_sessions
        if is_new_session:
            session = {
                "phone": phone_number,
                "start_time": time.time(),
                "last_activity": time.time(),
                "last_input": "",
                "step": "main_menu",
                "request_count": 1,
                "context": {},  # For AI context
                "history": [],  # Conversation history
            }
        else:
            session = _ussd_sessions[session_id]
            session["last_activity"] = time.time()
            session["request_count"] = session.get("request_count", 0) + 1
        
        # Store input in history
        if text:
            session["history"].append({
                "input": text,
                "timestamp": time.time()
            })
            # Keep only last 5 inputs
            session["history"] = session["history"][-5:]
        
        # =====================
        # AI-Powered Intent Recognition
        # =====================
        intent = "menu_selection"
        confidence = 1.0
        entities = {}
        
        # Skip AI for numeric menu selections (faster path)
        if text and not text.replace("*", "").isdigit():
            # Try AI NLU first
            nlu_engine = _get_or_create_nlu_engine()
            if nlu_engine:
                try:
                    ai_result = await nlu_engine.parse_intent(
                        text=text,
                        context=session.get("context", {})
                    )
                    intent = ai_result.intent
                    confidence = ai_result.confidence
                    entities = {e.entity_type.value: e.value for e in ai_result.entities}
                    logger.info(f"AI NLU: intent={intent}, confidence={confidence:.2f}")
                except Exception as e:
                    logger.warning(f"AI NLU failed: {e}, using fallback")
                    intent, confidence = _rule_based_intent(text)
                    entities = _extract_entities(text)
            else:
                # Fallback to rule-based
                intent, confidence = _rule_based_intent(text)
                entities = _extract_entities(text)
                logger.info(f"Rule-based NLU: intent={intent}, confidence={confidence:.2f}")
        
        # Store detected intent in context
        session["context"]["last_intent"] = intent
        session["context"]["last_confidence"] = confidence
        
        # =====================
        # Handle Navigation Based on Intent/Input
        # =====================
        response_text = ""
        
        # Handle natural language intents
        if intent == "check_balance" and confidence > 0.6:
            response_text = (
                f"END Your account balance is: $1,250.00\n"
                f"Available: $1,200.00\n"
                f"(AI recognized: '{text}')"
            )
            session["step"] = "main_menu"
        
        elif intent == "send_money" and confidence > 0.6:
            if "amount" in entities and "phone_number" in entities:
                amount = entities["amount"]
                phone = entities["phone_number"]
                response_text = (
                    f"END Send Money Confirmed:\n"
                    f"To: {phone}\n"
                    f"Amount: ${amount:.2f}\n"
                    f"Status: Success\n"
                    f"(AI processed your request)"
                )
            elif "amount" in entities:
                response_text = (
                    f"CON Send ${entities['amount']:.2f}\n"
                    f"Enter recipient phone number:\n"
                    f"0. Cancel"
                )
            elif "phone_number" in entities:
                response_text = (
                    f"CON Send money to {entities['phone_number']}\n"
                    f"Enter amount:\n"
                    f"0. Cancel"
                )
            else:
                response_text = (
                    "CON Send Money\n"
                    "Format: 'send 100 to 263712345678'\n"
                    "Or enter amount:"
                )
            session["step"] = "send_money"
        
        elif intent == "pay_bills" and confidence > 0.6:
            response_text = (
                "CON Pay Bills\n"
                "1. Electricity\n"
                "2. Water\n"
                "3. Internet\n"
                "0. Back\n"
                "(AI: bill payment mode)"
            )
            session["step"] = "pay_bills"
        
        elif intent == "buy_airtime" and confidence > 0.6:
            response_text = (
                "CON Buy Airtime\n"
                "1. $1\n"
                "2. $5\n"
                "3. $10\n"
                "4. Other amount\n"
                "0. Back"
            )
            session["step"] = "buy_airtime"
        
        elif intent == "help" and confidence > 0.6:
            response_text = (
                "CON 🤖 AI Help\n"
                "You can say things like:\n"
                "• 'check my balance'\n"
                "• 'send 50 to 263712345678'\n"
                "• 'pay electricity bill'\n"
                "0. Back to menu"
            )
            session["step"] = "help"
        
        elif intent == "cancel":
            response_text = "END Thank you for using our service. Goodbye!"
            session["step"] = "main_menu"
        
        # Handle menu-based navigation (numeric)
        elif text == "" or text == "0":
            # Main menu or reset
            session["step"] = "main_menu"
            ai_indicator = "🤖" if AI_AVAILABLE else ""
            response_text = (
                f"CON {ai_indicator} Financial USSD Platform\n"
                "1. Check Balance\n"
                "2. Send Money\n"
                "3. Pay Bills\n"
                "4. Buy Airtime\n"
                "5. AI Help\n"
                "0. Exit\n"
                "--\n"
                "Or type naturally!"
            )
        
        elif text == "1" or text.startswith("1*"):
            # Check balance flow
            if text == "1":
                session["step"] = "balance_confirm"
                response_text = (
                    "CON Check Balance\n"
                    "1. Savings Account\n"
                    "2. Current Account\n"
                    "0. Back"
                )
            elif text == "1*1":
                response_text = "END Your Savings Account balance is: $1,250.00"
                session["step"] = "main_menu"
            elif text == "1*2":
                response_text = "END Your Current Account balance is: $5,680.50"
                session["step"] = "main_menu"
            elif text == "1*0":
                session["step"] = "main_menu"
                response_text = (
                    "CON Financial USSD Platform\n"
                    "1. Check Balance\n"
                    "2. Send Money\n"
                    "3. Pay Bills\n"
                    "4. Buy Airtime\n"
                    "5. AI Help\n"
                    "0. Exit"
                )
            else:
                response_text = "END Invalid option. Please try again."
                session["step"] = "main_menu"
        
        elif text == "2" or text.startswith("2*"):
            # Send money flow
            if text == "2":
                session["step"] = "send_money"
                response_text = (
                    "CON Send Money\n"
                    "Enter recipient phone number:\n"
                    "(e.g., 263712345678)\n"
                    "0. Back"
                )
            elif text == "2*0":
                session["step"] = "main_menu"
                response_text = (
                    "CON Financial USSD Platform\n"
                    "1. Check Balance\n"
                    "2. Send Money\n"
                    "3. Pay Bills\n"
                    "4. Buy Airtime\n"
                    "5. AI Help\n"
                    "0. Exit"
                )
            else:
                response_text = "END Send Money feature coming soon. Thank you!"
                session["step"] = "main_menu"
        
        elif text == "3" or text.startswith("3*"):
            # Pay bills flow
            if text == "3":
                session["step"] = "pay_bills"
                response_text = (
                    "CON Pay Bills\n"
                    "1. Electricity\n"
                    "2. Water\n"
                    "3. Internet\n"
                    "0. Back"
                )
            elif text == "3*0":
                session["step"] = "main_menu"
                response_text = (
                    "CON Financial USSD Platform\n"
                    "1. Check Balance\n"
                    "2. Send Money\n"
                    "3. Pay Bills\n"
                    "4. Buy Airtime\n"
                    "5. AI Help\n"
                    "0. Exit"
                )
            elif text in ["3*1", "3*2", "3*3"]:
                response_text = "END Bill payment feature coming soon. Thank you!"
                session["step"] = "main_menu"
            else:
                response_text = "END Invalid option. Please try again."
                session["step"] = "main_menu"
        
        elif text == "4" or text.startswith("4*"):
            # Buy airtime
            if text == "4":
                response_text = (
                    "CON Buy Airtime\n"
                    "1. $1\n"
                    "2. $5\n"
                    "3. $10\n"
                    "4. Other amount\n"
                    "0. Back"
                )
            elif text == "4*0":
                session["step"] = "main_menu"
                response_text = (
                    "CON Financial USSD Platform\n"
                    "1. Check Balance\n"
                    "2. Send Money\n"
                    "3. Pay Bills\n"
                    "4. Buy Airtime\n"
                    "5. AI Help\n"
                    "0. Exit"
                )
            else:
                response_text = "END Airtime purchase feature coming soon."
                session["step"] = "main_menu"
        
        elif text == "5":
            # AI Help
            response_text = (
                "CON 🤖 AI Help\n"
                "Try saying things like:\n"
                "• 'check balance'\n"
                "• 'send 100 to 263712345678'\n"
                "• 'pay electricity bill'\n"
                "• 'buy airtime'\n"
                "0. Back"
            )
        
        else:
            # Unknown input - provide AI-assisted help
            logger.warning(f"Unknown USSD input: '{text}' from {phone_number}")
            ai_suggestion = ""
            if AI_AVAILABLE:
                ai_suggestion = "\n--\n🤖 Try: 'help' for AI assistance"
            response_text = (
                f"CON I didn't understand '{text}'{ai_suggestion}\n"
                "1. Check Balance\n"
                "2. Send Money\n"
                "3. Pay Bills\n"
                "4. Buy Airtime\n"
                "5. AI Help\n"
                "0. Exit"
            )
        
        # Store session
        _ussd_sessions[session_id] = session
        
        # Clean up old sessions (older than 5 minutes)
        current_time = time.time()
        expired_sessions = [
            sid for sid, s in _ussd_sessions.items()
            if current_time - s.get("last_activity", 0) > 300
        ]
        for sid in expired_sessions:
            del _ussd_sessions[sid]
        
        # Log response time and check for timeout risk
        elapsed_ms = (time.time() - start_time) * 1000
        if elapsed_ms > 5000:  # Warn if taking more than 5 seconds
            logger.warning(f"USSD slow response: {elapsed_ms:.2f}ms - {response_text[:50]}...")
        else:
            logger.info(f"USSD response: {elapsed_ms:.2f}ms, intent={intent}, conf={confidence:.2f}")
        
        # Return response
        return PlainTextResponse(response_text)
        
    except Exception as e:
        logger.error(f"USSD callback error: {e}")
        import traceback
        logger.error(traceback.format_exc())
        return PlainTextResponse("END Service temporarily unavailable. Please try again later.")


@router.post("/africastalking/sms")
async def at_sms_incoming(request: Request):
    """Handle incoming SMS from Africa's Talking."""
    try:
        form_data = await request.form()
        
        message_data = {
            "from": form_data.get("from"),
            "to": form_data.get("to"),
            "text": form_data.get("text"),
            "date": form_data.get("date"),
            "id": form_data.get("id"),
            "linkId": form_data.get("linkId"),
        }
        
        logger.info(f"Incoming SMS from {message_data['from']}: {message_data['text'][:50]}...")
        
        # TODO: Process incoming SMS (e.g., for 2FA, keywords)
        
        return {"status": "success"}
        
    except Exception as e:
        logger.error(f"SMS incoming error: {e}")
        raise HTTPException(status_code=500, detail="Internal error")


@router.post("/africastalking/sms/delivery")
async def at_sms_delivery(
    request: Request,
    x_at_signature: Optional[str] = Header(None, alias="X-AT-Signature"),
):
    """Handle SMS delivery receipt from Africa's Talking.
    
    Africa's Talking sends delivery receipts asynchronously after
    SMS messages are processed by carriers.
    
    Expected form data:
        - id: Message ID
        - status: Delivery status (Sent, Delivered, Failed, Rejected)
        - phoneNumber: Recipient phone number
        - networkCode: Mobile operator code
        - failureReason: Reason for failure (if applicable)
        - retryCount: Number of retry attempts
    
    Security:
        - Verify X-AT-Signature header for authenticity
        - Rate limit to prevent spam
        - Log all receipts for audit trail
    """
    try:
        form_data = await request.form()
        
        message_id = form_data.get("id", "")
        phone_number = form_data.get("phoneNumber", "")
        status = form_data.get("status", "")
        network_code = form_data.get("networkCode")
        failure_reason = form_data.get("failureReason")
        retry_count = form_data.get("retryCount", "0")
        
        logger.info(
            f"SMS delivery receipt: message={message_id}, "
            f"status={status}, phone={phone_number}"
        )
        
        # TODO: Verify signature if configured
        # await _verify_delivery_signature(x_at_signature, form_data)
        
        # Process receipt (simplified for testing)
        receipt = SmsDeliveryReceipt(
            message_id=message_id,
            phone_number=phone_number,
            status=status,
            network_code=network_code,
            failure_reason=failure_reason,
            retry_count=int(retry_count) if retry_count else 0,
            timestamp=datetime.now(timezone.utc),
            metadata={
                "signature": x_at_signature,
                "raw_data": dict(form_data),
            }
        )
        
        # TODO: Update message status in database
        # TODO: Emit event for analytics
        # TODO: Trigger workflows based on delivery status
        
        return {"status": "success", "message_id": message_id}
        
    except Exception as e:
        logger.error(f"SMS delivery receipt error: {e}")
        import traceback
        logger.error(traceback.format_exc())
        # Return 200 even on error to prevent retries
        return {"status": "error", "message": str(e)}


@router.post("/africastalking/whatsapp")
async def at_whatsapp_webhook(
    request: Request,
    x_at_signature: Optional[str] = Header(None, alias="X-AT-Signature"),
):
    """Handle WhatsApp webhook from Africa's Talking.
    
    Handles:
    - Incoming text messages
    - Incoming media messages
    - Interactive message responses (button clicks, list selections)
    - Message status updates (sent, delivered, read)
    """
    try:
        body = await request.json()
        
        entry = body.get("entry", [])
        for entry_item in entry:
            changes = entry_item.get("changes", [])
            for change in changes:
                value = change.get("value", {})
                
                # Handle messages
                messages = value.get("messages", [])
                for message in messages:
                    await _process_whatsapp_message(message)
                
                # Handle status updates
                statuses = value.get("statuses", [])
                for status in statuses:
                    await _process_whatsapp_status(status)
        
        return {"status": "success"}
        
    except Exception as e:
        logger.error(f"WhatsApp webhook error: {e}")
        raise HTTPException(status_code=500, detail="Internal error")


async def _process_whatsapp_message(message: Dict[str, Any]) -> None:
    """Process incoming WhatsApp message."""
    message_id = message.get("id")
    from_number = message.get("from")
    timestamp = message.get("timestamp")
    message_type = message.get("type")
    
    logger.info(f"WhatsApp message: type={message_type}, from={from_number}")
    
    if message_type == "text":
        text = message.get("text", {}).get("body", "")
        logger.info(f"Text message: {text[:50]}...")
        
        # Process with AI if available
        if AI_AVAILABLE:
            nlu_engine = _get_or_create_nlu_engine()
            if nlu_engine:
                try:
                    result = await nlu_engine.parse_intent(text=text)
                    logger.info(f"AI WhatsApp: intent={result.intent}, conf={result.confidence:.2f}")
                except Exception as e:
                    logger.warning(f"AI WhatsApp processing failed: {e}")
        
    elif message_type == "interactive":
        interactive = message.get("interactive", {})
        interactive_type = interactive.get("type")
        
        if interactive_type == "button_reply":
            button = interactive.get("button_reply", {})
            button_id = button.get("id")
            button_title = button.get("title")
            logger.info(f"Button click: id={button_id}, title={button_title}")
            
        elif interactive_type == "list_reply":
            selection = interactive.get("list_reply", {})
            row_id = selection.get("id")
            row_title = selection.get("title")
            logger.info(f"List selection: id={row_id}, title={row_title}")
    
    elif message_type in ["image", "document", "audio", "video"]:
        media = message.get(message_type, {})
        media_id = media.get("id")
        mime_type = media.get("mime_type")
        logger.info(f"Media message: type={message_type}, mime={mime_type}")


async def _process_whatsapp_status(status: Dict[str, Any]) -> None:
    """Process WhatsApp message status update."""
    message_id = status.get("id")
    status_type = status.get("status")  # sent, delivered, read, failed
    timestamp = status.get("timestamp")
    recipient_id = status.get("recipient_id")
    
    logger.info(
        f"WhatsApp status: message={message_id}, "
        f"status={status_type}, to={recipient_id}"
    )
    
    # TODO: Update message status in database
    # TODO: Emit analytics event


async def _verify_delivery_signature(
    signature: Optional[str],
    form_data: Dict[str, Any],
) -> bool:
    """Verify Africa's Talking delivery receipt signature.
    
    Africa's Talking signs delivery receipts with HMAC-SHA256.
    """
    import hmac
    import hashlib
    
    if not signature:
        return False
    
    # TODO: Get webhook secret from configuration
    webhook_secret = b"your-webhook-secret"
    
    # Build payload string from sorted form data
    payload = "&".join(f"{k}={v}" for k, v in sorted(form_data.items()))
    
    expected = hmac.new(
        webhook_secret,
        payload.encode(),
        hashlib.sha256,
    ).hexdigest()
    
    return hmac.compare_digest(signature, expected)
