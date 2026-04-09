"""Africa's Talking USSD Gateway Adapter.

Enterprise-grade adapter for Africa's Talking USSD platform.

Focus: Zimbabwe Mobile Networks (Econet, NetOne, Telecel)

Version: 1.0.0
Author: USSD Platform Team
"""

import logging
import time
from dataclasses import dataclass
from typing import Dict, Optional, Tuple
from uuid import UUID, uuid4

from ussd_ledger.application.commands.ussd import (
    CreateSessionCommand,
    CreateSessionHandler,
    ProcessUssdInputCommand,
    ProcessUssdInputHandler,
    TerminateSessionCommand,
    TerminateSessionHandler,
)
from ussd_ledger.domain.ports.unit_of_work import UnitOfWork
from ussd_ledger.domain.services.encryption import EncryptionService
from ussd_ledger.domain.ussd.enums import SessionTerminationReason
from ussd_ledger.domain.ussd.session import SessionResponse, UssdSession

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class AfricasTalkingUssdRequest:
    """Africa's Talking USSD request format.
    
    Attributes:
        session_id: Unique session identifier from AT
        phone_number: MSISDN in E.164 format (+263...)
        network_code: Mobile operator name
        service_code: USSD shortcode dialed
        text: Accumulated user input
    """
    session_id: str
    phone_number: str
    network_code: str
    service_code: str
    text: str
    
    @classmethod
    def from_dict(cls, data: Dict[str, str]) -> "AfricasTalkingUssdRequest":
        """Create from AT webhook payload."""
        return cls(
            session_id=data.get("sessionId", ""),
            phone_number=data.get("phoneNumber", ""),
            network_code=data.get("networkCode", ""),
            service_code=data.get("serviceCode", ""),
            text=data.get("text", ""),
        )


@dataclass(frozen=True)
class AfricasTalkingUssdResponse:
    """Africa's Talking USSD response format.
    
    Attributes:
        text: Response message text
        is_terminated: True to end session, False to continue
    """
    text: str
    is_terminated: bool
    
    def to_at_format(self) -> str:
        """Convert to AT response format (CON/END prefix)."""
        prefix = "END" if self.is_terminated else "CON"
        return f"{prefix} {self.text}"


class AfricasTalkingSessionMapper:
    """
    Maps Africa's Talking sessions to Kernel sessions.
    
    AT uses sessionId per USSD session (while user is in USSD session).
    Kernel uses session_id per logical session.
    
    This implementation uses in-memory storage with TTL.
    For production, replace with Redis-backed implementation.
    
    Attributes:
        max_mappings: Maximum number of concurrent mappings
        ttl_seconds: Time-to-live for inactive mappings
    """
    
    def __init__(self, max_mappings: int = 10000, ttl_seconds: int = 1800):
        self._mappings: Dict[str, UUID] = {}
        self._timestamps: Dict[str, float] = {}
        self._max_mappings = max_mappings
        self._ttl_seconds = ttl_seconds
        self._cleanup_counter = 0
    
    def _cleanup_expired(self) -> None:
        """Remove expired mappings to prevent memory leaks."""
        now = time.time()
        expired = [
            at_id for at_id, timestamp in self._timestamps.items()
            if now - timestamp > self._ttl_seconds
        ]
        for at_id in expired:
            self._remove_mapping(at_id)
        
        if expired:
            logger.debug(f"Cleaned up {len(expired)} expired session mappings")
    
    def _remove_mapping(self, at_session_id: str) -> None:
        """Remove session mapping."""
        self._mappings.pop(at_session_id, None)
        self._timestamps.pop(at_session_id, None)
    
    def get_or_create_kernel_session_id(
        self, 
        at_session_id: str,
        application_id: UUID
    ) -> Tuple[UUID, bool]:
        """
        Get existing or create new kernel session mapping.
        
        Args:
            at_session_id: AT session identifier
            application_id: Application UUID for namespacing
            
        Returns:
            Tuple of (kernel_session_id, is_new_session)
        """
        # Periodic cleanup (every 100 calls)
        self._cleanup_counter += 1
        if self._cleanup_counter >= 100:
            self._cleanup_expired()
            self._cleanup_counter = 0
        
        # Check existing mapping
        if at_session_id in self._mappings:
            self._timestamps[at_session_id] = time.time()
            return self._mappings[at_session_id], False
        
        # Handle capacity limits
        if len(self._mappings) >= self._max_mappings:
            self._cleanup_expired()
            if len(self._mappings) >= self._max_mappings:
                # Force remove oldest 10%
                sorted_items = sorted(self._timestamps.items(), key=lambda x: x[1])
                to_remove = sorted_items[:max(1, len(sorted_items) // 10)]
                for at_id, _ in to_remove:
                    self._remove_mapping(at_id)
                logger.warning("Session mapper at capacity, forced cleanup")
        
        # Create new mapping
        kernel_session_id = uuid4()
        self._mappings[at_session_id] = kernel_session_id
        self._timestamps[at_session_id] = time.time()
        
        logger.info(
            f"Created session mapping: AT:{at_session_id[:16]}... -> "
            f"Kernel:{kernel_session_id}"
        )
        return kernel_session_id, True
    
    def remove_mapping(self, at_session_id: str) -> None:
        """Remove session mapping when session ends."""
        if at_session_id in self._mappings:
            self._remove_mapping(at_session_id)
            logger.info(f"Removed session mapping: AT:{at_session_id[:16]}...")
    
    def get_mapping_count(self) -> int:
        """Get current number of active mappings."""
        return len(self._mappings)


class AfricasTalkingGatewayAdapter:
    """
    Enterprise-grade gateway adapter for Africa's Talking USSD.
    
    Bridges AT's USSD protocol with the kernel's session management.
    
    Zimbabwe Networks:
        - Econet Wireless (ECO)
        - NetOne (NET)
        - Telecel (TEL)
    
    Attributes:
        NETWORK_CODE_MAP: Maps AT network names to kernel codes
    """
    
    # Zimbabwe Mobile Network Operators
    NETWORK_CODE_MAP: Dict[str, str] = {
        "Econet": "ECO",
        "Econet Wireless": "ECO",
        "EconetWireless": "ECO",
        "NetOne": "NET",
        "Netone": "NET",
        "Telecel": "TEL",
        "Telecel Zimbabwe": "TEL",
        "TelecelZimbabwe": "TEL",
    }
    
    # Zimbabwe country code
    COUNTRY_CODE = "263"
    
    def __init__(
        self,
        unit_of_work: UnitOfWork,
        encryption_service: EncryptionService,
        application_id: UUID,
        session_mapper: Optional[AfricasTalkingSessionMapper] = None,
    ):
        """
        Initialize USSD gateway adapter.
        
        Args:
            unit_of_work: Database unit of work
            encryption_service: MSISDN encryption service
            application_id: Application identifier for RLS
            session_mapper: Optional custom session mapper
        """
        self.uow = unit_of_work
        self.encryption = encryption_service
        self.application_id = application_id
        self.session_mapper = session_mapper or AfricasTalkingSessionMapper()
        
        # Command handlers
        self.create_handler = CreateSessionHandler(unit_of_work, encryption_service)
        self.process_handler = ProcessUssdInputHandler(unit_of_work)
        self.terminate_handler = TerminateSessionHandler(unit_of_work)
        
        logger.debug(f"USSD Adapter initialized for app:{application_id}")
    
    async def handle_ussd_request(
        self,
        at_request: AfricasTalkingUssdRequest
    ) -> AfricasTalkingUssdResponse:
        """
        Handle Africa's Talking USSD request.
        
        This is the main entry point for AT USSD callbacks.
        
        Args:
            at_request: Parsed AT USSD request
            
        Returns:
            AT-formatted response
        """
        logger.info(
            f"USSD Request: session={at_request.session_id[:16]}..., "
            f"phone={self._mask_phone(at_request.phone_number)}, "
            f"network={at_request.network_code}"
        )
        
        # Get or create kernel session
        kernel_session_id, is_new = self.session_mapper.get_or_create_kernel_session_id(
            at_request.session_id,
            self.application_id
        )
        
        try:
            if is_new:
                response = await self._create_new_session(at_request, kernel_session_id)
            else:
                response = await self._process_existing_session(
                    at_request, kernel_session_id
                )
            
            return response
            
        except Exception as e:
            logger.exception(f"Error handling USSD request: {e}")
            return AfricasTalkingUssdResponse(
                text="System error. Please try again later.",
                is_terminated=True
            )
    
    async def _create_new_session(
        self,
        at_request: AfricasTalkingUssdRequest,
        kernel_session_id: UUID
    ) -> AfricasTalkingUssdResponse:
        """Create new USSD session."""
        msisdn = self._normalize_phone_number(at_request.phone_number)
        operator_code = self._map_network_code(at_request.network_code)
        
        command = CreateSessionCommand(
            msisdn=msisdn,
            shortcode=at_request.service_code,
            application_id=self.application_id,
            operator_code=operator_code,
            network_operator=at_request.network_code,
            device_type="feature_phone",
            language_code="en",  # Zimbabwe default
        )
        
        session = await self.create_handler.handle(command)
        
        # Handle initial input if present
        user_input = at_request.text.strip()
        if user_input:
            process_command = ProcessUssdInputCommand(
                session_id=session.session_id,
                user_input=user_input,
                application_id=self.application_id,
            )
            response = await self.process_handler.handle(process_command)
            return self._format_kernel_response(response, session)
        
        return AfricasTalkingUssdResponse(
            text=self._format_welcome_menu(),
            is_terminated=False
        )
    
    async def _process_existing_session(
        self,
        at_request: AfricasTalkingUssdRequest,
        kernel_session_id: UUID
    ) -> AfricasTalkingUssdResponse:
        """Process input for existing session."""
        user_input = self._extract_last_input(at_request.text)
        
        if not user_input:
            return AfricasTalkingUssdResponse(
                text="Please enter your choice:",
                is_terminated=False
            )
        
        # Check termination commands
        if user_input.upper() in ("0", "00", "EXIT", "QUIT"):
            return await self._terminate_session(
                kernel_session_id, 
                at_request.session_id,
                SessionTerminationReason.USER_ENDED
            )
        
        # Process input
        command = ProcessUssdInputCommand(
            session_id=kernel_session_id,
            user_input=user_input,
            application_id=self.application_id,
        )
        
        try:
            response = await self.process_handler.handle(command)
            
            if response.terminate_session:
                return await self._terminate_session(
                    kernel_session_id,
                    at_request.session_id,
                    SessionTerminationReason.COMPLETED
                )
            
            return self._format_kernel_response(response)
            
        except Exception as e:
            logger.exception(f"Error processing input: {e}")
            return AfricasTalkingUssdResponse(
                text="Invalid input. Please try again.",
                is_terminated=False
            )
    
    async def _terminate_session(
        self,
        kernel_session_id: UUID,
        at_session_id: str,
        reason: SessionTerminationReason
    ) -> AfricasTalkingUssdResponse:
        """Terminate session."""
        command = TerminateSessionCommand(
            session_id=kernel_session_id,
            reason=reason,
            application_id=self.application_id,
        )
        
        try:
            await self.terminate_handler.handle(command)
        except Exception as e:
            logger.warning(f"Error terminating session: {e}")
        
        self.session_mapper.remove_mapping(at_session_id)
        
        return AfricasTalkingUssdResponse(
            text="Thank you for using our service. Goodbye!",
            is_terminated=True
        )
    
    def _normalize_phone_number(self, phone_number: str) -> str:
        """
        Normalize phone number to E.164 format.
        
        Zimbabwe formats:
            - +263712345678 (international)
            - 0712345678 (local)
            - 263712345678 (without +)
        """
        cleaned = phone_number.replace(" ", "").replace("-", "").replace(".", "")
        
        if cleaned.startswith("+"):
            return cleaned
        
        if cleaned.startswith("0"):
            return f"+{self.COUNTRY_CODE}{cleaned[1:]}"
        
        if cleaned.startswith(self.COUNTRY_CODE):
            return f"+{cleaned}"
        
        # Assume it's a local number without prefix
        return f"+{self.COUNTRY_CODE}{cleaned}"
    
    def _map_network_code(self, network_code: str) -> str:
        """Map AT network name to kernel operator code."""
        normalized = network_code.strip()
        return self.NETWORK_CODE_MAP.get(normalized, normalized.upper())
    
    def _extract_last_input(self, text: str) -> str:
        """
        Extract last input from accumulated AT text.
        
        AT accumulates: "1" -> "1*2" -> "1*2*3"
        Returns: "1", then "2", then "3"
        """
        if not text:
            return ""
        
        parts = text.split("*")
        return parts[-1].strip() if parts else ""
    
    def _format_welcome_menu(self) -> str:
        """Format welcome menu."""
        return (
            "Welcome to Mobile Banking\n"
            "1. Check Balance\n"
            "2. Send Money\n"
            "3. Buy Airtime\n"
            "4. Pay Bills\n"
            "0. Exit"
        )
    
    def _format_kernel_response(
        self, 
        response: SessionResponse,
        session: Optional[UssdSession] = None
    ) -> AfricasTalkingUssdResponse:
        """Format kernel response to AT format."""
        is_terminated = response.terminate_session
        text = response.text
        
        if not is_terminated:
            text += "\n\n0. Exit"
        
        return AfricasTalkingUssdResponse(
            text=text,
            is_terminated=is_terminated
        )
    
    @staticmethod
    def _mask_phone(phone: str) -> str:
        """Mask phone number for logging."""
        if len(phone) > 4:
            return phone[:4] + "****" + phone[-4:]
        return "****"
