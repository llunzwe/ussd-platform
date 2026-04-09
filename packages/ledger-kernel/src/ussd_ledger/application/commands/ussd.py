"""
================================================================================
MODULE: ussd_commands
PURPOSE: CQRS Command handlers for USSD session management with enterprise-grade
         security, device fingerprinting, fraud detection, and audit logging.
         Implements write-side operations for USSD Session aggregate.
SCOPE: ISO 27001, PCI DSS 4.0, GDPR, SOC 2 Type II, NIST Cybersecurity Framework
AUTHOR: USSD Platform Team
VERSION: 1.0.0
DATE: 2026-04-08
REVIEW CYCLE: Quarterly

DEPENDENCIES:
    - ussd_ledger.domain.ussd.session (Session aggregate)
    - ussd_ledger.domain.ussd.device_fingerprint (Device tracking)
    - ussd_ledger.domain.services.encryption (Encryption services)
    - ussd_ledger.domain.ports.unit_of_work (Unit of Work pattern)

SECURITY CLASSIFICATION: Internal/Confidential
================================================================================

USSD Session Management:
- Session creation with encryption and device fingerprinting
- Input processing with fraud detection
- Session termination with audit logging
- PIN verification with attempt tracking

All commands enforce:
- RLS context via application_id
- MSISDN encryption
- Hash chain integrity
- Security event logging
- GDPR-compliant data handling
"""

from dataclasses import dataclass
from typing import Optional
from uuid import UUID

from ussd_ledger.domain.events.ussd import (
    PinLocked,
    PinVerificationFailed,
    SessionCreated,
    SessionFraudDetected,
    SessionInputReceived,
    SessionNavigated,
    SessionTerminated,
    SimSwapDetected,
)
from ussd_ledger.domain.exceptions.ussd import (
    DeviceBlacklisted,
    FraudDetectedException,
    MaxSessionsExceeded,
    PinLocked,
    PinNotSetError,
    PinVerificationFailed,
    SessionExpiredException,
    SessionNotFound,
    SimSwapDetectedException,
    VelocityLimitExceeded,
)
from ussd_ledger.domain.ports.unit_of_work import UnitOfWork
from ussd_ledger.domain.services.encryption import EncryptionService, HashService
from ussd_ledger.domain.ussd.device_fingerprint import DeviceFingerprint, SessionHistoryEntry
from ussd_ledger.domain.ussd.enums import (
    EventSeverity,
    EventType,
    SessionStatus,
    SessionTerminationReason,
)
from ussd_ledger.domain.ussd.session import SessionResponse, UssdSession


@dataclass
class CreateSessionCommand:
    """
    Command to create a USSD session with enterprise security.
    
    Architecture Pattern: CQRS Command - Write-side operation
    ISO 27001: A.9.4.2 - Secure log-on, A.12.4 - Logging and monitoring
    PCI DSS 4.0: Requirement 10.3 - Audit trail coverage
    GDPR: Article 6 - Lawful processing, Article 32 - Security of processing
    
    Attributes:
        msisdn: Mobile number (E.164 format) - PII, encrypted at rest
        shortcode: USSD short code dialed by user
        application_id: Tenant/application identifier for multi-tenancy (RLS)
        operator_code: Mobile network operator code
        network_operator: Network operator name
        device_type: Device classification (feature_phone, smartphone, etc.)
        language_code: ISO 639-1 language code for localization
        country_code: ISO 3166-1 alpha-2 country code
        source_ip: Client IP address for geo-location and fraud detection
        imsi: International Mobile Subscriber Identity (hashed, not stored)
        imei: International Mobile Equipment Identity (hashed, not stored)
        sim_serial: SIM card serial number (hashed, not stored)
        max_sessions_per_msisdn: Limit concurrent sessions per MSISDN
        network_timeout_minutes: Network-level session timeout
        application_timeout_minutes: Application-level session timeout
        absolute_timeout_minutes: Maximum session duration regardless of activity
    
    Security Controls:
        - Device identifiers are hashed (SHA-256), never stored raw
        - MSISDN is encrypted at rest with AES-256-GCM
        - Session limits prevent resource exhaustion attacks
        - Velocity checks on device fingerprint
        - SIM swap detection
    
    Privacy Considerations:
        - MSISDN is PII under GDPR
        - IMSI/IMEI are device identifiers under GDPR
        - Consent should be obtained for tracking
        - Data retention per privacy policy
    
    Example:
        >>> command = CreateSessionCommand(
        ...     msisdn="+1234567890",
        ...     shortcode="*123#",
        ...     application_id=app_uuid,
        ...     operator_code="TELCO001",
        ...     device_type="feature_phone",
        ...     language_code="en",
        ...     country_code="US",
        ...     source_ip="192.168.1.1",
        ...     imsi="310150123456789",
        ...     imei="356938035643809",
        ...     max_sessions_per_msisdn=1,
        ... )
    
    Audit Trail:
        - 2026-04-08: Enhanced documentation with compliance tags (USSD Platform Team)
    """
    
    msisdn: str
    shortcode: str
    application_id: UUID
    operator_code: Optional[str] = None
    network_operator: Optional[str] = None
    device_type: str = "feature_phone"
    language_code: str = "en"
    country_code: Optional[str] = None
    source_ip: Optional[str] = None
    
    # Device identifiers (will be hashed - never stored in plaintext)
    imsi: Optional[str] = None
    imei: Optional[str] = None
    sim_serial: Optional[str] = None
    
    # Security limits for session management
    max_sessions_per_msisdn: int = 1
    network_timeout_minutes: int = 2
    application_timeout_minutes: int = 5
    absolute_timeout_minutes: int = 15


class CreateSessionHandler:
    """
    Command handler for CreateSessionCommand with enterprise security.
    
    Architecture Pattern: CQRS Command Handler with Unit of Work
    ISO 27001: A.9.4.2 - Secure log-on, A.12.4 - Logging and monitoring
    PCI DSS 4.0: Requirement 10.3 - Audit trail coverage
    GDPR: Article 32 - Security of processing
    NIST CSF: PR.AC - Access Control, PR.PT - Protective Technology
    
    Responsibilities:
        - Generate cryptographic hashes for PII lookup
        - Enforce session limits per MSISDN
        - Create/maintain device fingerprints
        - Check device blacklist and velocity limits
        - Detect SIM swap attacks
        - Link to existing account if found
        - Create USSD session aggregate
        - Encrypt sensitive data at rest
        - Log security events
    
    Security Pipeline:
        1. Hash MSISDN for database lookup (no plaintext storage)
        2. Check max sessions per MSISDN (prevent DoS)
        3. Generate device hash from IMSI/IMEI/SIM
        4. Get or create device fingerprint
        5. Check device blacklist (known fraud devices)
        6. Check velocity limits (rapid session creation)
        7. Detect SIM swap (IMSI change detection)
        8. Find existing account by MSISDN
        9. Get previous session hash for chain integrity
        10. Create and save session with encryption
        11. Log security event
    
    Attributes:
        unit_of_work: UnitOfWork instance for transaction management
        _encryption: EncryptionService for data protection
        _hash: HashService for PII hashing
    
    Thread Safety: No
    State Management: Stateless
    
    Example:
        >>> uow = SQLUnitOfWork(connection_pool)
        >>> encryption = EncryptionService(key_manager)
        >>> handler = CreateSessionHandler(uow, encryption)
        >>> session = await handler.handle(command)
        >>> print(f"Session created: {session.session_id}")
    
    Audit Trail:
        - 2026-04-08: Enhanced documentation with compliance tags (USSD Platform Team)
    """
    
    def __init__(
        self,
        unit_of_work: UnitOfWork,
        encryption_service: EncryptionService,
    ) -> None:
        """
        Initialize handler with dependencies.
        
        Args:
            unit_of_work: UnitOfWork implementation for transaction management
            encryption_service: EncryptionService for data protection
        """
        self.unit_of_work = unit_of_work
        self._encryption = encryption_service
        self._hash = HashService()
    
    async def handle(self, command: CreateSessionCommand) -> UssdSession:
        """
        Execute create session command with full security pipeline.
        
        Security Pipeline Details:
            
            1. MSISDN Hash Generation:
               - SHA-256 hash of normalized MSISDN
               - Used for database lookups without storing plaintext
               - One-way hash prevents MSISDN recovery
            
            2. Session Limit Check:
               - Prevents resource exhaustion attacks
               - Configurable per-application limit
               - Returns MaxSessionsExceeded if exceeded
            
            3. Device Fingerprinting:
               - Combines IMSI + IMEI + SIM serial
               - Identifies returning devices
               - Tracks device behavior patterns
            
            4. Blacklist Check:
               - Blocks known fraudulent devices
               - Manual admin or automated fraud flagging
               - Raises DeviceBlacklisted exception
            
            5. Velocity Checks:
               - Session creation rate limiting
               - Geographic impossibility detection
               - Raises VelocityLimitExceeded if violated
            
            6. SIM Swap Detection:
               - Detects IMSI changes for same device
               - Indicates potential account takeover
               - Raises SimSwapDetectedException
        
        ISO 27001: A.9.4.2 - Secure log-on procedures
        GDPR: Article 32 - Security of processing
        
        Args:
            command: CreateSessionCommand with session parameters
        
        Returns:
            UssdSession: Created USSD session aggregate
        
        Raises:
            MaxSessionsExceeded: If MSISDN has too many active sessions
            DeviceBlacklisted: If device is on fraud blacklist
            VelocityLimitExceeded: If device velocity limits violated
            SimSwapDetectedException: If SIM swap detected
            EncryptionError: If encryption operation fails
        
        Example:
            >>> try:
            ...     session = await handler.handle(command)
            ...     print(f"Session ID: {session.session_id}")
            ... except DeviceBlacklisted as e:
            ...     print(f"Device blocked: {e.reason}")
            ... except SimSwapDetectedException as e:
            ...     print(f"SIM swap detected: {e.device_fingerprint_id}")
        
        Audit Trail:
            - 2026-04-08: Enhanced documentation (USSD Platform Team)
        """
        # Generate MSISDN hash for lookups
        msisdn_hash = self._hash.generate_msisdn_hash(command.msisdn)
        
        async with self.unit_of_work as uow:
            # 1. Check max sessions for MSISDN
            active_count = await uow.sessions.count_active_by_msisdn_hash(
                msisdn_hash,
                command.application_id,
            )
            if active_count >= command.max_sessions_per_msisdn:
                raise MaxSessionsExceeded(command.msisdn, command.max_sessions_per_msisdn)
            
            # 2. Get or create device fingerprint
            device_hash = self._hash.generate_device_hash(
                command.imsi,
                command.imei,
                command.sim_serial,
            )
            
            device_fingerprint = None
            device_fingerprint_id = None
            
            if device_hash:
                device_fingerprint = await uow.device_fingerprints.get_by_device_hash(device_hash)
                
                if device_fingerprint:
                    # Check blacklist
                    if device_fingerprint.is_blacklisted:
                        raise DeviceBlacklisted(
                            str(device_fingerprint.fingerprint_id),
                            device_fingerprint.blacklist_reason,
                        )
                    
                    # Check velocity limits
                    velocity_check = device_fingerprint.check_velocity_limits()
                    if velocity_check["exceeds_limits"]:
                        raise VelocityLimitExceeded(
                            velocity_check["violations"][0],
                            getattr(device_fingerprint.velocity_metrics, velocity_check["violations"][0], 0),
                            getattr(device_fingerprint, f"max_{velocity_check['violations'][0]}", 10),
                        )
                    
                    # Check for SIM swap
                    sim_swap = device_fingerprint.detect_sim_swap(
                        command.imsi,
                        command.imei,
                        command.sim_serial,
                    )
                    
                    if sim_swap:
                        await uow.device_fingerprints.save(device_fingerprint)
                        raise SimSwapDetectedException(
                            str(device_fingerprint.fingerprint_id)
                        )
                    
                    device_fingerprint_id = device_fingerprint.fingerprint_id
                else:
                    # Create new fingerprint
                    device_fingerprint = DeviceFingerprint.create(
                        imsi=command.imsi,
                        imei=command.imei,
                        sim_serial=command.sim_serial,
                        device_type=command.device_type,
                        msisdn=command.msisdn,
                    )
                    await uow.device_fingerprints.save(device_fingerprint)
                    device_fingerprint_id = device_fingerprint.fingerprint_id
            
            # 3. Find account by MSISDN
            account = await uow.accounts.get_by_msisdn(
                command.msisdn,
                command.application_id,
            )
            
            # 4. Get previous session hash for chain
            previous_session_hash = None
            last_session = await uow.sessions.get_last_by_msisdn_hash(msisdn_hash)
            if last_session:
                previous_session_hash = last_session.session_hash
            
            # 5. Create session
            session = UssdSession.create(
                msisdn=command.msisdn,
                shortcode=command.shortcode,
                application_id=command.application_id,
                operator_code=command.operator_code,
                device_type=command.device_type,
                language_code=command.language_code,
                network_operator=command.network_operator,
                country_code=command.country_code,
                device_fingerprint=device_hash,
                imsi_hash=self._hash.sha256(command.imsi) if command.imsi else None,
                imei_hash=self._hash.sha256(command.imei) if command.imei else None,
                sim_serial_hash=self._hash.sha256(command.sim_serial) if command.sim_serial else None,
                source_ip=command.source_ip,
                previous_session_hash=previous_session_hash,
                network_timeout_minutes=command.network_timeout_minutes,
                application_timeout_minutes=command.application_timeout_minutes,
                absolute_timeout_minutes=command.absolute_timeout_minutes,
            )
            
            session.device_fingerprint_id = device_fingerprint_id
            
            # Link account if found
            if account:
                session.link_account(account.account_id)
            
            # 6. Save session with encryption
            await uow.sessions.save(session, command.application_id)
            
            # 7. Log security event
            await uow.session_events.add_event(
                session_id=session.session_id,
                event_type=EventType.SESSION_CREATED,
                event_severity=EventSeverity.INFO,
                event_description="New USSD session created",
                event_data={
                    "device_type": command.device_type,
                    "country_code": command.country_code,
                    "operator_code": command.operator_code,
                },
            )
            
            await uow.commit()
            uow.publish_events()
            
            return session


@dataclass
class ProcessUssdInputCommand:
    """Command to process USSD input with security checks."""
    
    session_id: UUID
    user_input: str
    application_id: UUID
    processing_time_ms: Optional[int] = None


class ProcessUssdInputHandler:
    """
    Command handler for ProcessUssdInputCommand with fraud detection.
    
    Architecture Pattern: CQRS Command Handler with Unit of Work
    ISO 27001: A.12.4 - Logging and monitoring, A.12.2 - Malware protection
    PCI DSS 4.0: Requirement 10.3 - Audit trail coverage
    GDPR: Article 32 - Security of processing
    
    Responsibilities:
        - Load session with Row-Level Security (RLS) context
        - Validate session is active and not expired
        - Check fraud score and suspicion flags
        - Process user input through session aggregate
        - Record interaction history (PII-safe)
        - Persist session state
        - Return formatted response
    
    Security Controls:
        - RLS enforced via application_id parameter
        - PIN inputs never logged (digit check)
        - Session expiration enforced
        - Fraud detection on suspicious sessions
        - Input sanitization before processing
    
    Privacy Controls:
        - Digit-only inputs (PINs) excluded from history
        - Only menu state and non-sensitive data logged
        - GDPR-compliant data minimization
    
    Attributes:
        unit_of_work: UnitOfWork instance for transaction management
    
    Thread Safety: No
    State Management: Stateless
    
    Audit Trail:
        - 2026-04-08: Enhanced documentation with compliance tags (USSD Platform Team)
    """
    
    def __init__(self, unit_of_work: UnitOfWork) -> None:
        """
        Initialize handler with Unit of Work.
        
        Args:
            unit_of_work: UnitOfWork implementation for transaction management
        """
        self.unit_of_work = unit_of_work
    
    async def handle(self, command: ProcessUssdInputCommand) -> SessionResponse:
        """
        Execute process USSD input command with security checks.
        
        Security Pipeline:
            1. Load session with RLS (application_id scope)
            2. Validate session can accept input:
               - Check suspicion flags (fraud detection)
               - Check expiration (timeout enforcement)
               - Check active status
            3. Process input through session aggregate
            4. Record history (PII-safe):
               - Never log digit-only inputs (PINs)
               - Log menu navigation
               - Log system responses
            5. Persist session state
            6. Publish events
        
        PIN Security:
            - command.user_input.isdigit() check prevents PIN logging
            - Only non-digit inputs recorded in history
            - PIN verification handled separately by VerifyPinHandler
        
        ISO 27001: A.12.4.1 - Event logging
        PCI DSS 4.0: Requirement 3.4 - Protect stored cardholder data (extends to PINs)
        
        Args:
            command: ProcessUssdInputCommand with session_id, user_input,
                    application_id, processing_time_ms
        
        Returns:
            SessionResponse: Formatted response for USSD gateway
        
        Raises:
            SessionNotFound: If session_id does not exist or wrong application
            FraudDetectedException: If session flagged as suspicious
            SessionExpiredException: If session has timed out
        
        Example:
            >>> command = ProcessUssdInputCommand(
            ...     session_id=session_uuid,
            ...     user_input="1",  # Menu selection
            ...     application_id=app_uuid,
            ...     processing_time_ms=150
            ... )
            >>> response = await handler.handle(command)
            >>> print(f"Response: {response.text}")
        
        Audit Trail:
            - 2026-04-08: Enhanced documentation (USSD Platform Team)
        """
        async with self.unit_of_work as uow:
            # 1. Load session
            session = await uow.sessions.get_by_id(
                command.session_id,
                command.application_id,
            )
            
            if not session:
                raise SessionNotFound(str(command.session_id))
            
            # 2. Check if session can accept input
            if not session.can_accept_input():
                if session.is_suspicious:
                    raise FraudDetectedException(
                        str(session.session_id),
                        session.suspicion_reason or "Session flagged as suspicious",
                        session.fraud_score,
                    )
                
                if session.is_expired():
                    session.terminate(SessionTerminationReason.AUTO_TIMEOUT)
                    await uow.sessions.save(session, command.application_id)
                    await uow.commit()
                    raise SessionExpiredException(str(session.session_id))
                
                raise SessionNotFound(str(command.session_id))
            
            # 3. Process input
            response = session.process_input(
                command.user_input,
                processing_time_ms=command.processing_time_ms,
            )
            
            # 4. Record history
            from ussd_ledger.domain.ussd.device_fingerprint import SessionHistoryEntry
            
            history_entry = SessionHistoryEntry(
                session_id=session.session_id,
                interaction_type="INPUT",
                # SECURITY: Never log digit inputs (PINs) - only log non-digit text
                user_input=None if command.user_input.isdigit() else response.text,
                input_type="PIN" if session.context.menu_state in ("PIN_INPUT", "PIN_CONFIRM") else "TEXT",
                system_response=response.text,
                processing_time_ms=command.processing_time_ms,
            )
            await uow.session_history.add_entry(history_entry)
            
            # 5. Save session
            await uow.sessions.save(session, command.application_id)
            await uow.commit()
            uow.publish_events()
            
            return response


@dataclass
class NavigateSessionCommand:
    """Command to navigate between menu states."""
    
    session_id: UUID
    to_menu: str
    navigation_action: str = "NEXT"  # NEXT, BACK, HOME, END
    user_input: Optional[str] = None
    application_id: Optional[UUID] = None


class NavigateSessionHandler:
    """
    Command handler for NavigateSessionCommand.
    
    Architecture Pattern: CQRS Command Handler with Unit of Work
    ISO 27001: A.12.4 - Logging and monitoring
    PCI DSS 4.0: Requirement 10.3 - Audit trail coverage
    
    Responsibilities:
        - Load session with RLS context
        - Validate session is active
        - Execute menu navigation (NEXT, BACK, HOME, END)
        - Record navigation history
        - Persist session state
        - Return navigation response
    
    Navigation Actions:
        - NEXT: Forward to specified menu
        - BACK: Return to previous menu
        - HOME: Return to main menu
        - END: Terminate session
    
    Attributes:
        unit_of_work: UnitOfWork instance for transaction management
    
    Thread Safety: No
    State Management: Stateless
    
    Audit Trail:
        - 2026-04-08: Enhanced documentation with compliance tags (USSD Platform Team)
    """
    
    def __init__(self, unit_of_work: UnitOfWork) -> None:
        """
        Initialize handler with Unit of Work.
        
        Args:
            unit_of_work: UnitOfWork implementation for transaction management
        """
        self.unit_of_work = unit_of_work
    
    async def handle(self, command: NavigateSessionCommand) -> SessionResponse:
        """
        Execute session navigation command.
        
        Navigation Flow:
            1. Load session with RLS (application_id scope)
            2. Validate session is active (not expired)
            3. Record current menu state (for history)
            4. Execute navigation via session.navigate_to()
            5. Record navigation history entry
            6. Persist session state
            7. Return formatted response
        
        ISO 27001: A.12.4.1 - Event logging
        
        Args:
            command: NavigateSessionCommand with session_id, to_menu,
                    navigation_action, user_input, application_id
        
        Returns:
            SessionResponse: Formatted navigation response
        
        Raises:
            SessionNotFound: If session_id does not exist
            SessionExpiredException: If session has timed out
        
        Example:
            >>> command = NavigateSessionCommand(
            ...     session_id=session_uuid,
            ...     to_menu="TRANSFER_AMOUNT",
            ...     navigation_action="NEXT",
            ...     user_input="1",
            ...     application_id=app_uuid
            ... )
            >>> response = await handler.handle(command)
        
        Audit Trail:
            - 2026-04-08: Enhanced documentation (USSD Platform Team)
        """
        async with self.unit_of_work as uow:
            session = await uow.sessions.get_by_id(
                command.session_id,
                command.application_id,
            )
            
            if not session:
                raise SessionNotFound(str(command.session_id))
            
            if not session.is_active():
                raise SessionExpiredException(str(command.session_id))
            
            # Perform navigation
            from_menu = session.context.menu_state
            session.navigate_to(command.to_menu, command.navigation_action)
            
            # Record history
            from ussd_ledger.domain.ussd.device_fingerprint import SessionHistoryEntry
            
            history_entry = SessionHistoryEntry(
                session_id=session.session_id,
                interaction_type="NAVIGATE",
                from_menu=from_menu,
                to_menu=command.to_menu,
                navigation_action=command.navigation_action,
                user_input=command.user_input,
            )
            await uow.session_history.add_entry(history_entry)
            
            # Save session
            await uow.sessions.save(session, command.application_id)
            await uow.commit()
            
            return SessionResponse(
                text=f"Navigated to {command.to_menu}",
                session_status=session.status,
                current_state=session.context.menu_state,
            )


@dataclass
class VerifyPinCommand:
    """Command to verify PIN in USSD session."""
    
    session_id: UUID
    pin: str
    account_id: UUID
    application_id: UUID


class VerifyPinHandler:
    """
    Command handler for VerifyPinCommand with attempt tracking and lockout.
    
    Architecture Pattern: CQRS Command Handler with Unit of Work
    ISO 27001: A.9.4.2 - Secure log-on, A.9.4.3 - Password management
    PCI DSS 4.0: Requirement 8.3.5 - Account lockout mechanism
    GDPR: Article 32 - Security of processing
    NIST CSF: PR.AC-7 - Authentication attempts limit
    
    Responsibilities:
        - Load session with RLS context
        - Load account and PIN data securely
        - Verify PIN with secure comparison (timing-safe)
        - Track failed attempts
        - Lock account after max attempts (brute force protection)
        - Log security events
        - Reset attempts on successful verification
    
    Security Controls:
        - MAX_ATTEMPTS: Maximum failed attempts before lockout (default: 3)
        - LOCKOUT_MINUTES: Duration of account lockout (default: 30)
        - Timing-safe comparison prevents timing attacks
        - Failed attempts persisted to database
        - Security events logged for audit
    
    PIN Requirements:
        - Minimum 4 digits
        - Maximum 12 digits
        - Hashed with bcrypt/argon2 (slow hash)
        - Salt unique per account
    
    Attributes:
        unit_of_work: UnitOfWork instance for transaction management
    
    Thread Safety: No
    State Management: Stateless
    
    Audit Trail:
        - 2026-04-08: Enhanced documentation with compliance tags (USSD Platform Team)
    """
    
    def __init__(self, unit_of_work: UnitOfWork) -> None:
        """
        Initialize handler with Unit of Work.
        
        Args:
            unit_of_work: UnitOfWork implementation for transaction management
        """
        self.unit_of_work = unit_of_work
    
    async def handle(self, command: VerifyPinCommand) -> bool:
        """
        Execute PIN verification with attempt tracking and lockout.
        
        Verification Flow:
            1. Load session with RLS context
            2. Load account by ID
            3. Fetch PIN data from secure repository
            4. Check if PIN is set (reject if not)
            5. Verify PIN with secure comparison
            6. If valid: reset attempts, log success, return True
            7. If invalid: increment attempts, check lockout, log failure
            8. Persist state changes
        
        Lockout Logic:
            - After MAX_ATTEMPTS failures: lock for LOCKOUT_MINUTES
            - During lockout: all attempts rejected with PinLockedError
            - Lockout persists until duration expires
        
        Security Logging:
            - PIN_VERIFIED: Successful verification (INFO)
            - PIN_VERIFICATION_FAILED: Failed attempt (WARNING)
            - PIN_LOCKED: Account locked (ERROR)
            - PIN_NOT_SET: Verification attempted but no PIN set (WARNING)
        
        ISO 27001: A.9.4.2 - Secure log-on procedures
        PCI DSS 4.0: Requirement 8.3.5 - Account lockout mechanism
        NIST CSF: PR.AC-7 - Limit unsuccessful authentication attempts
        
        Args:
            command: VerifyPinCommand with session_id, pin, account_id,
                    application_id
        
        Returns:
            bool: True if PIN verification successful
        
        Raises:
            SessionNotFound: If session_id does not exist
            PinNotSetError: If account has no PIN configured
            PinLockedError: If account is locked due to failed attempts
            PinVerificationFailed: If PIN is incorrect (attempts remaining included)
        
        Example:
            >>> command = VerifyPinCommand(
            ...     session_id=session_uuid,
            ...     pin="1234",
            ...     account_id=account_uuid,
            ...     application_id=app_uuid
            ... )
            >>> try:
            ...     success = await handler.handle(command)
            ...     print("PIN verified!")
            ... except PinLockedError as e:
            ...     print(f"Account locked until: {e.locked_until}")
            ... except PinVerificationFailed as e:
            ...     print(f"Invalid PIN. {e.attempts_remaining} attempts left")
        
        Audit Trail:
            - 2026-04-08: Enhanced documentation (USSD Platform Team)
        """
        async with self.unit_of_work as uow:
            session = await uow.sessions.get_by_id(
                command.session_id,
                command.application_id,
            )
            
            if not session:
                raise SessionNotFound(str(command.session_id))
            
            # Get account for PIN hash
            account = await uow.accounts.get_by_id(command.account_id)
            if not account:
                raise SessionNotFound(f"Account {command.account_id}")
            
            # Get PIN data from secure repository
            from ussd_ledger.domain.services.pin_service import PinService, PinRepository
            
            pin_repo = PinRepository(uow.connection_pool if hasattr(uow, 'connection_pool') else None)
            pin_service = PinService()
            
            # Fetch PIN data from database
            pin_data = await pin_repo.get_pin_data(command.account_id)
            
            if not pin_data:
                raise SessionNotFound(f"Account {command.account_id}")
            
            if not pin_data.get("pin_hash"):
                # PIN not set - log and reject
                await uow.session_events.add_event(
                    session_id=session.session_id,
                    event_type=EventType.PIN_NOT_SET,
                    event_severity=EventSeverity.WARNING,
                    event_description="PIN verification attempted but PIN not set",
                )
                await uow.commit()
                raise PinNotSetError()
            
            # Verify PIN with security service
            result = pin_service.verify_pin(
                provided_pin=command.pin,
                stored_hash=pin_data["pin_hash"],
                salt=pin_data["pin_salt"],
                account_id=command.account_id,
                attempts=pin_data["attempts"],
                locked_until=pin_data["locked_until"],
            )
            
            try:
                # Raise appropriate exception if invalid
                result.raise_if_invalid()
                
                # Success: Reset attempts in database
                await pin_repo.reset_attempts(command.account_id)
                
                # Update session
                session.verify_pin_success()
                
                # Log success
                await uow.session_events.add_event(
                    session_id=session.session_id,
                    event_type=EventType.PIN_VERIFIED,
                    event_severity=EventSeverity.INFO,
                    event_description="PIN verified successfully",
                )
                
                await uow.sessions.save(session, command.application_id)
                await uow.commit()
                
                return True
                
            except PinLockedError as e:
                # Update lock in database
                await pin_repo.record_failed_attempt(
                    command.account_id,
                    pin_data["attempts"] + 1,
                    e.locked_until,
                )
                
                # Log lock event
                await uow.session_events.add_event(
                    session_id=session.session_id,
                    event_type=EventType.PIN_LOCKED,
                    event_severity=EventSeverity.ERROR,
                    event_description="PIN locked after max failed attempts",
                    event_data={
                        "locked_until": e.locked_until.isoformat(),
                        "failed_attempts": pin_data["attempts"] + 1,
                    },
                )
                await uow.sessions.save(session, command.application_id)
                await uow.commit()
                raise
                
            except PinVerificationFailed as e:
                # Update failed attempt in database
                new_attempts = pin_data["attempts"] + 1
                locked_until = None
                
                if new_attempts >= pin_service.MAX_ATTEMPTS:
                    from datetime import datetime, timedelta, timezone
                    locked_until = datetime.now(timezone.utc) + timedelta(
                        minutes=pin_service.LOCKOUT_MINUTES
                    )
                
                await pin_repo.record_failed_attempt(
                    command.account_id,
                    new_attempts,
                    locked_until,
                )
                
                # Log failure
                await uow.session_events.add_event(
                    session_id=session.session_id,
                    event_type=EventType.PIN_VERIFICATION_FAILED,
                    event_severity=EventSeverity.WARNING,
                    event_description="PIN verification failed",
                    event_data={
                        "attempts_remaining": e.attempts_remaining,
                        "total_attempts": new_attempts,
                    },
                )
                await uow.sessions.save(session, command.application_id)
                await uow.commit()
                raise


@dataclass
class TerminateSessionCommand:
    """Command to terminate USSD session."""
    
    session_id: UUID
    reason: SessionTerminationReason
    terminated_by: Optional[str] = None
    application_id: Optional[UUID] = None


class TerminateSessionHandler:
    """
    Command handler for TerminateSessionCommand with comprehensive audit logging.
    
    Architecture Pattern: CQRS Command Handler with Unit of Work
    ISO 27001: A.12.4 - Logging and monitoring, A.12.4.2 - Protection of logs
    PCI DSS 4.0: Requirement 10.3 - Audit trail coverage
    GDPR: Article 5(1)(f) - Integrity and confidentiality
    
    Responsibilities:
        - Load session with RLS context
        - Execute termination via session.terminate()
        - Record termination reason and operator
        - Log SESSION_ENDED security event
        - Update device fingerprint metrics
        - Persist session state
        - Publish SessionTerminated event
    
    Termination Reasons:
        - USER_COMPLETED: Successful transaction completion
        - USER_CANCELLED: User-initiated termination
        - AUTO_TIMEOUT: Inactivity timeout
        - FRAUD_DETECTED: Security-triggered termination
        - SYSTEM_ERROR: Technical failure
        - ADMIN_TERMINATED: Operator-initiated termination
    
    Device Fingerprint Update:
        - Records session success/failure
        - Updates session count and duration metrics
        - Contributes to device trust score
    
    Attributes:
        unit_of_work: UnitOfWork instance for transaction management
    
    Thread Safety: No
    State Management: Stateless
    
    Audit Trail:
        - 2026-04-08: Enhanced documentation with compliance tags (USSD Platform Team)
    """
    
    def __init__(self, unit_of_work: UnitOfWork) -> None:
        """
        Initialize handler with Unit of Work.
        
        Args:
            unit_of_work: UnitOfWork implementation for transaction management
        """
        self.unit_of_work = unit_of_work
    
    async def handle(self, command: TerminateSessionCommand) -> UssdSession:
        """
        Execute terminate session command with full audit trail.
        
        Termination Flow:
            1. Load session with RLS context
            2. Validate session exists
            3. Execute session.terminate() with reason
            4. Log SESSION_ENDED security event with:
               - Termination reason
               - Session duration
               - Terminated_by (if operator-initiated)
            5. If device fingerprint exists:
               - Update session success metrics
               - Record session duration
               - Update device trust score
            6. Persist session state
            7. Commit and publish SessionTerminated event
        
        Audit Event Details:
            - event_type: SESSION_ENDED
            - event_severity: INFO (unless fraud-related)
            - event_data: duration_seconds, terminated_by
        
        ISO 27001: A.12.4.1 - Event logging
        PCI DSS 4.0: Requirement 10.3.6 - User ID, 10.3.1 - User identification
        
        Args:
            command: TerminateSessionCommand with session_id, reason,
                    terminated_by, application_id
        
        Returns:
            UssdSession: Terminated session aggregate
        
        Raises:
            SessionNotFound: If session_id does not exist
        
        Example:
            >>> from ussd_ledger.domain.ussd.enums import SessionTerminationReason
            >>> command = TerminateSessionCommand(
            ...     session_id=session_uuid,
            ...     reason=SessionTerminationReason.USER_COMPLETED,
            ...     terminated_by="user",
            ...     application_id=app_uuid
            ... )
            >>> session = await handler.handle(command)
            >>> print(f"Session ended at: {session.ended_at}")
        
        Audit Trail:
            - 2026-04-08: Enhanced documentation (USSD Platform Team)
        """
        async with self.unit_of_work as uow:
            session = await uow.sessions.get_by_id(
                command.session_id,
                command.application_id,
            )
            
            if not session:
                raise SessionNotFound(str(command.session_id))
            
            # Terminate session
            session.terminate(command.reason, command.terminated_by)
            
            # Log event
            await uow.session_events.add_event(
                session_id=session.session_id,
                event_type=EventType.SESSION_ENDED,
                event_severity=EventSeverity.INFO,
                event_description=f"Session terminated: {command.reason.value}",
                event_data={
                    "terminated_by": command.terminated_by,
                    "duration_seconds": (
                        (session.ended_at - session.started_at).total_seconds()
                        if session.ended_at and session.started_at
                        else None
                    ),
                },
            )
            
            # Update device fingerprint if exists
            if session.device_fingerprint_id:
                device = await uow.device_fingerprints.get_by_id(
                    session.device_fingerprint_id
                )
                if device:
                    # Calculate session duration
                    duration = 0
                    if session.ended_at and session.started_at:
                        duration = int((session.ended_at - session.started_at).total_seconds())
                    
                    device.record_session(
                        success=session.is_completed,
                        duration_seconds=duration,
                    )
                    await uow.device_fingerprints.save(device)
            
            await uow.sessions.save(session, command.application_id)
            await uow.commit()
            uow.publish_events()
            
            return session


@dataclass
class FlagSuspiciousSessionCommand:
    """Command to flag session as suspicious."""
    
    session_id: UUID
    reason: str
    fraud_score: int = 50
    application_id: Optional[UUID] = None


class FlagSuspiciousSessionHandler:
    """
    Command handler for FlagSuspiciousSessionCommand.
    
    Architecture Pattern: CQRS Command Handler with Unit of Work
    ISO 27001: A.16.1 - Management of information security incidents
    PCI DSS 4.0: Requirement 10.6 - Audit trail review
    NIST CSF: DE.CM - Security continuous monitoring, RS.AN - Analysis
    
    Responsibilities:
        - Load session with RLS context
        - Flag session as suspicious with reason
        - Set fraud score for risk assessment
        - Log FRAUD_ALERT security event (CRITICAL)
        - Persist session state
        - Publish SessionFraudDetected event
    
    Use Cases:
        - Fraud detection engine flags suspicious patterns
        - Manual review by security analyst
        - Automated velocity/risk rule triggers
        - Machine learning model prediction
    
    Fraud Scores:
        - 0-30: Low risk (green)
        - 31-70: Medium risk (yellow)
        - 71-100: High risk (red) - immediate action
    
    Security Event:
        - event_type: FRAUD_ALERT
        - event_severity: CRITICAL
        - Requires immediate attention
    
    Attributes:
        unit_of_work: UnitOfWork instance for transaction management
    
    Thread Safety: No
    State Management: Stateless
    
    Audit Trail:
        - 2026-04-08: Enhanced documentation with compliance tags (USSD Platform Team)
    """
    
    def __init__(self, unit_of_work: UnitOfWork) -> None:
        """
        Initialize handler with Unit of Work.
        
        Args:
            unit_of_work: UnitOfWork implementation for transaction management
        """
        self.unit_of_work = unit_of_work
    
    async def handle(self, command: FlagSuspiciousSessionCommand) -> UssdSession:
        """
        Execute flag suspicious session command.
        
        Flagging Flow:
            1. Load session with RLS context
            2. Validate session exists
            3. Call session.flag_suspicious() with reason and score
            4. Log FRAUD_ALERT security event (CRITICAL severity)
            5. Persist session state
            6. Commit and publish SessionFraudDetected event
        
        Security Event Details:
            - event_type: FRAUD_ALERT
            - event_severity: CRITICAL (requires immediate attention)
            - event_description: Reason for flagging
            - event_data: fraud_score
        
        Subsequent Actions:
            - May trigger session termination
            - May trigger device blacklisting
            - May trigger account review
            - May notify security operations center
        
        ISO 27001: A.16.1.1 - Responsibilities and procedures
        PCI DSS 4.0: Requirement 11.4 - Intrusion detection
        NIST CSF: DE.CM-1 - Network monitoring, RS.AN-1 - Incident analysis
        
        Args:
            command: FlagSuspiciousSessionCommand with session_id, reason,
                    fraud_score, application_id
        
        Returns:
            UssdSession: Flagged session aggregate
        
        Raises:
            SessionNotFound: If session_id does not exist
        
        Example:
            >>> command = FlagSuspiciousSessionCommand(
            ...     session_id=session_uuid,
            ...     reason="Velocity limit exceeded: 50 sessions in 1 hour",
            ...     fraud_score=85,
            ...     application_id=app_uuid
            ... )
            >>> session = await handler.handle(command)
            >>> print(f"Session flagged: {session.is_suspicious}")
        
        Audit Trail:
            - 2026-04-08: Enhanced documentation (USSD Platform Team)
        """
        async with self.unit_of_work as uow:
            session = await uow.sessions.get_by_id(
                command.session_id,
                command.application_id,
            )
            
            if not session:
                raise SessionNotFound(str(command.session_id))
            
            session.flag_suspicious(command.reason, command.fraud_score)
            
            # Log critical security event
            await uow.session_events.add_event(
                session_id=session.session_id,
                event_type=EventType.FRAUD_ALERT,
                event_severity=EventSeverity.CRITICAL,
                event_description=f"Session flagged: {command.reason}",
                event_data={"fraud_score": command.fraud_score},
            )
            
            await uow.sessions.save(session, command.application_id)
            await uow.commit()
            uow.publish_events()
            
            return session
