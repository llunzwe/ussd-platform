"""Business Logic Hooks for USSD Applications.

Provides interfaces for customizing application behavior through
session lifecycle, transaction processing, and fraud detection hooks.
"""

from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional, Tuple
from uuid import UUID

from ussd_ledger.domain.ussd.session import UssdSession


class SessionHook(ABC):
    """Hook for session lifecycle events."""
    
    @abstractmethod
    async def on_session_start(
        self,
        session: UssdSession,
        context: Dict[str, Any],
    ) -> Optional[Dict[str, Any]]:
        """Called when a new session starts.
        
        Args:
            session: The USSD session
            context: Initial session context
            
        Returns:
            Modified context or None to use original
            
        Example:
            async def on_session_start(self, session, context):
                # Add custom data to context
                context['welcome_shown'] = True
                context['entry_time'] = datetime.now().isoformat()
                return context
        """
        raise NotImplementedError("Subclasses must implement on_session_start()")
    
    @abstractmethod
    async def on_session_end(
        self,
        session: UssdSession,
        context: Dict[str, Any],
        reason: str,
    ) -> None:
        """Called when session ends.
        
        Args:
            session: The USSD session
            context: Final session context
            reason: Reason for session end (timeout, completed, error, user_ended)
            
        Example:
            async def on_session_end(self, session, context, reason):
                # Log session duration
                duration = (datetime.now() - session.started_at).total_seconds()
                logger.info(f"Session ended: {reason}, duration: {duration}s")
        """
        raise NotImplementedError("Subclasses must implement on_session_end()")
    
    @abstractmethod
    async def on_input_received(
        self,
        session: UssdSession,
        user_input: str,
        context: Dict[str, Any],
    ) -> Optional[str]:
        """Called when user input is received.
        
        Args:
            session: The USSD session
            user_input: Raw user input
            context: Current session context
            
        Returns:
            Modified input or None to use original
            
        Example:
            async def on_input_received(self, session, user_input, context):
                # Normalize phone numbers
                if user_input.startswith('0'):
                    return '+263' + user_input[1:]
                return user_input
        """
        raise NotImplementedError("Subclasses must implement on_input_received()")
    
    async def on_navigation(
        self,
        session: UssdSession,
        from_menu: str,
        to_menu: str,
        context: Dict[str, Any],
    ) -> None:
        """Called when user navigates between menus.
        
        Args:
            session: The USSD session
            from_menu: Previous menu ID
            to_menu: New menu ID
            context: Current session context
        """
        pass


class TransactionHook(ABC):
    """Hook for transaction processing events."""
    
    @abstractmethod
    async def before_transaction(
        self,
        transaction_type: str,
        parameters: Dict[str, Any],
        session: UssdSession,
    ) -> Tuple[bool, Optional[str]]:
        """Called before transaction execution.
        
        Args:
            transaction_type: Type of transaction (transfer, payment, etc.)
            parameters: Transaction parameters
            session: The USSD session
            
        Returns:
            Tuple of (should_proceed, error_message)
            
        Example:
            async def before_transaction(self, transaction_type, parameters, session):
                # Check daily limit
                if transaction_type == 'transfer':
                    amount = parameters.get('amount', 0)
                    if amount > 10000:
                        return False, "Amount exceeds daily limit"
                return True, None
        """
        raise NotImplementedError("Subclasses must implement before_transaction()")
    
    @abstractmethod
    async def after_transaction(
        self,
        transaction_type: str,
        result: Dict[str, Any],
        session: UssdSession,
    ) -> Dict[str, Any]:
        """Called after transaction completion.
        
        Args:
            transaction_type: Type of transaction
            result: Transaction result
            session: The USSD session
            
        Returns:
            Modified result
            
        Example:
            async def after_transaction(self, transaction_type, result, session):
                # Add receipt number to result
                result['receipt_number'] = generate_receipt()
                return result
        """
        raise NotImplementedError("Subclasses must implement after_transaction()")
    
    async def on_transaction_failure(
        self,
        transaction_type: str,
        error: Exception,
        parameters: Dict[str, Any],
        session: UssdSession,
    ) -> Optional[str]:
        """Called when transaction fails.
        
        Args:
            transaction_type: Type of transaction
            error: Exception that occurred
            parameters: Transaction parameters
            session: The USSD session
            
        Returns:
            User-friendly error message or None
        """
        return None


class AuthenticationHook(ABC):
    """Hook for authentication events."""
    
    @abstractmethod
    async def on_pin_verified(
        self,
        account_id: UUID,
        session: UssdSession,
        success: bool,
    ) -> None:
        """Called after PIN verification attempt.
        
        Args:
            account_id: Account being verified
            session: The USSD session
            success: Whether verification succeeded
            
        Example:
            async def on_pin_verified(self, account_id, session, success):
                if not success:
                    # Log failed PIN attempt
                    await audit_log.record_failed_pin(account_id, session.session_id)
        """
        raise NotImplementedError("Subclasses must implement on_pin_verified()")
    
    @abstractmethod
    async def on_account_linked(
        self,
        account_id: UUID,
        session: UssdSession,
    ) -> None:
        """Called when account is linked to session.
        
        Args:
            account_id: Linked account ID
            session: The USSD session
            
        Example:
            async def on_account_linked(self, account_id, session):
                # Load account preferences into session context
                preferences = await load_preferences(account_id)
                session.context.language_code = preferences.language
        """
        raise NotImplementedError("Subclasses must implement on_account_linked()")
    
    async def on_pin_locked(
        self,
        account_id: UUID,
        session: UssdSession,
        locked_until: str,
    ) -> None:
        """Called when account is locked due to failed PIN attempts.
        
        Args:
            account_id: Locked account ID
            session: The USSD session
            locked_until: ISO timestamp when account will be unlocked
        """
        pass


class FraudDetectionHook(ABC):
    """Hook for fraud detection."""
    
    @abstractmethod
    async def evaluate_risk(
        self,
        session: UssdSession,
        action: str,
        context: Dict[str, Any],
    ) -> Tuple[int, Optional[str]]:
        """Evaluate transaction/action risk.
        
        Args:
            session: The USSD session
            action: Action being performed
            context: Session context with transaction details
            
        Returns:
            Tuple of (risk_score_0_100, block_reason)
            risk_score >= 80 will block the action
            
        Example:
            async def evaluate_risk(self, session, action, context):
                # Check for suspicious patterns
                if session.fraud_score > 50:
                    return 90, "High fraud score detected"
                if action == 'large_transfer':
                    amount = context.get('amount', 0)
                    if amount > 50000:
                        return 85, "Large transaction requires verification"
                return 10, None
        """
        raise NotImplementedError("Subclasses must implement evaluate_risk()")
    
    async def on_suspicious_activity(
        self,
        session: UssdSession,
        activity_type: str,
        details: Dict[str, Any],
    ) -> None:
        """Called when suspicious activity is detected.
        
        Args:
            session: The USSD session
            activity_type: Type of suspicious activity
            details: Activity details
        """
        pass


class NotificationHook(ABC):
    """Hook for notifications."""
    
    @abstractmethod
    async def send_sms(
        self,
        to: str,
        message: str,
        session: Optional[UssdSession] = None,
    ) -> bool:
        """Send SMS notification.
        
        Args:
            to: Recipient phone number
            message: Message content
            session: Optional USSD session
            
        Returns:
            True if sent successfully
            
        Example:
            async def send_sms(self, to, message, session=None):
                # Integrate with SMS gateway
                result = await sms_gateway.send(to=to, message=message)
                return result.success
        """
        raise NotImplementedError("Subclasses must implement send_sms()")
    
    @abstractmethod
    async def send_ussd_push(
        self,
        to: str,
        message: str,
        session: Optional[UssdSession] = None,
    ) -> bool:
        """Send USSD push notification.
        
        Args:
            to: Recipient phone number
            message: Message content
            session: Optional USSD session
            
        Returns:
            True if sent successfully
            
        Example:
            async def send_ussd_push(self, to, message, session=None):
                # Integrate with USSD gateway
                result = await ussd_gateway.push(to=to, message=message)
                return result.success
        """
        raise NotImplementedError("Subclasses must implement send_ussd_push()")


class HookRegistry:
    """Registry for application hooks."""
    
    def __init__(self):
        self._hooks: Dict[str, List[Any]] = {
            'session': [],
            'transaction': [],
            'authentication': [],
            'fraud': [],
            'notification': [],
        }
    
    def register(self, hook_type: str, hook: Any) -> None:
        """Register a hook.
        
        Args:
            hook_type: Type of hook ('session', 'transaction', etc.)
            hook: Hook instance
        """
        if hook_type not in self._hooks:
            self._hooks[hook_type] = []
        self._hooks[hook_type].append(hook)
    
    def unregister(self, hook_type: str, hook: Any) -> None:
        """Unregister a hook."""
        if hook_type in self._hooks:
            self._hooks[hook_type].remove(hook)
    
    def get_hooks(self, hook_type: str) -> List[Any]:
        """Get all hooks of a type."""
        return self._hooks.get(hook_type, [])
    
    async def execute_session_hooks(
        self,
        event: str,
        session: UssdSession,
        context: Dict[str, Any],
        **kwargs,
    ) -> Dict[str, Any]:
        """Execute all session hooks for an event."""
        for hook in self._hooks.get('session', []):
            if event == 'start':
                result = await hook.on_session_start(session, context)
                if result is not None:
                    context = result
            elif event == 'end':
                await hook.on_session_end(session, context, kwargs.get('reason', ''))
            elif event == 'input':
                result = await hook.on_input_received(
                    session, kwargs.get('user_input', ''), context
                )
                if result is not None:
                    kwargs['user_input'] = result
        
        return context
    
    async def execute_transaction_hooks(
        self,
        event: str,
        session: UssdSession,
        **kwargs,
    ) -> Any:
        """Execute all transaction hooks for an event."""
        for hook in self._hooks.get('transaction', []):
            if event == 'before':
                should_proceed, error = await hook.before_transaction(
                    kwargs.get('transaction_type', ''),
                    kwargs.get('parameters', {}),
                    session,
                )
                if not should_proceed:
                    return False, error
            elif event == 'after':
                result = await hook.after_transaction(
                    kwargs.get('transaction_type', ''),
                    kwargs.get('result', {}),
                    session,
                )
                kwargs['result'] = result
        
        return True, None


# Global hook registry
hook_registry = HookRegistry()
