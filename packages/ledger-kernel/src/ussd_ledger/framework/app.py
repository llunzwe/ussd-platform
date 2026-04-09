"""USSD Application Base Class.

Provides the foundation for building USSD applications on the kernel engine.
"""

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Type
from uuid import UUID

from ussd_ledger.framework.dsl import MenuDefinition, MenuRegistry
from ussd_ledger.framework.hooks import HookRegistry
from ussd_ledger.framework.repository import ApplicationRepository


@dataclass
class ApplicationManifest:
    """USSD Application Manifest."""
    
    id: str                       # Unique app identifier (e.g., com.company.appname)
    name: str                     # Display name
    version: str                  # Semantic version
    description: str = ""
    
    # Routing
    shortcodes: List[str] = field(default_factory=list)
    default_language: str = "en"
    supported_languages: List[str] = field(default_factory=lambda: ["en"])
    
    # Authentication
    required_scopes: List[str] = field(default_factory=list)
    required_permissions: List[str] = field(default_factory=list)
    
    # Configuration
    menu_definition_file: Optional[str] = None
    data_access_file: Optional[str] = None
    
    # Features
    features: Dict[str, bool] = field(default_factory=dict)
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "id": self.id,
            "name": self.name,
            "version": self.version,
            "description": self.description,
            "shortcodes": self.shortcodes,
            "default_language": self.default_language,
            "supported_languages": self.supported_languages,
            "required_scopes": self.required_scopes,
            "required_permissions": self.required_permissions,
            "features": self.features,
        }


class USSDApplication:
    """Base class for USSD applications.
    
    Provides:
    - Menu management
    - Hook registration
    - Data access
    - Session handling
    """
    
    manifest: ApplicationManifest = None
    
    def __init__(
        self,
        application_id: UUID,
        db_pool: Any,
        config: Optional[Dict[str, Any]] = None,
    ):
        """Initialize application.
        
        Args:
            application_id: Application UUID
            db_pool: Database connection pool
            config: Application configuration
        """
        self.application_id = application_id
        self.db_pool = db_pool
        self.config = config or {}
        
        # Components
        self.menu_registry = MenuRegistry()
        self.hook_registry = HookRegistry()
        self.repository = ApplicationRepository(
            pool=db_pool,
            application_id=application_id,
            permissions=self._load_permissions(),
        )
        
        # State
        self._handlers: Dict[str, Callable] = {}
        self._validators: Dict[str, Callable] = {}
        
        # Initialize
        self._initialize()
    
    def _initialize(self) -> None:
        """Initialize application - override in subclass.
        
        This method is called after all components are set up.
        Subclasses should override this to:
        - Register menus
        - Register handlers
        - Register validators
        - Set up hooks
        - Load configuration
        """
        pass
    
    def _load_permissions(self) -> Dict[str, Any]:
        """Load data access permissions."""
        # Default permissions - override in subclass
        return {
            "core.accounts": {
                "operations": ["select", "update_balance"],
                "fields": ["account_id", "msisdn", "status", "available_balance"],
            },
            "core.transaction_log": {
                "operations": ["select", "insert"],
            },
            "ussd.ussd_sessions": {
                "operations": ["select", "insert", "update"],
            },
        }
    
    def register_menu(self, menu: MenuDefinition) -> None:
        """Register a menu definition."""
        self.menu_registry.register(menu)
    
    def register_handler(self, name: str, handler: Callable) -> None:
        """Register a business logic handler.
        
        Args:
            name: Handler name (referenced in menu actions)
            handler: Handler function
        """
        self._handlers[name] = handler
    
    def register_validator(self, name: str, validator: Callable) -> None:
        """Register an input validator.
        
        Args:
            name: Validator name
            validator: Validator function
        """
        self._validators[name] = validator
    
    def get_handler(self, name: str) -> Optional[Callable]:
        """Get handler by name."""
        return self._handlers.get(name)
    
    def get_validator(self, name: str) -> Optional[Callable]:
        """Get validator by name."""
        return self._validators.get(name)
    
    async def get_menu(
        self,
        menu_id: str,
        context: Dict[str, Any],
    ) -> Optional[MenuDefinition]:
        """Get menu definition with dynamic data.
        
        Args:
            menu_id: Menu identifier
            context: Session context
            
        Returns:
            Menu definition or None
        """
        menu = self.menu_registry.get(menu_id)
        
        if menu and menu.type.value == "dynamic_options" and menu.data_source:
            # Load dynamic data
            options = await self._load_dynamic_options(menu, context)
            # Create new menu with loaded options
            from copy import copy
            menu = copy(menu)
            menu.options = options
        
        return menu
    
    async def _load_dynamic_options(
        self,
        menu: MenuDefinition,
        context: Dict[str, Any],
    ) -> List[Any]:
        """Load dynamic options from data source."""
        if not menu.data_source:
            return []
        
        ds = menu.data_source
        
        if ds.type == "query":
            # Execute database query
            params = {
                k: context.get(v.lstrip(':')) if v.startswith(':') else v
                for k, v in ds.parameters.items()
            }
            
            rows = await self.repository.query(
                table="core.accounts",  # Extract from query
                filters=params,
                limit=menu.page_size or 9,
            )
            
            # Transform to options
            options = []
            for i, row in enumerate(rows, 1):
                option = {
                    "key": str(i),
                    "label": f"{row.get('account_type', 'Account')} - {row.get('available_balance', 0)}",
                    "value": row.get('account_id'),
                }
                options.append(option)
            
            return options
        
        return []
    
    async def execute_action(
        self,
        action: str,
        parameters: Dict[str, Any],
        session: Any,
        context: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Execute a business logic action.
        
        Args:
            action: Action identifier (e.g., "handler:transfer", "menu:main")
            parameters: Action parameters
            session: USSD session
            context: Session context
            
        Returns:
            Action result
        """
        # Parse action
        if action.startswith("handler:"):
            handler_name = action.replace("handler:", "")
            handler = self.get_handler(handler_name)
            
            if handler:
                return await handler(
                    session=session,
                    context=context,
                    **parameters,
                )
            else:
                return {"success": False, "error": f"Handler not found: {handler_name}"}
        
        elif action.startswith("menu:"):
            menu_id = action.replace("menu:", "")
            return {
                "success": True,
                "action": "navigate",
                "menu_id": menu_id,
            }
        
        elif action == "exit":
            return {
                "success": True,
                "action": "exit",
            }
        
        elif action == "back":
            return {
                "success": True,
                "action": "back",
            }
        
        else:
            return {"success": False, "error": f"Unknown action: {action}"}
    
    async def validate_input(
        self,
        menu: MenuDefinition,
        user_input: str,
        context: Dict[str, Any],
    ) -> tuple[bool, Optional[str]]:
        """Validate user input.
        
        Args:
            menu: Current menu
            user_input: User's input
            context: Session context
            
        Returns:
            (is_valid, error_message)
        """
        # Built-in validation
        is_valid, error = menu.validate_input(user_input)
        if not is_valid:
            return False, error
        
        # Custom validator
        if menu.input_validation and menu.input_validation.custom_validator:
            validator = self.get_validator(menu.input_validation.custom_validator)
            if validator:
                is_valid, error = await validator(user_input, context)
                if not is_valid:
                    return False, error
        
        return True, None
    
    def render_menu(
        self,
        menu: MenuDefinition,
        context: Dict[str, Any],
    ) -> str:
        """Render menu as USSD text.
        
        Args:
            menu: Menu definition
            context: Session context with variables
            
        Returns:
            Rendered USSD text
        """
        # Get base template
        text = menu.render(context)
        
        # Apply template variables
        if menu.template:
            from string import Template
            t = Template(menu.template)
            text = t.safe_substitute(**context)
        
        return text
    
    async def get_account(self, msisdn: str) -> Optional[Dict[str, Any]]:
        """Get account by MSISDN."""
        accounts = await self.repository.query(
            table="core.accounts",
            filters={"msisdn": msisdn},
            limit=1,
        )
        return accounts[0] if accounts else None
    
    async def create_transaction(
        self,
        transaction_type: str,
        parameters: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Create a ledger transaction."""
        # This would integrate with the transaction service
        return {
            "success": True,
            "transaction_id": "txn_123",
            "reference": "REF123",
        }


class ApplicationRegistry:
    """Registry for USSD applications."""
    
    def __init__(self):
        self._apps: Dict[str, Type[USSDApplication]] = {}
        self._instances: Dict[UUID, USSDApplication] = {}
    
    def register(
        self,
        app_class: Type[USSDApplication],
    ) -> None:
        """Register an application class."""
        if app_class.manifest:
            self._apps[app_class.manifest.id] = app_class
    
    def get_class(self, app_id: str) -> Optional[Type[USSDApplication]]:
        """Get application class by ID."""
        return self._apps.get(app_id)
    
    def get_instance(self, application_id: UUID) -> Optional[USSDApplication]:
        """Get application instance."""
        return self._instances.get(application_id)
    
    def create_instance(
        self,
        app_id: str,
        application_id: UUID,
        db_pool: Any,
        config: Optional[Dict[str, Any]] = None,
    ) -> Optional[USSDApplication]:
        """Create application instance."""
        app_class = self.get_class(app_id)
        if app_class:
            instance = app_class(application_id, db_pool, config)
            self._instances[application_id] = instance
            return instance
        return None
    
    def list_applications(self) -> List[str]:
        """List registered application IDs."""
        return list(self._apps.keys())


# Global application registry
application_registry = ApplicationRegistry()
