"""Domain Specific Language (DSL) for USSD Menu Definitions.

Provides a declarative way to define USSD menus with support for:
- Static and dynamic options
- Input validation
- Data binding
- Conditional navigation
"""

import logging
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Union

logger = logging.getLogger(__name__)


class MenuType(Enum):
    """Types of USSD menus."""
    
    OPTIONS = "options"           # Numbered menu options
    INPUT = "input"               # Free text input
    CONFIRMATION = "confirmation" # Yes/No confirmation
    DYNAMIC_OPTIONS = "dynamic_options"  # Options from database/API
    DISPLAY = "display"           # Information display
    FORM = "form"                 # Multi-step form


class InputType(Enum):
    """Types of user input."""
    
    TEXT = "text"
    NUMBER = "number"
    PHONE = "phone"
    PIN = "pin"
    AMOUNT = "amount"
    DATE = "date"
    ACCOUNT = "account"
    SELECT = "select"


class NavigationAction(Enum):
    """Navigation actions."""
    
    NEXT = "next"
    BACK = "back"
    HOME = "home"
    EXIT = "exit"
    REFRESH = "refresh"


@dataclass
class InputValidation:
    """Input validation rules."""
    
    required: bool = True
    min_length: Optional[int] = None
    max_length: Optional[int] = None
    min_value: Optional[Union[int, float]] = None
    max_value: Optional[Union[int, float]] = None
    pattern: Optional[str] = None  # Regex pattern
    custom_validator: Optional[str] = None  # Function name
    error_message: str = "Invalid input"
    
    def validate(self, value: str) -> tuple[bool, Optional[str]]:
        """Validate input value.
        
        Returns: (is_valid, error_message)
        """
        if self.required and not value:
            return False, "Input is required"
        
        if not value:
            return True, None
        
        if self.min_length is not None and len(value) < self.min_length:
            return False, f"Minimum {self.min_length} characters required"
        
        if self.max_length is not None and len(value) > self.max_length:
            return False, f"Maximum {self.max_length} characters allowed"
        
        if self.pattern and not __import__('re').match(self.pattern, value):
            return False, self.error_message
        
        return True, None


@dataclass
class DataSource:
    """Data source for dynamic menus."""
    
    type: str  # "query", "api", "function", "cache"
    source: str  # SQL query, API endpoint, or function name
    parameters: Dict[str, Any] = field(default_factory=dict)
    cache_ttl: int = 0  # Cache in seconds
    
    def get_cache_key(self) -> str:
        """Generate cache key for this data source."""
        import hashlib
        import json
        
        key_data = f"{self.type}:{self.source}:{json.dumps(self.parameters, sort_keys=True)}"
        return hashlib.sha256(key_data.encode()).hexdigest()


@dataclass
class MenuOption:
    """Menu option definition."""
    
    key: str                      # Selection key (1, 2, 3, *, #)
    label: str                    # Display label
    action: str                   # Action to perform (menu:id, action:name, exit)
    condition: Optional[str] = None  # Conditional display expression
    icon: Optional[str] = None    # Optional emoji/icon
    shortcut: Optional[str] = None  # Optional shortcut key
    
    def should_display(self, context: Dict[str, Any]) -> bool:
        """Check if option should be displayed based on context.
        
        SECURITY: Uses safe expression evaluation instead of eval()
        to prevent code injection attacks.
        """
        if not self.condition:
            return True
        
        # Safe expression evaluation - whitelist allowed operations
        try:
            return self._safe_eval(self.condition, context)
        except Exception as e:
            logger.warning(f"Condition evaluation failed: {self.condition}, error: {e}")
            return True
    
    def _safe_eval(self, expression: str, context: Dict[str, Any]) -> bool:
        """Safely evaluate a condition expression.
        
        Supports: ==, !=, <, >, <=, >=, in, not in, and, or, not
        Whitelist approach - only allows safe operations.
        """
        import ast
        import operator
        
        # Parse the expression
        try:
            tree = ast.parse(expression.strip(), mode='eval')
        except SyntaxError:
            return False
        
        # Allowed operators
        operators = {
            ast.Eq: operator.eq,
            ast.NotEq: operator.ne,
            ast.Lt: operator.lt,
            ast.LtE: operator.le,
            ast.Gt: operator.gt,
            ast.GtE: operator.ge,
            ast.In: lambda a, b: a in b,
            ast.NotIn: lambda a, b: a not in b,
            ast.And: lambda a, b: a and b,
            ast.Or: lambda a, b: a or b,
            ast.Not: operator.not_,
            ast.Add: operator.add,
            ast.Sub: operator.sub,
            ast.Mult: operator.mul,
            ast.Div: operator.truediv,
        }
        
        def _eval_node(node):
            if isinstance(node, ast.Expression):
                return _eval_node(node.body)
            elif isinstance(node, ast.Constant):
                return node.value
            elif isinstance(node, ast.Num):  # For Python < 3.8
                return node.n
            elif isinstance(node, ast.Str):  # For Python < 3.8
                return node.s
            elif isinstance(node, ast.Name):
                if node.id in context:
                    return context[node.id]
                raise NameError(f"Variable '{node.id}' not in context")
            elif isinstance(node, ast.NameConstant):  # For Python < 3.8
                return node.value
            elif isinstance(node, ast.Compare):
                left = _eval_node(node.left)
                for op, comparator in zip(node.ops, node.comparators):
                    right = _eval_node(comparator)
                    if type(op) not in operators:
                        raise ValueError(f"Unsupported comparison: {type(op).__name__}")
                    if not operators[type(op)](left, right):
                        return False
                    left = right
                return True
            elif isinstance(node, ast.BoolOp):
                values = [_eval_node(v) for v in node.values]
                if isinstance(node.op, ast.And):
                    return all(values)
                elif isinstance(node.op, ast.Or):
                    return any(values)
            elif isinstance(node, ast.UnaryOp):
                operand = _eval_node(node.operand)
                if isinstance(node.op, ast.Not):
                    return not operand
                elif isinstance(node.op, ast.USub):
                    return -operand
            elif isinstance(node, ast.BinOp):
                left = _eval_node(node.left)
                right = _eval_node(node.right)
                if type(node.op) not in operators:
                    raise ValueError(f"Unsupported operation: {type(node.op).__name__}")
                return operators[type(node.op)](left, right)
            elif isinstance(node, ast.Call):
                # Block all function calls for security
                raise ValueError("Function calls not allowed in conditions")
            elif isinstance(node, ast.Attribute):
                # Block attribute access for security
                raise ValueError("Attribute access not allowed in conditions")
            elif isinstance(node, ast.Subscript):
                value = _eval_node(node.value)
                slice_val = _eval_node(node.slice)
                return value[slice_val]
            elif isinstance(node, ast.List):
                return [_eval_node(elt) for elt in node.elts]
            elif isinstance(node, ast.Tuple):
                return tuple(_eval_node(elt) for elt in node.elts)
            elif isinstance(node, ast.Dict):
                return {_eval_node(k): _eval_node(v) for k, v in zip(node.keys, node.values)}
            else:
                raise ValueError(f"Unsupported expression type: {type(node).__name__}")
        
        return bool(_eval_node(tree))


@dataclass
class ActionConfig:
    """Action configuration for menu events."""
    
    action: str                   # Action type
    parameters: Dict[str, Any] = field(default_factory=dict)  # Action parameters
    condition: Optional[str] = None  # Conditional execution
    on_error: Optional[Dict[str, Any]] = None  # Error handling


@dataclass
class MenuDefinition:
    """Complete menu definition."""
    
    id: str                       # Unique menu identifier
    title: str                    # Menu title
    type: MenuType                # Menu type
    subtitle: Optional[str] = None  # Optional subtitle
    
    # For OPTIONS type
    options: List[MenuOption] = field(default_factory=list)
    
    # For INPUT type
    input_type: InputType = InputType.TEXT
    input_validation: InputValidation = field(default_factory=InputValidation)
    placeholder: Optional[str] = None
    mask_input: bool = False  # For PIN entry
    
    # For DYNAMIC_OPTIONS type
    data_source: Optional[DataSource] = None
    option_template: Optional[str] = None  # Template for rendering options
    transform_function: Optional[str] = None  # Function to transform data
    empty_message: str = "No options available"
    
    # For DISPLAY type
    content: Optional[str] = None  # Static content
    template: Optional[str] = None  # Jinja2 template
    
    # Navigation handlers
    on_enter: Optional[ActionConfig] = None  # Called when entering menu
    on_valid: Optional[ActionConfig] = None  # Called on valid input
    on_invalid: Optional[ActionConfig] = None  # Called on invalid input
    on_timeout: Optional[ActionConfig] = None  # Called on session timeout
    on_cancel: Optional[str] = "menu:main"  # Cancel navigation target
    
    # Display settings
    footer: Optional[str] = None
    show_back_option: bool = True
    back_label: str = "0. Back"
    show_exit_option: bool = True
    exit_label: str = "#. Exit"
    pagination: bool = False
    page_size: int = 9
    
    # Security settings
    requires_pin: bool = False
    requires_auth: bool = True
    min_kyc_level: str = "basic"
    allowed_roles: List[str] = field(default_factory=list)
    
    def render(self, context: Dict[str, Any]) -> str:
        """Render menu as USSD text.
        
        Args:
            context: Session context with variables
            
        Returns:
            Rendered USSD menu text
        """
        lines = [self.title]
        
        if self.subtitle:
            lines.append(self.subtitle)
        
        lines.append("")  # Empty line
        
        if self.type == MenuType.OPTIONS:
            for option in self.options:
                if option.should_display(context):
                    lines.append(f"{option.key}. {option.label}")
        
        elif self.type == MenuType.DISPLAY and self.content:
            lines.append(self.content)
        
        # Footer options
        if self.show_back_option:
            lines.append(f"\n{self.back_label}")
        
        if self.show_exit_option:
            lines.append(self.exit_label)
        
        return "\n".join(lines)
    
    def get_option(self, key: str) -> Optional[MenuOption]:
        """Get menu option by key."""
        for option in self.options:
            if option.key == key:
                return option
        return None
    
    def validate_input(self, user_input: str) -> tuple[bool, Optional[str]]:
        """Validate user input for this menu.
        
        Returns: (is_valid, error_message)
        """
        if self.type == MenuType.INPUT:
            return self.input_validation.validate(user_input)
        
        elif self.type == MenuType.OPTIONS:
            option = self.get_option(user_input)
            if option:
                return True, None
            return False, "Invalid option selected"
        
        return True, None


class MenuRegistry:
    """Registry for menu definitions."""
    
    def __init__(self):
        self._menus: Dict[str, MenuDefinition] = {}
    
    def register(self, menu: MenuDefinition) -> None:
        """Register a menu definition."""
        self._menus[menu.id] = menu
    
    def get(self, menu_id: str) -> Optional[MenuDefinition]:
        """Get menu by ID."""
        return self._menus.get(menu_id)
    
    def load_from_yaml(self, filepath: str) -> None:
        """Load menu definitions from YAML file."""
        import yaml
        
        with open(filepath, 'r') as f:
            data = yaml.safe_load(f)
        
        for menu_data in data.get('menus', []):
            menu = self._parse_menu(menu_data)
            self.register(menu)
    
    def _parse_menu(self, data: Dict[str, Any]) -> MenuDefinition:
        """Parse menu from dictionary."""
        # Parse options
        options = []
        for opt_data in data.get('options', []):
            options.append(MenuOption(
                key=opt_data['key'],
                label=opt_data['label'],
                action=opt_data['action'],
                condition=opt_data.get('condition'),
                icon=opt_data.get('icon'),
            ))
        
        # Parse data source
        data_source = None
        if 'data_source' in data:
            ds = data['data_source']
            data_source = DataSource(
                type=ds['type'],
                source=ds['source'],
                parameters=ds.get('parameters', {}),
                cache_ttl=ds.get('cache_ttl', 0),
            )
        
        # Parse validation
        validation = InputValidation()
        if 'input_validation' in data:
            v = data['input_validation']
            validation = InputValidation(
                required=v.get('required', True),
                min_length=v.get('min_length'),
                max_length=v.get('max_length'),
                pattern=v.get('pattern'),
                error_message=v.get('error_message', "Invalid input"),
            )
        
        return MenuDefinition(
            id=data['id'],
            title=data['title'],
            type=MenuType(data.get('type', 'options')),
            subtitle=data.get('subtitle'),
            options=options,
            input_type=InputType(data.get('input_type', 'text')),
            input_validation=validation,
            placeholder=data.get('placeholder'),
            data_source=data_source,
            template=data.get('template'),
            footer=data.get('footer'),
            requires_pin=data.get('requires_pin', False),
            requires_auth=data.get('requires_auth', True),
            min_kyc_level=data.get('min_kyc_level', 'basic'),
        )


# Global menu registry
menu_registry = MenuRegistry()
