"""
================================================================================
MODULE: state_machine_engine
PURPOSE: Enterprise-grade state machine orchestration for USSD flows
SCOPE: Core engine for declarative USSD menu navigation and state management
AUTHOR: USSD Platform Team
VERSION: 2.0.0
DATE: 2026-04-09
REVIEW CYCLE: Quarterly

SECURITY CLASSIFICATION: Internal/Confidential
================================================================================
"""

import json
import logging
import re
import time
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum, auto
from typing import Any, Dict, List, Optional, Union
from uuid import uuid4

from pydantic import BaseModel, Field, field_validator

logger = logging.getLogger(__name__)


class StateType(Enum):
    """USSD state classification for different interaction patterns."""
    INITIAL = auto()
    MENU = auto()
    INPUT = auto()
    FUNCTION = auto()
    ROUTER = auto()
    SUBFLOW = auto()
    LOOP = auto()
    VALIDATION = auto()
    CONFIRMATION = auto()
    QUIT = auto()


class TransitionCondition(BaseModel):
    """Conditional logic for state transitions with safe evaluation."""
    operator: str = Field(default="eq")
    variable: Optional[str] = None
    value: Optional[Any] = None
    expression: Optional[str] = None
    confidence: float = Field(default=0.7, ge=0.0, le=1.0)
    
    def evaluate(self, context: Dict[str, Any]) -> bool:
        """Evaluate condition against session context safely."""
        try:
            if self.expression:
                return self._safe_evaluate_expression(context)
            
            if not self.variable:
                return True
                
            actual_value = context.get(self.variable)
            
            operators = {
                "eq": lambda a, b: a == b,
                "ne": lambda a, b: a != b,
                "gt": lambda a, b: a is not None and a > b,
                "lt": lambda a, b: a is not None and a < b,
                "gte": lambda a, b: a is not None and a >= b,
                "lte": lambda a, b: a is not None and a <= b,
                "contains": lambda a, b: a is not None and b in a,
                "startswith": lambda a, b: a is not None and str(a).startswith(str(b)),
                "endswith": lambda a, b: a is not None and str(a).endswith(str(b)),
                "regex": lambda a, b: a is not None and re.match(b, str(a)) is not None,
                "exists": lambda a, b: a is not None,
            }
            
            op_func = operators.get(self.operator)
            if op_func:
                return op_func(actual_value, self.value)
            return False
        except Exception as e:
            logger.warning(f"Condition evaluation failed: {e}")
            return False
    
    def _safe_evaluate_expression(self, context: Dict[str, Any]) -> bool:
        """Safely evaluate Python expression with limited scope."""
        if not self.expression:
            return True
        safe_globals = {"__builtins__": {}, "context": context, "len": len}
        try:
            result = eval(self.expression, safe_globals, {"ctx": context})
            return bool(result)
        except Exception as e:
            logger.error(f"Expression evaluation failed: {e}")
            return False


class StateTransition(BaseModel):
    """Defines a transition from one state to another."""
    target_state: str
    condition: Optional[TransitionCondition] = None
    on_transition: List[Dict[str, Any]] = Field(default_factory=list)
    priority: int = Field(default=0, ge=0, le=100)
    ai_enhanced: bool = False
    description: Optional[str] = None


class StateDefinition(BaseModel):
    """Complete definition of a USSD state."""
    state_id: str
    state_type: StateType
    text: Union[str, Dict[str, str]]
    options: List[Dict[str, Any]] = Field(default_factory=list)
    transitions: List[StateTransition] = Field(default_factory=list)
    validation_rules: List[Dict[str, Any]] = Field(default_factory=list)
    timeout_seconds: Optional[int] = Field(default=None, ge=10, le=1800)
    retries: int = Field(default=3, ge=0, le=10)
    ai_config: Dict[str, Any] = Field(default_factory=dict)
    metadata: Dict[str, Any] = Field(default_factory=dict)
    subflow_ref: Optional[str] = None
    
    @field_validator('transitions')
    @classmethod
    def sort_transitions_by_priority(cls, v: List[StateTransition]) -> List[StateTransition]:
        """Ensure transitions are evaluated in priority order."""
        return sorted(v, key=lambda t: t.priority, reverse=True)
    
    def get_text(self, language: str = "en", context: Optional[Dict[str, Any]] = None) -> str:
        """Get display text with template substitution."""
        if isinstance(self.text, dict):
            text = self.text.get(language, self.text.get("en", "Error"))
        else:
            text = self.text
        
        if context:
            try:
                text = text.format(**context)
            except KeyError as e:
                logger.warning(f"Missing template variable {e} in state {self.state_id}")
        return text


class FlowDefinition(BaseModel):
    """Complete USSD flow definition with versioning."""
    flow_id: str
    version: str = Field(default="1.0.0")
    name: str
    description: Optional[str] = None
    initial_state: str
    states: Dict[str, StateDefinition]
    default_language: str = Field(default="en")
    supported_languages: List[str] = Field(default_factory=lambda: ["en"])
    feature_flag: Optional[str] = None
    ab_test_variant: Optional[str] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)
    
    def get_state(self, state_id: str) -> Optional[StateDefinition]:
        """Retrieve state definition by ID."""
        return self.states.get(state_id)
    
    def validate_flow(self) -> List[str]:
        """Validate flow integrity and return list of errors."""
        errors = []
        
        if self.initial_state not in self.states:
            errors.append(f"Initial state '{self.initial_state}' not found")
        
        for state_id, state in self.states.items():
            for transition in state.transitions:
                if transition.target_state not in self.states:
                    errors.append(f"Invalid transition from '{state_id}' to '{transition.target_state}'")
        
        referenced = {self.initial_state} | {t.target_state for s in self.states.values() for t in s.transitions}
        orphaned = set(self.states.keys()) - referenced
        if orphaned:
            errors.append(f"Orphaned states: {orphaned}")
        
        return errors


@dataclass
class StateCheckpoint:
    """Snapshot of session state for resumption."""
    checkpoint_id: str
    session_id: str
    flow_id: str
    state_id: str
    context: Dict[str, Any]
    timestamp: datetime = field(default_factory=datetime.utcnow)
    metadata: Dict[str, Any] = field(default_factory=dict)


class StateMachineEngine:
    """Enterprise-grade state machine execution engine for USSD flows."""
    
    def __init__(self, redis_client: Any, metrics_collector: Optional[Any] = None, ai_middleware: Optional[Any] = None):
        self.redis = redis_client
        self.metrics = metrics_collector
        self.ai = ai_middleware
        self.flow_registry: Dict[str, FlowDefinition] = {}
        self._flow_cache_ttl = 300
        logger.info("StateMachineEngine initialized")
    
    def register_flow(self, flow: FlowDefinition) -> None:
        """Register a flow definition with validation."""
        errors = flow.validate_flow()
        if errors:
            raise ValueError(f"Flow validation failed: {', '.join(errors)}")
        
        cache_key = f"{flow.flow_id}:{flow.version}"
        self.flow_registry[cache_key] = flow
        
        flow_json = flow.model_dump_json()
        self.redis.setex(f"ussd:flows:{cache_key}", self._flow_cache_ttl, flow_json)
        logger.info(f"Flow registered: {flow.flow_id} v{flow.version}")
    
    def get_flow(self, flow_id: str, version: Optional[str] = None) -> Optional[FlowDefinition]:
        """Retrieve flow with multi-level caching."""
        cache_key = f"{flow_id}:{version}" if version else None
        
        if cache_key and cache_key in self.flow_registry:
            return self.flow_registry[cache_key]
        
        # Try Redis
        if version:
            flow_json = self.redis.get(f"ussd:flows:{flow_id}:{version}")
        else:
            pattern = f"ussd:flows:{flow_id}:*"
            keys = self.redis.keys(pattern)
            if keys:
                latest_key = sorted(keys, key=lambda x: x.decode().split(":")[-1])[-1]
                flow_json = self.redis.get(latest_key)
            else:
                flow_json = None
        
        if flow_json:
            flow = FlowDefinition.model_validate_json(flow_json)
            return flow
        
        return None
    
    async def process_input(self, session_id: str, user_input: str, context: Dict[str, Any], 
                           flow_id: Optional[str] = None, ai_context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Process user input and determine next state."""
        start_time = time.time()
        
        current_flow_id = flow_id or context.get("flow_id")
        if not current_flow_id:
            raise ValueError("No flow_id specified")
        
        flow = self.get_flow(current_flow_id)
        if not flow:
            raise ValueError(f"Flow not found: {current_flow_id}")
        
        current_state_id = context.get("current_state", flow.initial_state)
        current_state = flow.get_state(current_state_id)
        
        if not current_state:
            raise ValueError(f"State not found: {current_state_id}")
        
        # Process AI
        ai_intent = None
        if self.ai and current_state.ai_config.get("enabled", False):
            ai_intent = await self._process_ai_input(user_input, current_state, context, ai_context)
        
        # Find transition
        transition = self._find_transition(current_state, user_input, context, ai_intent)
        
        if not transition:
            return self._handle_invalid_input(current_state, context)
        
        # Execute actions
        new_context = await self._execute_transition_actions(transition, context, user_input)
        target_state = flow.get_state(transition.target_state)
        
        language = context.get("language", flow.default_language)
        response_text = target_state.get_text(language, new_context)
        
        new_context.update({
            "current_state": transition.target_state,
            "previous_state": current_state_id,
            "last_input": user_input,
            "last_transition": {"from": current_state_id, "to": transition.target_state}
        })
        
        await self._create_checkpoint(session_id, flow, target_state, new_context)
        
        if self.metrics:
            self.metrics.timing("state.transition.duration", time.time() - start_time)
        
        return {
            "response_text": response_text,
            "next_state": transition.target_state,
            "session_data": new_context,
            "terminate": target_state.state_type == StateType.QUIT,
            "metadata": {"ai_enhanced": ai_intent is not None}
        }
    
    def _find_transition(self, state: StateDefinition, user_input: str, 
                        context: Dict[str, Any], ai_intent: Optional[Dict[str, Any]]) -> Optional[StateTransition]:
        """Find appropriate transition for user input."""
        eval_context = {**context, "input": user_input}
        
        for transition in state.transitions:
            if ai_intent and transition.ai_enhanced:
                if ai_intent.get("intent") == transition.condition.value if transition.condition else False:
                    return transition
            
            if transition.condition:
                if transition.condition.evaluate(eval_context):
                    return transition
            else:
                return transition
        return None
    
    async def _process_ai_input(self, user_input: str, state: StateDefinition, 
                                context: Dict[str, Any], ai_context: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        """Process input through AI middleware."""
        if not self.ai:
            return None
        try:
            return await self.ai.parse_intent(text=user_input, context={**context, "current_state": state.state_id})
        except Exception as e:
            logger.warning(f"AI processing failed: {e}")
            return None
    
    async def _execute_transition_actions(self, transition: StateTransition, 
                                          context: Dict[str, Any], user_input: str) -> Dict[str, Any]:
        """Execute transition actions."""
        new_context = dict(context)
        for action in transition.on_transition:
            action_type = action.get("type")
            if action_type == "set_variable":
                var_name = action.get("variable")
                var_value = action.get("value")
                if isinstance(var_value, str) and "{" in var_value:
                    var_value = var_value.format(**new_context, input=user_input)
                new_context[var_name] = var_value
            elif action_type == "increment":
                var_name = action.get("variable")
                new_context[var_name] = new_context.get(var_name, 0) + action.get("by", 1)
        return new_context
    
    def _handle_invalid_input(self, state: StateDefinition, context: Dict[str, Any]) -> Dict[str, Any]:
        """Handle invalid input with retry logic."""
        retry_count = context.get("retry_count", 0) + 1
        
        if retry_count >= state.retries:
            return {
                "response_text": "Invalid input. Session ending.",
                "next_state": "error",
                "session_data": {**context, "retry_count": retry_count},
                "terminate": True,
                "metadata": {"error": "max_retries_exceeded"}
            }
        
        language = context.get("language", "en")
        error_text = state.get_text(language, context)
        
        return {
            "response_text": f"Invalid input. Please try again.\n\n{error_text}",
            "next_state": state.state_id,
            "session_data": {**context, "retry_count": retry_count},
            "terminate": False,
            "metadata": {"retry": True, "retry_count": retry_count}
        }
    
    async def _create_checkpoint(self, session_id: str, flow: FlowDefinition, 
                                 state: StateDefinition, context: Dict[str, Any]) -> None:
        """Create session checkpoint."""
        checkpoint = StateCheckpoint(
            checkpoint_id=str(uuid4()),
            session_id=session_id,
            flow_id=flow.flow_id,
            state_id=state.state_id,
            context=context
        )
        
        key = f"ussd:checkpoints:{session_id}:{checkpoint.checkpoint_id}"
        self.redis.setex(key, 86400, json.dumps({
            "checkpoint_id": checkpoint.checkpoint_id,
            "session_id": checkpoint.session_id,
            "flow_id": checkpoint.flow_id,
            "state_id": checkpoint.state_id,
            "context": checkpoint.context,
            "timestamp": checkpoint.timestamp.isoformat(),
        }, default=str))
    
    def get_checkpoints(self, session_id: str) -> List[StateCheckpoint]:
        """Retrieve all checkpoints for a session."""
        pattern = f"ussd:checkpoints:{session_id}:*"
        keys = self.redis.keys(pattern)
        checkpoints = []
        
        for key in keys:
            data = self.redis.get(key)
            if data:
                checkpoint_data = json.loads(data)
                checkpoints.append(StateCheckpoint(
                    checkpoint_id=checkpoint_data["checkpoint_id"],
                    session_id=checkpoint_data["session_id"],
                    flow_id=checkpoint_data["flow_id"],
                    state_id=checkpoint_data["state_id"],
                    context=checkpoint_data["context"],
                    timestamp=datetime.fromisoformat(checkpoint_data["timestamp"]),
                ))
        
        return sorted(checkpoints, key=lambda x: x.timestamp, reverse=True)


__all__ = ["StateMachineEngine", "FlowDefinition", "StateDefinition", "StateTransition", "StateType", "StateCheckpoint"]