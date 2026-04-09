"""
Planning Module for AI Agents

Handles task planning, decomposition, and execution strategy.
Supports hierarchical planning with sub-goals.

Author: Eng. llunzwe
"""

import logging
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Callable
from uuid import uuid4

logger = logging.getLogger(__name__)


class TaskStatus(Enum):
    """Status of a task."""
    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    FAILED = "failed"
    BLOCKED = "blocked"


class TaskPriority(Enum):
    """Task priority levels."""
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


@dataclass
class Task:
    """A task in a plan."""
    task_id: str = field(default_factory=lambda: str(uuid4()))
    description: str = ""
    status: TaskStatus = TaskStatus.PENDING
    priority: TaskPriority = TaskPriority.MEDIUM
    
    # Execution
    action: Optional[str] = None
    params: Dict[str, Any] = field(default_factory=dict)
    
    # Dependencies
    depends_on: List[str] = field(default_factory=list)
    subtasks: List["Task"] = field(default_factory=list)
    
    # Results
    result: Any = None
    error: Optional[str] = None
    
    # Metadata
    created_at: datetime = field(default_factory=datetime.utcnow)
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    retry_count: int = 0
    max_retries: int = 3
    
    @property
    def is_ready(self) -> bool:
        """Check if task is ready to execute."""
        return self.status == TaskStatus.PENDING and not self.depends_on
    
    @property
    def is_completed(self) -> bool:
        """Check if task is completed."""
        return self.status == TaskStatus.COMPLETED
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "task_id": self.task_id,
            "description": self.description,
            "status": self.status.value,
            "priority": self.priority.name,
            "action": self.action,
            "depends_on": self.depends_on,
            "subtasks": [t.to_dict() for t in self.subtasks],
            "result": self.result,
            "error": self.error,
            "created_at": self.created_at.isoformat(),
            "completed": self.is_completed,
        }


@dataclass
class Plan:
    """A complete execution plan."""
    plan_id: str = field(default_factory=lambda: str(uuid4()))
    goal: str = ""
    tasks: List[Task] = field(default_factory=list)
    context: Dict[str, Any] = field(default_factory=dict)
    created_at: datetime = field(default_factory=datetime.utcnow)
    
    def get_ready_tasks(self) -> List[Task]:
        """Get tasks that are ready to execute."""
        return [t for t in self.tasks if t.is_ready]
    
    def get_completed_tasks(self) -> List[Task]:
        """Get completed tasks."""
        return [t for t in self.tasks if t.is_completed]
    
    def get_progress(self) -> float:
        """Get plan progress (0-1)."""
        if not self.tasks:
            return 0.0
        completed = len(self.get_completed_tasks())
        return completed / len(self.tasks)
    
    def is_complete(self) -> bool:
        """Check if plan is complete."""
        return all(t.is_completed or t.status == TaskStatus.FAILED for t in self.tasks)


class PlanningModule:
    """
    Planning module for AI agents.
    
    Provides:
    - Task decomposition
    - Dependency management
    - Plan execution strategies
    - Hierarchical planning
    
    Example:
        ```python
        planner = PlanningModule()
        
        # Create plan
        plan = planner.create_plan(
            goal="Investigate fraud case",
            context={"case_id": "CASE-123"}
        )
        
        # Decompose into tasks
        planner.decompose(plan, [
            {"description": "Get transaction history", "action": "query_transactions"},
            {"description": "Analyze patterns", "action": "analyze_patterns"},
        ])
        
        # Get next ready task
        ready_tasks = plan.get_ready_tasks()
        ```
    """
    
    def __init__(self):
        """Initialize planning module."""
        self._plans: Dict[str, Plan] = {}
    
    def create_plan(
        self,
        goal: str,
        context: Optional[Dict[str, Any]] = None,
    ) -> Plan:
        """
        Create a new plan.
        
        Args:
            goal: Plan goal
            context: Execution context
            
        Returns:
            New plan
        """
        plan = Plan(
            goal=goal,
            context=context or {},
        )
        
        self._plans[plan.plan_id] = plan
        return plan
    
    def decompose(
        self,
        plan: Plan,
        tasks: List[Dict[str, Any]],
    ) -> None:
        """
        Decompose goal into tasks.
        
        Args:
            plan: Plan to add tasks to
            tasks: List of task definitions
        """
        for i, task_def in enumerate(tasks):
            task = Task(
                description=task_def.get("description", ""),
                action=task_def.get("action"),
                params=task_def.get("params", {}),
                priority=TaskPriority(task_def.get("priority", 2)),
                depends_on=task_def.get("depends_on", []),
            )
            
            plan.tasks.append(task)
    
    def add_task(
        self,
        plan: Plan,
        description: str,
        action: Optional[str] = None,
        params: Optional[Dict[str, Any]] = None,
        priority: TaskPriority = TaskPriority.MEDIUM,
        depends_on: Optional[List[str]] = None,
    ) -> Task:
        """
        Add a task to a plan.
        
        Args:
            plan: Target plan
            description: Task description
            action: Action name
            params: Action parameters
            priority: Task priority
            depends_on: Task dependencies
            
        Returns:
            Created task
        """
        task = Task(
            description=description,
            action=action,
            params=params or {},
            priority=priority,
            depends_on=depends_on or [],
        )
        
        plan.tasks.append(task)
        return task
    
    def add_subtask(
        self,
        parent_task: Task,
        description: str,
        action: Optional[str] = None,
        params: Optional[Dict[str, Any]] = None,
    ) -> Task:
        """
        Add a subtask to a task.
        
        Args:
            parent_task: Parent task
            description: Subtask description
            action: Action name
            params: Action parameters
            
        Returns:
            Created subtask
        """
        subtask = Task(
            description=description,
            action=action,
            params=params or {},
        )
        
        parent_task.subtasks.append(subtask)
        return subtask
    
    def get_executable_tasks(self, plan: Plan) -> List[Task]:
        """
        Get tasks that are ready to execute.
        
        Args:
            plan: Plan to check
            
        Returns:
            List of executable tasks
        """
        executable = []
        completed_ids = {t.task_id for t in plan.tasks if t.is_completed}
        
        for task in plan.tasks:
            if task.status != TaskStatus.PENDING:
                continue
            
            # Check dependencies
            if all(dep in completed_ids for dep in task.depends_on):
                executable.append(task)
        
        # Sort by priority
        executable.sort(key=lambda t: t.priority.value, reverse=True)
        
        return executable
    
    def mark_task_complete(
        self,
        task: Task,
        result: Any = None,
    ) -> None:
        """
        Mark a task as complete.
        
        Args:
            task: Task to mark
            result: Task result
        """
        task.status = TaskStatus.COMPLETED
        task.result = result
        task.completed_at = datetime.utcnow()
        
        logger.debug(f"Task completed: {task.description}")
    
    def mark_task_failed(
        self,
        task: Task,
        error: str,
    ) -> None:
        """
        Mark a task as failed.
        
        Args:
            task: Task to mark
            error: Error message
        """
        task.status = TaskStatus.FAILED
        task.error = error
        task.retry_count += 1
        
        # Check if should retry
        if task.retry_count < task.max_retries:
            task.status = TaskStatus.PENDING
            logger.debug(f"Task failed, scheduling retry: {task.description}")
        else:
            logger.error(f"Task failed permanently: {task.description}")
    
    def mark_task_in_progress(self, task: Task) -> None:
        """Mark task as in progress."""
        task.status = TaskStatus.IN_PROGRESS
        task.started_at = datetime.utcnow()
    
    def replan(
        self,
        plan: Plan,
        failed_task: Task,
        alternative_tasks: List[Dict[str, Any]],
    ) -> None:
        """
        Replan after task failure.
        
        Args:
            plan: Plan to modify
            failed_task: Failed task
            alternative_tasks: Alternative task definitions
        """
        logger.info(f"Replanning after failure: {failed_task.description}")
        
        # Remove failed task
        plan.tasks = [t for t in plan.tasks if t.task_id != failed_task.task_id]
        
        # Add alternative tasks
        for task_def in alternative_tasks:
            task = Task(
                description=task_def.get("description", ""),
                action=task_def.get("action"),
                params=task_def.get("params", {}),
                priority=failed_task.priority,
            )
            # Inherit dependencies
            task.depends_on = [
                dep for dep in failed_task.depends_on
                if any(t.task_id == dep and t.is_completed for t in plan.tasks)
            ]
            
            plan.tasks.append(task)
    
    def get_plan_status(self, plan: Plan) -> Dict[str, Any]:
        """
        Get plan execution status.
        
        Args:
            plan: Plan to check
            
        Returns:
            Status dictionary
        """
        total = len(plan.tasks)
        completed = len([t for t in plan.tasks if t.is_completed])
        failed = len([t for t in plan.tasks if t.status == TaskStatus.FAILED])
        in_progress = len([t for t in plan.tasks if t.status == TaskStatus.IN_PROGRESS])
        pending = len([t for t in plan.tasks if t.status == TaskStatus.PENDING])
        
        return {
            "plan_id": plan.plan_id,
            "goal": plan.goal,
            "progress": plan.get_progress(),
            "is_complete": plan.is_complete(),
            "total_tasks": total,
            "completed": completed,
            "failed": failed,
            "in_progress": in_progress,
            "pending": pending,
        }
    
    def create_investigation_plan(
        self,
        case_id: str,
        account_id: str,
    ) -> Plan:
        """
        Create a standard fraud investigation plan.
        
        Args:
            case_id: Case identifier
            account_id: Account to investigate
            
        Returns:
            Investigation plan
        """
        plan = self.create_plan(
            goal=f"Investigate fraud case {case_id}",
            context={"case_id": case_id, "account_id": account_id},
        )
        
        # Decompose investigation
        self.decompose(plan, [
            {
                "description": "Gather transaction history",
                "action": "get_transaction_history",
                "params": {"account_id": account_id, "days": 30},
                "priority": 4,
            },
            {
                "description": "Analyze transaction patterns",
                "action": "analyze_patterns",
                "params": {"account_id": account_id},
                "priority": 3,
                "depends_on": [],  # Will be set after task creation
            },
            {
                "description": "Check device fingerprints",
                "action": "analyze_devices",
                "params": {"account_id": account_id},
                "priority": 3,
            },
            {
                "description": "Generate investigation report",
                "action": "generate_report",
                "params": {"case_id": case_id},
                "priority": 2,
            },
        ])
        
        # Set up dependencies
        if len(plan.tasks) >= 2:
            plan.tasks[1].depends_on = [plan.tasks[0].task_id]
            plan.tasks[3].depends_on = [t.task_id for t in plan.tasks[:3]]
        
        return plan
    
    def create_support_plan(
        self,
        query: str,
        account_id: Optional[str] = None,
    ) -> Plan:
        """
        Create a customer support resolution plan.
        
        Args:
            query: Customer query
            account_id: Optional account ID
            
        Returns:
            Support plan
        """
        plan = self.create_plan(
            goal=f"Resolve customer query: {query[:50]}...",
            context={"query": query, "account_id": account_id},
        )
        
        self.decompose(plan, [
            {
                "description": "Understand customer intent",
                "action": "classify_intent",
                "params": {"query": query},
                "priority": 4,
            },
            {
                "description": "Retrieve relevant knowledge",
                "action": "retrieve_knowledge",
                "params": {"query": query},
                "priority": 3,
            },
            {
                "description": "Formulate response",
                "action": "generate_response",
                "params": {"query": query},
                "priority": 3,
            },
        ])
        
        return plan
