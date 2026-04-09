"""
Agent Runtime

Execution environment for AI agents with lifecycle management,
monitoring, and coordination capabilities.

Author: Eng. llunzwe
"""

import asyncio
import logging
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional
from datetime import datetime
from enum import Enum
from uuid import uuid4

logger = logging.getLogger(__name__)


class AgentStatus(Enum):
    """Agent execution status."""
    IDLE = "idle"
    RUNNING = "running"
    PAUSED = "paused"
    COMPLETED = "completed"
    FAILED = "failed"


@dataclass
class AgentTask:
    """A task for an agent to execute."""
    task_id: str = field(default_factory=lambda: str(uuid4()))
    agent_type: str = ""
    action: str = ""
    params: Dict[str, Any] = field(default_factory=dict)
    context: Dict[str, Any] = field(default_factory=dict)
    status: AgentStatus = AgentStatus.IDLE
    result: Any = None
    error: Optional[str] = None
    created_at: datetime = field(default_factory=datetime.utcnow)
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None


class AgentRuntime:
    """
    Runtime environment for AI agents.
    
    Manages agent execution, coordination, and monitoring.
    
    Example:
        ```python
        runtime = AgentRuntime(max_concurrent=5)
        
        # Submit task
        task = await runtime.submit_task(
            agent_type="customer_support",
            action="handle_query",
            params={"query": "How do I reset my PIN?"}
        )
        
        # Wait for result
        result = await runtime.wait_for_task(task.task_id)
        ```
    """
    
    def __init__(self, max_concurrent: int = 10):
        """
        Initialize agent runtime.
        
        Args:
            max_concurrent: Maximum concurrent tasks
        """
        self.max_concurrent = max_concurrent
        self._semaphore = asyncio.Semaphore(max_concurrent)
        self._tasks: Dict[str, AgentTask] = {}
        self._agents: Dict[str, Any] = {}
        self._running_tasks: Dict[str, asyncio.Task] = {}
    
    def register_agent(self, agent_type: str, agent: Any) -> None:
        """Register an agent."""
        self._agents[agent_type] = agent
        logger.info(f"Registered agent: {agent_type}")
    
    async def submit_task(
        self,
        agent_type: str,
        action: str,
        params: Dict[str, Any],
        context: Optional[Dict[str, Any]] = None,
    ) -> AgentTask:
        """
        Submit a task for execution.
        
        Args:
            agent_type: Type of agent
            action: Action to perform
            params: Action parameters
            context: Execution context
            
        Returns:
            Task object
        """
        task = AgentTask(
            agent_type=agent_type,
            action=action,
            params=params,
            context=context or {},
        )
        
        self._tasks[task.task_id] = task
        
        # Start execution
        asyncio.create_task(self._execute_task(task))
        
        return task
    
    async def _execute_task(self, task: AgentTask) -> None:
        """Execute a task."""
        async with self._semaphore:
            task.status = AgentStatus.RUNNING
            task.started_at = datetime.utcnow()
            
            try:
                agent = self._agents.get(task.agent_type)
                if not agent:
                    raise ValueError(f"Unknown agent type: {task.agent_type}")
                
                # Execute action
                handler = getattr(agent, task.action, None)
                if not handler:
                    raise ValueError(f"Unknown action: {task.action}")
                
                if asyncio.iscoroutinefunction(handler):
                    result = await handler(**task.params)
                else:
                    result = handler(**task.params)
                
                task.result = result
                task.status = AgentStatus.COMPLETED
                
            except Exception as e:
                logger.error(f"Task {task.task_id} failed: {e}")
                task.error = str(e)
                task.status = AgentStatus.FAILED
            
            finally:
                task.completed_at = datetime.utcnow()
    
    async def wait_for_task(
        self,
        task_id: str,
        timeout: float = 30.0,
    ) -> Optional[AgentTask]:
        """Wait for task completion."""
        start = datetime.utcnow()
        
        while True:
            task = self._tasks.get(task_id)
            if not task:
                return None
            
            if task.status in [AgentStatus.COMPLETED, AgentStatus.FAILED]:
                return task
            
            # Check timeout
            elapsed = (datetime.utcnow() - start).total_seconds()
            if elapsed > timeout:
                return None
            
            await asyncio.sleep(0.1)
    
    def get_task(self, task_id: str) -> Optional[AgentTask]:
        """Get task by ID."""
        return self._tasks.get(task_id)
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get runtime statistics."""
        total = len(self._tasks)
        completed = sum(1 for t in self._tasks.values() if t.status == AgentStatus.COMPLETED)
        failed = sum(1 for t in self._tasks.values() if t.status == AgentStatus.FAILED)
        running = sum(1 for t in self._tasks.values() if t.status == AgentStatus.RUNNING)
        
        return {
            "total_tasks": total,
            "completed": completed,
            "failed": failed,
            "running": running,
            "agents_registered": len(self._agents),
        }
