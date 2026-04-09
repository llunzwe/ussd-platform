"""
ML Pipeline Manager

Manages end-to-end ML pipelines including:
- Data ingestion and preprocessing
- Feature engineering
- Model training and validation
- Model evaluation and comparison
- Model deployment

Author: Eng. llunzwe
"""

import asyncio
import json
import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Callable
from uuid import UUID, uuid4

from .base_model import BaseAIModel, ModelMetadata
from .model_registry import ModelRegistry

logger = logging.getLogger(__name__)


class PipelineStage(Enum):
    """Stages of an ML pipeline."""
    PENDING = "pending"
    DATA_INGESTION = "data_ingestion"
    PREPROCESSING = "preprocessing"
    FEATURE_ENGINEERING = "feature_engineering"
    TRAINING = "training"
    VALIDATION = "validation"
    EVALUATION = "evaluation"
    DEPLOYMENT = "deployment"
    COMPLETED = "completed"
    FAILED = "failed"


class PipelineStatus(Enum):
    """Status of a pipeline run."""
    RUNNING = "running"
    PAUSED = "paused"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


@dataclass
class PipelineStep:
    """
    A single step in an ML pipeline.
    
    Attributes:
        name: Step name
        stage: Pipeline stage
        execute: Function to execute the step
        depends_on: List of step names this step depends on
        config: Step configuration
    """
    name: str
    stage: PipelineStage
    execute: Callable[..., Any]
    depends_on: List[str] = field(default_factory=list)
    config: Dict[str, Any] = field(default_factory=dict)
    
    # Execution tracking
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    error: Optional[str] = None
    output: Any = None
    
    @property
    def duration_seconds(self) -> Optional[float]:
        """Calculate step duration."""
        if self.started_at and self.completed_at:
            return (self.completed_at - self.started_at).total_seconds()
        return None


@dataclass
class PipelineRun:
    """
    A single execution of an ML pipeline.
    
    Attributes:
        run_id: Unique run identifier
        pipeline_name: Name of the pipeline
        status: Current status
        current_stage: Current pipeline stage
        steps: List of pipeline steps
        context: Shared context across steps
        created_at: Creation timestamp
        started_at: Start timestamp
        completed_at: Completion timestamp
        error: Error message if failed
    """
    run_id: str = field(default_factory=lambda: str(uuid4()))
    pipeline_name: str = ""
    status: PipelineStatus = PipelineStatus.RUNNING
    current_stage: PipelineStage = PipelineStage.PENDING
    steps: List[PipelineStep] = field(default_factory=list)
    context: Dict[str, Any] = field(default_factory=dict)
    created_at: datetime = field(default_factory=datetime.utcnow)
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    error: Optional[str] = None
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "run_id": self.run_id,
            "pipeline_name": self.pipeline_name,
            "status": self.status.value,
            "current_stage": self.current_stage.value,
            "steps": [
                {
                    "name": s.name,
                    "stage": s.stage.value,
                    "depends_on": s.depends_on,
                    "started_at": s.started_at.isoformat() if s.started_at else None,
                    "completed_at": s.completed_at.isoformat() if s.completed_at else None,
                    "error": s.error,
                }
                for s in self.steps
            ],
            "context": self.context,
            "created_at": self.created_at.isoformat(),
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
            "error": self.error,
        }


class Pipeline(ABC):
    """
    Abstract base class for ML pipelines.
    
    Subclasses define pipeline steps by implementing `define_steps()`.
    
    Example:
        ```python
        class FraudModelPipeline(Pipeline):
            def define_steps(self):
                return [
                    PipelineStep(
                        name="load_data",
                        stage=PipelineStage.DATA_INGESTION,
                        execute=self.load_data,
                    ),
                    PipelineStep(
                        name="train_model",
                        stage=PipelineStage.TRAINING,
                        execute=self.train_model,
                        depends_on=["load_data"],
                    ),
                ]
            
            async def load_data(self, context):
                # Load training data
                return data
            
            async def train_model(self, context):
                # Train model
                return model
        ```
    """
    
    def __init__(self, name: str, config: Optional[Dict[str, Any]] = None):
        """
        Initialize the pipeline.
        
        Args:
            name: Pipeline name
            config: Pipeline configuration
        """
        self.name = name
        self.config = config or {}
        self.steps: List[PipelineStep] = []
        
    @abstractmethod
    def define_steps(self) -> List[PipelineStep]:
        """
        Define the steps in this pipeline.
        
        Returns:
            List of PipelineStep objects
            
        Raises:
            NotImplementedError: If not implemented by subclass
        """
        raise NotImplementedError(
            f"Pipeline subclass {self.__class__.__name__} must implement define_steps()"
        )
    
    def get_step_order(self) -> List[str]:
        """
        Get the execution order of steps based on dependencies.
        
        Returns:
            List of step names in execution order
        """
        # Topological sort
        step_map = {s.name: s for s in self.steps}
        in_degree = {s.name: len(s.depends_on) for s in self.steps}
        queue = [name for name, degree in in_degree.items() if degree == 0]
        order = []
        
        while queue:
            current = queue.pop(0)
            order.append(current)
            
            # Find steps that depend on current
            for step in self.steps:
                if current in step.depends_on:
                    in_degree[step.name] -= 1
                    if in_degree[step.name] == 0:
                        queue.append(step.name)
        
        if len(order) != len(self.steps):
            raise ValueError("Circular dependency detected in pipeline steps")
        
        return order


class PipelineManager:
    """
    Manager for ML pipelines.
    
    Handles:
    - Pipeline registration and storage
    - Pipeline execution with monitoring
    - Pipeline scheduling and triggers
    - Pipeline history and lineage
    
    Example:
        ```python
        manager = PipelineManager(model_registry)
        
        # Register pipeline
        manager.register_pipeline(FraudModelPipeline("fraud_pipeline"))
        
        # Execute pipeline
        run = await manager.execute("fraud_pipeline", context={"date": "2024-01-01"})
        
        # Get run status
        status = manager.get_run_status(run.run_id)
        ```
    """
    
    def __init__(
        self,
        model_registry: Optional[ModelRegistry] = None,
        max_concurrent_runs: int = 3,
    ):
        """
        Initialize the pipeline manager.
        
        Args:
            model_registry: Model registry for model deployment
            max_concurrent_runs: Maximum concurrent pipeline runs
        """
        self.model_registry = model_registry
        self.max_concurrent_runs = max_concurrent_runs
        
        # Pipeline registry
        self._pipelines: Dict[str, Pipeline] = {}
        
        # Run tracking
        self._runs: Dict[str, PipelineRun] = {}
        self._active_runs: set = set()
        
        # Execution semaphore
        self._semaphore = asyncio.Semaphore(max_concurrent_runs)
        
        # Callbacks
        self._callbacks: Dict[str, List[Callable]] = {
            "on_step_start": [],
            "on_step_complete": [],
            "on_pipeline_complete": [],
        }
    
    def register_pipeline(self, pipeline: Pipeline) -> None:
        """
        Register a pipeline.
        
        Args:
            pipeline: Pipeline to register
        """
        pipeline.steps = pipeline.define_steps()
        self._pipelines[pipeline.name] = pipeline
        logger.info(f"Registered pipeline: {pipeline.name}")
    
    async def execute(
        self,
        pipeline_name: str,
        context: Optional[Dict[str, Any]] = None,
        run_id: Optional[str] = None,
    ) -> PipelineRun:
        """
        Execute a pipeline.
        
        Args:
            pipeline_name: Name of the pipeline to execute
            context: Initial context for the pipeline
            run_id: Optional run ID (generated if not provided)
            
        Returns:
            PipelineRun object
        """
        if pipeline_name not in self._pipelines:
            raise ValueError(f"Pipeline '{pipeline_name}' not found")
        
        pipeline = self._pipelines[pipeline_name]
        
        # Create run
        run = PipelineRun(
            run_id=run_id or str(uuid4()),
            pipeline_name=pipeline_name,
            steps=pipeline.steps.copy(),
            context=context or {},
        )
        
        self._runs[run.run_id] = run
        
        # Execute with semaphore
        async with self._semaphore:
            self._active_runs.add(run.run_id)
            run.started_at = datetime.utcnow()
            
            try:
                await self._execute_run(run, pipeline)
            except Exception as e:
                run.status = PipelineStatus.FAILED
                run.error = str(e)
                logger.error(f"Pipeline {pipeline_name} failed: {e}")
            finally:
                run.completed_at = datetime.utcnow()
                self._active_runs.discard(run.run_id)
                
                # Trigger callbacks
                await self._trigger_callbacks("on_pipeline_complete", run)
        
        return run
    
    async def _execute_run(self, run: PipelineRun, pipeline: Pipeline) -> None:
        """Execute a pipeline run."""
        step_order = pipeline.get_step_order()
        step_map = {s.name: s for s in run.steps}
        
        for step_name in step_order:
            step = step_map[step_name]
            run.current_stage = step.stage
            
            # Check if dependencies completed successfully
            failed_deps = [
                dep for dep in step.depends_on
                if step_map[dep].error is not None
            ]
            if failed_deps:
                step.error = f"Dependencies failed: {failed_deps}"
                continue
            
            # Execute step
            await self._execute_step(step, run)
            
            if step.error:
                run.status = PipelineStatus.FAILED
                run.error = f"Step '{step.name}' failed: {step.error}"
                return
        
        run.status = PipelineStatus.COMPLETED
        run.current_stage = PipelineStage.COMPLETED
        logger.info(f"Pipeline {run.pipeline_name} completed successfully")
    
    async def _execute_step(self, step: PipelineStep, run: PipelineRun) -> None:
        """Execute a single pipeline step."""
        step.started_at = datetime.utcnow()
        
        # Trigger callbacks
        await self._trigger_callbacks("on_step_start", run, step)
        
        try:
            logger.info(f"Executing step: {step.name}")
            step.output = await step.execute(run.context)
            
            # Store output in context if it's a dictionary
            if isinstance(step.output, dict):
                run.context.update(step.output)
            
            step.completed_at = datetime.utcnow()
            
            logger.info(f"Step {step.name} completed in {step.duration_seconds:.2f}s")
            
        except Exception as e:
            step.error = str(e)
            logger.error(f"Step {step.name} failed: {e}")
        
        # Trigger callbacks
        await self._trigger_callbacks("on_step_complete", run, step)
    
    def get_run(self, run_id: str) -> Optional[PipelineRun]:
        """
        Get a pipeline run by ID.
        
        Args:
            run_id: Run ID
            
        Returns:
            PipelineRun or None
        """
        return self._runs.get(run_id)
    
    def get_run_status(self, run_id: str) -> Optional[Dict[str, Any]]:
        """
        Get the status of a pipeline run.
        
        Args:
            run_id: Run ID
            
        Returns:
            Status dictionary or None
        """
        run = self._runs.get(run_id)
        if not run:
            return None
        
        return {
            "run_id": run.run_id,
            "pipeline_name": run.pipeline_name,
            "status": run.status.value,
            "current_stage": run.current_stage.value,
            "progress": self._calculate_progress(run),
            "started_at": run.started_at.isoformat() if run.started_at else None,
            "completed_at": run.completed_at.isoformat() if run.completed_at else None,
        }
    
    def list_runs(
        self,
        pipeline_name: Optional[str] = None,
        status: Optional[PipelineStatus] = None,
    ) -> List[PipelineRun]:
        """
        List pipeline runs with optional filtering.
        
        Args:
            pipeline_name: Filter by pipeline name
            status: Filter by status
            
        Returns:
            List of PipelineRun objects
        """
        runs = list(self._runs.values())
        
        if pipeline_name:
            runs = [r for r in runs if r.pipeline_name == pipeline_name]
        
        if status:
            runs = [r for r in runs if r.status == status]
        
        # Sort by creation time (newest first)
        runs.sort(key=lambda r: r.created_at, reverse=True)
        
        return runs
    
    def register_callback(self, event: str, callback: Callable) -> None:
        """
        Register a callback for pipeline events.
        
        Args:
            event: Event name (on_step_start, on_step_complete, on_pipeline_complete)
            callback: Callback function
        """
        if event in self._callbacks:
            self._callbacks[event].append(callback)
    
    async def _trigger_callbacks(self, event: str, *args) -> None:
        """Trigger callbacks for an event."""
        for callback in self._callbacks.get(event, []):
            try:
                if asyncio.iscoroutinefunction(callback):
                    await callback(*args)
                else:
                    callback(*args)
            except Exception as e:
                logger.error(f"Callback error: {e}")
    
    def _calculate_progress(self, run: PipelineRun) -> float:
        """Calculate pipeline progress as percentage."""
        if not run.steps:
            return 0.0
        
        completed = sum(1 for s in run.steps if s.completed_at is not None)
        return (completed / len(run.steps)) * 100
    
    async def cancel_run(self, run_id: str) -> bool:
        """
        Cancel a running pipeline.
        
        Args:
            run_id: Run ID to cancel
            
        Returns:
            True if cancelled
        """
        run = self._runs.get(run_id)
        if not run or run.status != PipelineStatus.RUNNING:
            return False
        
        run.status = PipelineStatus.CANCELLED
        return True
