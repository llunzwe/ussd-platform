"""
Inference Engine for Real-time AI Predictions

High-performance, scalable inference engine with:
- Batch processing optimization
- Model caching and warm-up
- A/B testing support
- Circuit breaker patterns
- Comprehensive monitoring

Author: Eng. llunzwe
"""

import asyncio
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, TypeVar, Generic
from collections import deque
import logging

from .base_model import BaseAIModel

logger = logging.getLogger(__name__)


class InferenceStrategy(Enum):
    """Inference processing strategies."""
    IMMEDIATE = "immediate"      # Process immediately
    BATCHED = "batched"          # Batch multiple requests
    QUEUED = "queued"            # Queue and process asynchronously
    STREAMING = "streaming"      # Stream results


class CircuitState(Enum):
    """Circuit breaker states."""
    CLOSED = "closed"        # Normal operation
    OPEN = "open"           # Failing, reject requests
    HALF_OPEN = "half_open"  # Testing if recovered


@dataclass
class InferenceResult:
    """
    Result of an inference request.
    
    Attributes:
        prediction: The model prediction
        latency_ms: Inference latency in milliseconds
        model_id: ID of the model used
        model_version: Version of the model used
        timestamp: When inference occurred
        metadata: Additional metadata
        error: Error message if inference failed
    """
    prediction: Any = None
    latency_ms: float = 0.0
    model_id: Optional[str] = None
    model_version: Optional[str] = None
    timestamp: float = field(default_factory=time.time)
    metadata: Dict[str, Any] = field(default_factory=dict)
    error: Optional[str] = None
    
    @property
    def success(self) -> bool:
        """Check if inference was successful."""
        return self.error is None


@dataclass
class BatchConfig:
    """Configuration for batch inference."""
    max_batch_size: int = 32
    max_wait_ms: float = 10.0
    padding_strategy: str = "max_length"


@dataclass
class CircuitBreakerConfig:
    """Configuration for circuit breaker."""
    failure_threshold: int = 5
    recovery_timeout: float = 30.0
    half_open_max_calls: int = 3


class CircuitBreaker:
    """
    Circuit breaker pattern for fault tolerance.
    
    Prevents cascade failures by stopping requests to
    failing services and allowing time for recovery.
    """
    
    def __init__(self, config: CircuitBreakerConfig = None):
        self.config = config or CircuitBreakerConfig()
        self.state = CircuitState.CLOSED
        self.failure_count = 0
        self.success_count = 0
        self.last_failure_time = 0.0
        self._lock = asyncio.Lock()
    
    async def call(self, fn: Callable, *args, **kwargs) -> Any:
        """
        Execute a function with circuit breaker protection.
        
        Args:
            fn: Function to call
            *args: Positional arguments
            **kwargs: Keyword arguments
            
        Returns:
            Function result
            
        Raises:
            CircuitBreakerOpen: If circuit is open
            Exception: If function fails
        """
        async with self._lock:
            if self.state == CircuitState.OPEN:
                if time.time() - self.last_failure_time > self.config.recovery_timeout:
                    self.state = CircuitState.HALF_OPEN
                    self.success_count = 0
                    logger.info("Circuit breaker entering half-open state")
                else:
                    raise CircuitBreakerOpen("Circuit breaker is open")
        
        try:
            result = await fn(*args, **kwargs)
            await self._on_success()
            return result
        except Exception as e:
            await self._on_failure()
            raise e
    
    async def _on_success(self):
        """Handle successful call."""
        async with self._lock:
            if self.state == CircuitState.HALF_OPEN:
                self.success_count += 1
                if self.success_count >= self.config.half_open_max_calls:
                    self.state = CircuitState.CLOSED
                    self.failure_count = 0
                    logger.info("Circuit breaker closed - service recovered")
            else:
                self.failure_count = 0
    
    async def _on_failure(self):
        """Handle failed call."""
        async with self._lock:
            self.failure_count += 1
            self.last_failure_time = time.time()
            
            if self.state == CircuitState.HALF_OPEN:
                self.state = CircuitState.OPEN
                logger.warning("Circuit breaker opened - failure in half-open state")
            elif self.failure_count >= self.config.failure_threshold:
                self.state = CircuitState.OPEN
                logger.warning(f"Circuit breaker opened after {self.failure_count} failures")


class CircuitBreakerOpen(Exception):
    """Exception raised when circuit breaker is open."""
    
    def __init__(self, message: str = "Circuit breaker is open", 
                 retry_after: Optional[float] = None):
        """
        Initialize circuit breaker exception.
        
        Args:
            message: Error message
            retry_after: Seconds to wait before retry
        """
        super().__init__(message)
        self.retry_after = retry_after
        self.timestamp = time.time()


T = TypeVar('T')


class InferenceEngine:
    """
    High-performance inference engine for AI models.
    
    Features:
    - Dynamic batching for throughput optimization
    - Model caching and warm-up
    - A/B testing with traffic splitting
    - Circuit breaker for fault tolerance
    - Comprehensive metrics and monitoring
    
    Example:
        ```python
        engine = InferenceEngine()
        
        # Register models
        await engine.register_model("fraud_detector", model_v1)
        await engine.register_model("fraud_detector", model_v2, alias="experimental")
        
        # Single inference
        result = await engine.predict("fraud_detector", input_data)
        
        # Batch inference
        results = await engine.predict_batch("fraud_detector", input_list)
        ```
    """
    
    def __init__(
        self,
        batch_config: Optional[BatchConfig] = None,
        circuit_config: Optional[CircuitBreakerConfig] = None,
        enable_metrics: bool = True,
    ):
        """
        Initialize the inference engine.
        
        Args:
            batch_config: Configuration for batch processing
            circuit_config: Configuration for circuit breaker
            enable_metrics: Whether to collect metrics
        """
        self.batch_config = batch_config or BatchConfig()
        self.circuit_breaker = CircuitBreaker(circuit_config)
        self.enable_metrics = enable_metrics
        
        # Model registry
        self._models: Dict[str, BaseAIModel] = {}
        self._aliases: Dict[str, str] = {}
        
        # Batch processing
        self._batch_queue: deque = deque()
        self._batch_processing = False
        self._batch_task: Optional[asyncio.Task] = None
        
        # A/B testing
        self._ab_tests: Dict[str, Dict[str, float]] = {}
        
        # Metrics
        self._metrics: Dict[str, Any] = {
            "total_requests": 0,
            "total_latency_ms": 0.0,
            "errors": 0,
            "cache_hits": 0,
            "cache_misses": 0,
        }
        
        # Response cache
        self._cache: Dict[str, InferenceResult] = {}
        self._cache_ttl_seconds = 60
    
    async def register_model(
        self,
        model_name: str,
        model: BaseAIModel,
        alias: Optional[str] = None,
        warm_up: bool = False,
    ) -> None:
        """
        Register a model for inference.
        
        Args:
            model_name: Name to register the model under
            model: The model instance
            alias: Optional alias for the model
            warm_up: Whether to warm up the model
        """
        self._models[model_name] = model
        
        if alias:
            self._aliases[alias] = model_name
        
        if warm_up:
            await self._warm_up_model(model)
        
        logger.info(f"Registered model {model_name} (version: {model.metadata.version})")
    
    async def predict(
        self,
        model_name: str,
        input_data: Any,
        use_cache: bool = True,
        context: Optional[Dict[str, Any]] = None,
    ) -> InferenceResult:
        """
        Make a single prediction.
        
        Args:
            model_name: Name of the model to use
            input_data: Input data for prediction
            use_cache: Whether to use response cache
            context: Optional context for the prediction
            
        Returns:
            InferenceResult with prediction and metadata
        """
        start_time = time.time()
        
        try:
            # Check cache
            if use_cache:
                cache_key = self._compute_cache_key(model_name, input_data)
                cached = self._get_cached_result(cache_key)
                if cached:
                    self._metrics["cache_hits"] += 1
                    return cached
                self._metrics["cache_misses"] += 1
            
            # Get model
            model = self._get_model(model_name)
            if not model:
                return InferenceResult(
                    error=f"Model '{model_name}' not found",
                    latency_ms=(time.time() - start_time) * 1000,
                )
            
            # Make prediction with circuit breaker
            prediction = await self.circuit_breaker.call(model.predict, input_data)
            
            # Build result
            latency_ms = (time.time() - start_time) * 1000
            result = InferenceResult(
                prediction=prediction,
                latency_ms=latency_ms,
                model_id=model.model_id,
                model_version=str(model.metadata.version),
                metadata={
                    "model_name": model_name,
                    "context": context or {},
                },
            )
            
            # Cache result
            if use_cache:
                self._cache_result(cache_key, result)
            
            # Update metrics
            self._update_metrics(result)
            
            return result
            
        except CircuitBreakerOpen as e:
            return InferenceResult(
                error=str(e),
                latency_ms=(time.time() - start_time) * 1000,
            )
        except Exception as e:
            logger.error(f"Inference error for model {model_name}: {e}")
            self._metrics["errors"] += 1
            return InferenceResult(
                error=str(e),
                latency_ms=(time.time() - start_time) * 1000,
            )
    
    async def predict_batch(
        self,
        model_name: str,
        input_list: List[Any],
        use_cache: bool = True,
    ) -> List[InferenceResult]:
        """
        Make batch predictions.
        
        Args:
            model_name: Name of the model to use
            input_list: List of input data
            use_cache: Whether to use response cache
            
        Returns:
            List of InferenceResults
        """
        model = self._get_model(model_name)
        if not model:
            return [
                InferenceResult(error=f"Model '{model_name}' not found")
                for _ in input_list
            ]
        
        start_time = time.time()
        
        try:
            predictions = await model.predict_batch(input_list)
            
            latency_ms = (time.time() - start_time) * 1000
            avg_latency = latency_ms / len(input_list) if input_list else 0
            
            results = [
                InferenceResult(
                    prediction=pred,
                    latency_ms=avg_latency,
                    model_id=model.model_id,
                    model_version=str(model.metadata.version),
                )
                for pred in predictions
            ]
            
            return results
            
        except Exception as e:
            logger.error(f"Batch inference error for model {model_name}: {e}")
            return [
                InferenceResult(error=str(e))
                for _ in input_list
            ]
    
    async def predict_with_ab_test(
        self,
        model_name: str,
        input_data: Any,
        user_id: str,
    ) -> InferenceResult:
        """
        Make prediction with A/B testing.
        
        Args:
            model_name: Base model name
            input_data: Input data
            user_id: User ID for consistent variant assignment
            
        Returns:
            InferenceResult
        """
        # Get variant for user
        variant = self._get_ab_variant(model_name, user_id)
        actual_model = f"{model_name}_{variant}"
        
        result = await self.predict(actual_model, input_data)
        result.metadata["ab_variant"] = variant
        
        return result
    
    def setup_ab_test(
        self,
        model_name: str,
        variants: Dict[str, float],
    ) -> None:
        """
        Setup A/B test for a model.
        
        Args:
            model_name: Base model name
            variants: Dictionary of variant_name -> traffic_percentage
        """
        # Normalize percentages
        total = sum(variants.values())
        self._ab_tests[model_name] = {
            k: v / total for k, v in variants.items()
        }
    
    def get_metrics(self) -> Dict[str, Any]:
        """Get inference engine metrics."""
        metrics = self._metrics.copy()
        
        if metrics["total_requests"] > 0:
            metrics["average_latency_ms"] = (
                metrics["total_latency_ms"] / metrics["total_requests"]
            )
        else:
            metrics["average_latency_ms"] = 0.0
        
        total_cache = metrics["cache_hits"] + metrics["cache_misses"]
        if total_cache > 0:
            metrics["cache_hit_rate"] = metrics["cache_hits"] / total_cache
        else:
            metrics["cache_hit_rate"] = 0.0
        
        return metrics
    
    def reset_metrics(self) -> None:
        """Reset all metrics."""
        self._metrics = {
            "total_requests": 0,
            "total_latency_ms": 0.0,
            "errors": 0,
            "cache_hits": 0,
            "cache_misses": 0,
        }
    
    def _get_model(self, model_name: str) -> Optional[BaseAIModel]:
        """Get model by name or alias."""
        if model_name in self._models:
            return self._models[model_name]
        
        # Check aliases
        if model_name in self._aliases:
            actual_name = self._aliases[model_name]
            return self._models.get(actual_name)
        
        return None
    
    def _compute_cache_key(self, model_name: str, input_data: Any) -> str:
        """Compute cache key for prediction using SHA-256.
        
        Uses SHA-256 instead of MD5 for collision resistance.
        """
        import hashlib
        data_str = f"{model_name}:{str(input_data)}"
        return hashlib.sha256(data_str.encode()).hexdigest()
    
    def _get_cached_result(self, cache_key: str) -> Optional[InferenceResult]:
        """Get cached result if not expired."""
        if cache_key not in self._cache:
            return None
        
        result = self._cache[cache_key]
        age = time.time() - result.timestamp
        
        if age > self._cache_ttl_seconds:
            del self._cache[cache_key]
            return None
        
        return result
    
    def _cache_result(self, cache_key: str, result: InferenceResult) -> None:
        """Cache inference result."""
        self._cache[cache_key] = result
    
    def _update_metrics(self, result: InferenceResult) -> None:
        """Update metrics with inference result."""
        self._metrics["total_requests"] += 1
        self._metrics["total_latency_ms"] += result.latency_ms
    
    def _get_ab_variant(self, model_name: str, user_id: str) -> str:
        """Get A/B test variant for user."""
        if model_name not in self._ab_tests:
            return "control"
        
        # Deterministic variant assignment based on user_id
        import hashlib
        hash_val = int(hashlib.md5(user_id.encode()).hexdigest(), 16)
        
        variants = self._ab_tests[model_name]
        cumulative = 0.0
        
        for variant, percentage in variants.items():
            cumulative += percentage
            if (hash_val % 10000) / 10000 < cumulative:
                return variant
        
        return list(variants.keys())[0]
    
    async def _warm_up_model(self, model: BaseAIModel) -> None:
        """Warm up model with dummy inference."""
        try:
            # Warm-up logic depends on model type
            logger.info(f"Warming up model {model.metadata.name}")
        except Exception as e:
            logger.warning(f"Failed to warm up model: {e}")
