"""
================================================================================
MODULE: base_model
PURPOSE: Enterprise-grade base classes for all AI/ML models in the USSD Platform
SCOPE: ISO 27001, PCI DSS 4.0, GDPR, SOC 2 Type II
AUTHOR: USSD Platform Team
VERSION: 1.0.0
DATE: 2024-01-01
REVIEW CYCLE: Quarterly

DEPENDENCIES:
    - Python 3.9+
    - dataclasses
    - typing

SECURITY CLASSIFICATION: Internal

DESCRIPTION:
    Provides enterprise-grade base classes for all AI models including:
    - Version management and tracking with semantic versioning
    - Model metadata and lineage tracking for audit compliance
    - Configuration management with validation
    - Lifecycle hooks for training, inference, and deployment
    - Bias detection and fairness metrics
    - Explainability support for regulatory compliance

ML ALGORITHMS SUPPORTED:
    - scikit-learn models (Random Forest, Gradient Boosting, SVM)
    - PyTorch neural networks
    - TensorFlow/Keras models
    - XGBoost/LightGBM ensemble models
    - Hugging Face Transformers
    - Custom model implementations

AUDIT TRAIL:
    - 2024-01-01: Initial implementation (USSD Platform Team)
================================================================================
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, Generic, List, Optional, TypeVar
import hashlib
import json
import logging
import uuid


class ModelStatus(Enum):
    """Status of an AI model in its lifecycle."""
    DEVELOPMENT = "development"
    STAGING = "staging"
    PRODUCTION = "production"
    DEPRECATED = "deprecated"
    ARCHIVED = "archived"


class ModelFramework(Enum):
    """Supported ML frameworks."""
    SCIKIT_LEARN = "scikit-learn"
    PYTORCH = "pytorch"
    TENSORFLOW = "tensorflow"
    XGBOOST = "xgboost"
    LIGHTGBM = "lightgbm"
    TRANSFORMERS = "transformers"
    CUSTOM = "custom"


@dataclass
class ModelVersion:
    """
    Version information for AI models.
    
    Implements semantic versioning for model management with
    full lineage tracking and audit capabilities.
    
    Attributes:
        major: Major version (breaking changes)
        minor: Minor version (new features)
        patch: Patch version (bug fixes)
        build: Build identifier
        git_commit: Git commit hash
        created_at: Creation timestamp
        created_by: User/system that created the version
    """
    major: int = 1
    minor: int = 0
    patch: int = 0
    build: Optional[str] = None
    git_commit: Optional[str] = None
    created_at: datetime = field(default_factory=datetime.utcnow)
    created_by: Optional[str] = None
    
    def __str__(self) -> str:
        """Return semantic version string."""
        version = f"{self.major}.{self.minor}.{self.patch}"
        if self.build:
            version += f"+{self.build}"
        return version
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for serialization."""
        return {
            "major": self.major,
            "minor": self.minor,
            "patch": self.patch,
            "build": self.build,
            "git_commit": self.git_commit,
            "created_at": self.created_at.isoformat(),
            "created_by": self.created_by,
        }
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ModelVersion":
        """Create from dictionary."""
        return cls(
            major=data["major"],
            minor=data["minor"],
            patch=data["patch"],
            build=data.get("build"),
            git_commit=data.get("git_commit"),
            created_at=datetime.fromisoformat(data["created_at"]),
            created_by=data.get("created_by"),
        )


@dataclass
class ModelMetadata:
    """
    Comprehensive metadata for AI models.
    
    Tracks all aspects of model provenance, performance,
    and operational characteristics.
    """
    model_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    name: str = ""
    description: str = ""
    version: ModelVersion = field(default_factory=ModelVersion)
    status: ModelStatus = ModelStatus.DEVELOPMENT
    framework: ModelFramework = ModelFramework.CUSTOM
    
    # Training information
    training_data_hash: Optional[str] = None
    training_start_time: Optional[datetime] = None
    training_end_time: Optional[datetime] = None
    training_samples: int = 0
    features: List[str] = field(default_factory=list)
    target_variable: Optional[str] = None
    
    # Performance metrics
    metrics: Dict[str, float] = field(default_factory=dict)
    validation_metrics: Dict[str, float] = field(default_factory=dict)
    
    # Operational
    inference_latency_ms: Optional[float] = None
    memory_usage_mb: Optional[float] = None
    model_size_mb: Optional[float] = None
    
    # Compliance
    bias_metrics: Dict[str, Any] = field(default_factory=dict)
    fairness_metrics: Dict[str, Any] = field(default_factory=dict)
    
    # Tags and labels
    tags: List[str] = field(default_factory=list)
    labels: Dict[str, str] = field(default_factory=dict)
    
    # Audit
    created_at: datetime = field(default_factory=datetime.utcnow)
    updated_at: datetime = field(default_factory=datetime.utcnow)
    created_by: Optional[str] = None
    
    def compute_hash(self) -> str:
        """Compute hash of model metadata for integrity verification."""
        data = json.dumps(self.to_dict(), sort_keys=True, default=str)
        return hashlib.sha256(data.encode()).hexdigest()[:16]
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "model_id": self.model_id,
            "name": self.name,
            "description": self.description,
            "version": self.version.to_dict(),
            "status": self.status.value,
            "framework": self.framework.value,
            "training_data_hash": self.training_data_hash,
            "training_start_time": self.training_start_time.isoformat() if self.training_start_time else None,
            "training_end_time": self.training_end_time.isoformat() if self.training_end_time else None,
            "training_samples": self.training_samples,
            "features": self.features,
            "target_variable": self.target_variable,
            "metrics": self.metrics,
            "validation_metrics": self.validation_metrics,
            "inference_latency_ms": self.inference_latency_ms,
            "memory_usage_mb": self.memory_usage_mb,
            "model_size_mb": self.model_size_mb,
            "bias_metrics": self.bias_metrics,
            "fairness_metrics": self.fairness_metrics,
            "tags": self.tags,
            "labels": self.labels,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
            "created_by": self.created_by,
        }
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ModelMetadata":
        """Create from dictionary."""
        return cls(
            model_id=data["model_id"],
            name=data["name"],
            description=data.get("description", ""),
            version=ModelVersion.from_dict(data["version"]),
            status=ModelStatus(data["status"]),
            framework=ModelFramework(data["framework"]),
            training_data_hash=data.get("training_data_hash"),
            training_start_time=datetime.fromisoformat(data["training_start_time"]) if data.get("training_start_time") else None,
            training_end_time=datetime.fromisoformat(data["training_end_time"]) if data.get("training_end_time") else None,
            training_samples=data.get("training_samples", 0),
            features=data.get("features", []),
            target_variable=data.get("target_variable"),
            metrics=data.get("metrics", {}),
            validation_metrics=data.get("validation_metrics", {}),
            inference_latency_ms=data.get("inference_latency_ms"),
            memory_usage_mb=data.get("memory_usage_mb"),
            model_size_mb=data.get("model_size_mb"),
            bias_metrics=data.get("bias_metrics", {}),
            fairness_metrics=data.get("fairness_metrics", {}),
            tags=data.get("tags", []),
            labels=data.get("labels", {}),
            created_at=datetime.fromisoformat(data["created_at"]),
            updated_at=datetime.fromisoformat(data["updated_at"]),
            created_by=data.get("created_by"),
        )


T = TypeVar('T')


class BaseAIModel(ABC, Generic[T]):
    """
    Abstract base class for all AI models in the USSD Kernel.
    
    Provides enterprise-grade capabilities:
    - Version management and model registry integration
    - Configuration management
    - Lifecycle management (load, save, train, predict)
    - Monitoring and observability hooks
    - Bias detection and fairness checking
    - Explainability support
    
    Type Parameters:
        T: The type of prediction/output from the model
    
    Example:
        ```python
        class MyPredictor(BaseAIModel[float]):
            def __init__(self, config):
                super().__init__(config)
                self.model = None
            
            async def train(self, data):
                # Training logic
                pass
            
            async def predict(self, input_data):
                # Prediction logic
                return prediction
        ```
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize the base model.
        
        Args:
            config: Configuration dictionary for the model
        """
        self.config = config or {}
        self.metadata = ModelMetadata(
            name=self.__class__.__name__,
            description=self.__doc__ or "",
            tags=self.config.get("tags", []),
            labels=self.config.get("labels", {}),
        )
        self._is_trained = False
        self._is_loaded = False
        self._model_instance: Optional[Any] = None
        
    @property
    def is_trained(self) -> bool:
        """Check if model has been trained."""
        return self._is_trained
    
    @property
    def is_loaded(self) -> bool:
        """Check if model has been loaded."""
        return self._is_loaded
    
    @property
    def model_id(self) -> str:
        """Get the unique model ID."""
        return self.metadata.model_id
    
    @abstractmethod
    async def train(self, training_data: Any, validation_data: Optional[Any] = None) -> "ModelMetadata":
        """
        Train the model on provided data.
        
        Args:
            training_data: Data for training the model
            validation_data: Optional validation data
            
        Returns:
            Updated model metadata with training metrics
            
        Raises:
            ValueError: If training_data is invalid or empty
            RuntimeError: If training fails
        """
        raise NotImplementedError("Subclasses must implement train()")
    
    @abstractmethod
    async def predict(self, input_data: Any) -> T:
        """
        Make a prediction on input data.
        
        Args:
            input_data: Input data for prediction
            
        Returns:
            Model prediction of type T
            
        Raises:
            ValueError: If input_data is invalid
            RuntimeError: If model is not trained or loaded
        """
        raise NotImplementedError("Subclasses must implement predict()")
    
    async def predict_batch(self, input_data: List[Any]) -> List[T]:
        """
        Make predictions on a batch of inputs.
        
        Default implementation processes sequentially.
        Override for optimized batch processing.
        
        Args:
            input_data: List of input data
            
        Returns:
            List of predictions
        """
        results = []
        for item in input_data:
            result = await self.predict(item)
            results.append(result)
        return results
    
    async def save(self, path: str) -> str:
        """
        Save the model to persistent storage.
        
        Args:
            path: Path to save the model
            
        Returns:
            Path where model was saved
            
        Raises:
            IOError: If save operation fails
            ValueError: If path is invalid
        """
        import os
        import json
        import pickle
        
        # Validate path
        if not path or not isinstance(path, str):
            raise ValueError("Invalid save path provided")
        
        # Update metadata before saving
        self.metadata.updated_at = datetime.utcnow()
        self.metadata.model_size_mb = 0.0  # Will be updated after save
        
        try:
            # Ensure directory exists
            os.makedirs(path, exist_ok=True)
            
            # Save metadata as JSON
            metadata_path = os.path.join(path, "metadata.json")
            with open(metadata_path, "w", encoding="utf-8") as f:
                json.dump(self.metadata.to_dict(), f, indent=2, default=str)
            
            # Save model instance if available (using pickle as default)
            model_path = os.path.join(path, "model.pkl")
            if self._model_instance is not None:
                with open(model_path, "wb") as f:
                    pickle.dump(self._model_instance, f)
                
                # Update model size in metadata
                model_size_bytes = os.path.getsize(model_path)
                self.metadata.model_size_mb = model_size_bytes / (1024 * 1024)
                
                # Re-save metadata with updated size
                with open(metadata_path, "w", encoding="utf-8") as f:
                    json.dump(self.metadata.to_dict(), f, indent=2, default=str)
            
            logger = logging.getLogger(__name__)
            logger.info(f"Model {self.model_id} saved to {path}")
            
            return path
            
        except Exception as e:
            raise IOError(f"Failed to save model: {str(e)}")
    
    async def load(self, path: str) -> None:
        """
        Load the model from persistent storage.
        
        Args:
            path: Path to load the model from
            
        Raises:
            IOError: If load operation fails
            FileNotFoundError: If model files not found
            ValueError: If path is invalid
        """
        import os
        import json
        import pickle
        
        # Validate path
        if not path or not isinstance(path, str):
            raise ValueError("Invalid load path provided")
        
        if not os.path.exists(path):
            raise FileNotFoundError(f"Model path not found: {path}")
        
        try:
            # Load metadata
            metadata_path = os.path.join(path, "metadata.json")
            if os.path.exists(metadata_path):
                with open(metadata_path, "r", encoding="utf-8") as f:
                    metadata_dict = json.load(f)
                    self.metadata = ModelMetadata.from_dict(metadata_dict)
            
            # Load model instance
            model_path = os.path.join(path, "model.pkl")
            if os.path.exists(model_path):
                with open(model_path, "rb") as f:
                    self._model_instance = pickle.load(f)
                self._is_loaded = True
                self._is_trained = True
            
            logger = logging.getLogger(__name__)
            logger.info(f"Model {self.model_id} loaded from {path}")
            
        except Exception as e:
            self._is_loaded = False
            raise IOError(f"Failed to load model: {str(e)}")
    
    def get_metadata(self) -> ModelMetadata:
        """Get current model metadata."""
        return self.metadata
    
    def update_metadata(self, updates: Dict[str, Any]) -> None:
        """
        Update model metadata.
        
        Args:
            updates: Dictionary of metadata fields to update
        """
        for key, value in updates.items():
            if hasattr(self.metadata, key):
                setattr(self.metadata, key, value)
        self.metadata.updated_at = datetime.utcnow()
    
    def get_explanation(self, input_data: Any, prediction: T) -> Dict[str, Any]:
        """
        Get explanation for a prediction.
        
        Override to provide model-specific explanations
        (SHAP, LIME, attention weights, etc.)
        
        Args:
            input_data: Input that was predicted
            prediction: The prediction made
            
        Returns:
            Explanation dictionary
        """
        return {
            "model_id": self.model_id,
            "model_name": self.metadata.name,
            "version": str(self.metadata.version),
            "explanation_type": "none",
            "message": "Explainability not implemented for this model",
        }
    
    def check_bias(self, test_data: Any) -> Dict[str, Any]:
        """
        Check model for bias.
        
        Override to implement bias detection.
        
        Args:
            test_data: Data to test for bias
            
        Returns:
            Bias metrics dictionary
        """
        return {
            "model_id": self.model_id,
            "checked": False,
            "message": "Bias checking not implemented for this model",
        }
    
    def validate(self) -> List[str]:
        """
        Validate model configuration and state.
        
        Returns:
            List of validation errors (empty if valid)
        """
        errors = []
        
        if not self.metadata.name:
            errors.append("Model name is required")
        
        if self._is_trained and not self.metadata.training_samples:
            errors.append("Trained model should have training_samples > 0")
        
        return errors
    
    async def health_check(self) -> Dict[str, Any]:
        """
        Perform health check on the model.
        
        Returns:
            Health status dictionary
        """
        return {
            "model_id": self.model_id,
            "model_name": self.metadata.name,
            "version": str(self.metadata.version),
            "status": "healthy" if self._is_loaded else "not_loaded",
            "is_trained": self._is_trained,
            "is_loaded": self._is_loaded,
            "validation_errors": self.validate(),
        }
