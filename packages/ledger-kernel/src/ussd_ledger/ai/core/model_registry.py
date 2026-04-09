"""
Model Registry for AI Model Management

Provides centralized model versioning, storage, and retrieval
with enterprise-grade tracking and audit capabilities.

Author: Eng. llunzwe
"""

import json
import os
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional
from uuid import UUID

from .base_model import BaseAIModel, ModelMetadata, ModelStatus


class ModelRegistry:
    """
    Centralized registry for AI model management.
    
    Provides:
    - Model versioning and lineage tracking
    - Model storage and retrieval
    - Model promotion workflows (dev -> staging -> prod)
    - Audit logging for model changes
    - Dependency management
    
    The registry stores model metadata in a structured format
    and manages the model artifacts in persistent storage.
    
    Example:
        ```python
        registry = ModelRegistry(storage_path="/models")
        
        # Register a new model
        await registry.register(model, stage="staging")
        
        # Get latest production model
        model = await registry.get_latest("fraud_detector", stage="production")
        
        # Promote to production
        await registry.promote(model_id, target_stage="production")
        ```
    """
    
    def __init__(
        self,
        storage_path: str = "/tmp/ussd_ai_models",
        metadata_backend: Optional[Any] = None,
    ):
        """
        Initialize the model registry.
        
        Args:
            storage_path: Path for model artifact storage
            metadata_backend: Optional backend for metadata persistence
        """
        self.storage_path = Path(storage_path)
        self.storage_path.mkdir(parents=True, exist_ok=True)
        self.metadata_backend = metadata_backend
        self._metadata_cache: Dict[str, ModelMetadata] = {}
        
    async def register(
        self,
        model: BaseAIModel,
        stage: str = "development",
        tags: Optional[List[str]] = None,
        aliases: Optional[List[str]] = None,
    ) -> str:
        """
        Register a new model or new version of existing model.
        
        Args:
            model: The model to register
            stage: Stage (development, staging, production)
            tags: Optional tags for the model
            aliases: Optional aliases (e.g., "latest", "stable")
            
        Returns:
            Model ID of the registered model
        """
        # Update metadata
        model.metadata.status = ModelStatus(stage)
        if tags:
            model.metadata.tags.extend(tags)
            model.metadata.tags = list(set(model.metadata.tags))  # Deduplicate
        
        # Save model artifacts
        model_dir = self._get_model_dir(model.model_id)
        model_dir.mkdir(parents=True, exist_ok=True)
        
        await model.save(str(model_dir / "model"))
        
        # Save metadata
        metadata_path = model_dir / "metadata.json"
        with open(metadata_path, "w") as f:
            json.dump(model.metadata.to_dict(), f, indent=2, default=str)
        
        # Update cache
        self._metadata_cache[model.model_id] = model.metadata
        
        # Persist to backend if available
        if self.metadata_backend:
            await self._persist_metadata(model.metadata)
        
        return model.model_id
    
    async def get(self, model_id: str) -> Optional[ModelMetadata]:
        """
        Get model metadata by ID.
        
        Args:
            model_id: The model ID
            
        Returns:
            ModelMetadata or None if not found
        """
        # Check cache
        if model_id in self._metadata_cache:
            return self._metadata_cache[model_id]
        
        # Load from disk
        model_dir = self._get_model_dir(model_id)
        metadata_path = model_dir / "metadata.json"
        
        if not metadata_path.exists():
            return None
        
        with open(metadata_path, "r") as f:
            data = json.load(f)
        
        metadata = ModelMetadata.from_dict(data)
        self._metadata_cache[model_id] = metadata
        return metadata
    
    async def get_latest(
        self,
        model_name: str,
        stage: Optional[str] = None,
    ) -> Optional[ModelMetadata]:
        """
        Get the latest version of a model by name.
        
        Args:
            model_name: The model name
            stage: Optional stage filter
            
        Returns:
            Latest ModelMetadata or None
        """
        models = await self.list_models(model_name, stage)
        if not models:
            return None
        
        # Sort by version (descending)
        models.sort(key=lambda m: (m.version.major, m.version.minor, m.version.patch), reverse=True)
        return models[0]
    
    async def list_models(
        self,
        model_name: Optional[str] = None,
        stage: Optional[str] = None,
        tags: Optional[List[str]] = None,
    ) -> List[ModelMetadata]:
        """
        List models with optional filtering.
        
        Args:
            model_name: Filter by model name
            stage: Filter by stage
            tags: Filter by tags (all must match)
            
        Returns:
            List of matching ModelMetadata
        """
        results = []
        
        # Scan all model directories
        for model_dir in self.storage_path.iterdir():
            if not model_dir.is_dir():
                continue
            
            metadata_path = model_dir / "metadata.json"
            if not metadata_path.exists():
                continue
            
            try:
                with open(metadata_path, "r") as f:
                    data = json.load(f)
                metadata = ModelMetadata.from_dict(data)
                
                # Apply filters
                if model_name and metadata.name != model_name:
                    continue
                if stage and metadata.status.value != stage:
                    continue
                if tags and not all(tag in metadata.tags for tag in tags):
                    continue
                
                results.append(metadata)
            except Exception:
                continue
        
        return results
    
    async def promote(
        self,
        model_id: str,
        target_stage: str,
        promoted_by: Optional[str] = None,
    ) -> bool:
        """
        Promote a model to a new stage.
        
        Args:
            model_id: The model ID to promote
            target_stage: Target stage (staging, production)
            promoted_by: User/system promoting the model
            
        Returns:
            True if successful
        """
        metadata = await self.get(model_id)
        if not metadata:
            return False
        
        # Update status
        metadata.status = ModelStatus(target_stage)
        metadata.labels["promoted_by"] = promoted_by or "system"
        metadata.labels["promoted_at"] = datetime.utcnow().isoformat()
        metadata.updated_at = datetime.utcnow()
        
        # Save updated metadata
        model_dir = self._get_model_dir(model_id)
        metadata_path = model_dir / "metadata.json"
        with open(metadata_path, "w") as f:
            json.dump(metadata.to_dict(), f, indent=2, default=str)
        
        # Update cache
        self._metadata_cache[model_id] = metadata
        
        return True
    
    async def deprecate(self, model_id: str, reason: Optional[str] = None) -> bool:
        """
        Deprecate a model version.
        
        Args:
            model_id: The model ID to deprecate
            reason: Optional reason for deprecation
            
        Returns:
            True if successful
        """
        metadata = await self.get(model_id)
        if not metadata:
            return False
        
        metadata.status = ModelStatus.DEPRECATED
        if reason:
            metadata.labels["deprecation_reason"] = reason
        metadata.updated_at = datetime.utcnow()
        
        model_dir = self._get_model_dir(model_id)
        metadata_path = model_dir / "metadata.json"
        with open(metadata_path, "w") as f:
            json.dump(metadata.to_dict(), f, indent=2, default=str)
        
        self._metadata_cache[model_id] = metadata
        return True
    
    async def delete(self, model_id: str) -> bool:
        """
        Delete a model from the registry.
        
        Args:
            model_id: The model ID to delete
            
        Returns:
            True if successful
        """
        model_dir = self._get_model_dir(model_id)
        
        if not model_dir.exists():
            return False
        
        # Remove directory and contents
        import shutil
        shutil.rmtree(model_dir)
        
        # Remove from cache
        if model_id in self._metadata_cache:
            del self._metadata_cache[model_id]
        
        return True
    
    async def compare_versions(
        self,
        model_id_1: str,
        model_id_2: str,
    ) -> Dict[str, Any]:
        """
        Compare two model versions.
        
        Args:
            model_id_1: First model ID
            model_id_2: Second model ID
            
        Returns:
            Comparison results
        """
        meta1 = await self.get(model_id_1)
        meta2 = await self.get(model_id_2)
        
        if not meta1 or not meta2:
            return {"error": "One or both models not found"}
        
        return {
            "model_1": {
                "id": model_id_1,
                "name": meta1.name,
                "version": str(meta1.version),
                "status": meta1.status.value,
                "metrics": meta1.metrics,
            },
            "model_2": {
                "id": model_id_2,
                "name": meta2.name,
                "version": str(meta2.version),
                "status": meta2.status.value,
                "metrics": meta2.metrics,
            },
            "metric_differences": {
                k: meta2.metrics.get(k, 0) - meta1.metrics.get(k, 0)
                for k in set(meta1.metrics.keys()) | set(meta2.metrics.keys())
            },
        }
    
    async def get_lineage(self, model_id: str) -> Dict[str, Any]:
        """
        Get the lineage of a model.
        
        Args:
            model_id: The model ID
            
        Returns:
            Lineage information
        """
        metadata = await self.get(model_id)
        if not metadata:
            return {"error": "Model not found"}
        
        # Get all versions of this model
        all_versions = await self.list_models(model_name=metadata.name)
        all_versions.sort(key=lambda m: m.created_at)
        
        return {
            "model_id": model_id,
            "model_name": metadata.name,
            "current_version": str(metadata.version),
            "version_history": [
                {
                    "version": str(m.version),
                    "status": m.status.value,
                    "created_at": m.created_at.isoformat(),
                    "metrics": m.metrics,
                }
                for m in all_versions
            ],
            "training_data_hash": metadata.training_data_hash,
            "features": metadata.features,
        }
    
    def _get_model_dir(self, model_id: str) -> Path:
        """Get the storage directory for a model.
        
        SECURITY: Validates model_id to prevent directory traversal attacks.
        """
        # Validate model_id format (alphanumeric, hyphens, underscores only)
        import re
        if not re.match(r'^[a-zA-Z0-9_-]+$', model_id):
            raise ValueError(f"Invalid model_id format: {model_id}")
        
        # Construct path and resolve to prevent traversal
        model_dir = (self.storage_path / model_id).resolve()
        
        # Ensure the resolved path is still within storage_path (prevent traversal)
        if not str(model_dir).startswith(str(self.storage_path.resolve())):
            raise ValueError(f"Model path traversal detected: {model_id}")
        
        return model_dir
    
    async def _persist_metadata(self, metadata: ModelMetadata) -> None:
        """Persist metadata to backend if available."""
        if not self.metadata_backend:
            return
        
        try:
            # Determine backend type and persist accordingly
            backend_type = type(self.metadata_backend).__name__.lower()
            
            if "redis" in backend_type:
                # Redis backend
                import json
                key = f"model:metadata:{metadata.model_id}"
                await self.metadata_backend.set(
                    key,
                    json.dumps(metadata.to_dict(), default=str),
                    ex=86400 * 7  # 7 days TTL
                )
                
            elif "postgres" in backend_type or "sql" in backend_type:
                # SQL backend - use raw SQL for metadata persistence
                try:
                    query = """
                        INSERT INTO model_registry 
                        (model_id, name, version, status, metadata_json, updated_at)
                        VALUES (%s, %s, %s, %s, %s, NOW())
                        ON CONFLICT (model_id) 
                        DO UPDATE SET 
                            name = EXCLUDED.name,
                            version = EXCLUDED.version,
                            status = EXCLUDED.status,
                            metadata_json = EXCLUDED.metadata_json,
                            updated_at = NOW()
                    """
                    await self.metadata_backend.execute(
                        query,
                        metadata.model_id,
                        metadata.name,
                        str(metadata.version),
                        metadata.status.value,
                        json.dumps(metadata.to_dict(), default=str)
                    )
                except Exception as e:
                    logger.warning(f"SQL metadata persistence failed: {e}")
                
            elif "mongo" in backend_type:
                # MongoDB backend
                collection = self.metadata_backend.get_collection("model_metadata")
                await collection.replace_one(
                    {"model_id": metadata.model_id},
                    metadata.to_dict(),
                    upsert=True
                )
                
            else:
                # Generic dict-like or custom backend
                if hasattr(self.metadata_backend, 'store'):
                    await self.metadata_backend.store(
                        f"model_{metadata.model_id}",
                        metadata.to_dict()
                    )
                elif hasattr(self.metadata_backend, 'put'):
                    await self.metadata_backend.put(
                        metadata.model_id,
                        metadata.to_dict()
                    )
                    
        except Exception as e:
            logger = logging.getLogger(__name__)
            logger.warning(f"Failed to persist metadata to backend: {e}")
            # Don't raise - backend persistence is best-effort


class ModelVersionManager:
    """
    Manages model versioning according to semantic versioning principles.
    
    Provides utilities for version bumping, comparison, and constraints.
    """
    
    @staticmethod
    def bump_major(version: Any) -> Any:
        """Bump major version (breaking changes)."""
        from .base_model import ModelVersion
        return ModelVersion(
            major=version.major + 1,
            minor=0,
            patch=0,
        )
    
    @staticmethod
    def bump_minor(version: Any) -> Any:
        """Bump minor version (new features)."""
        from .base_model import ModelVersion
        return ModelVersion(
            major=version.major,
            minor=version.minor + 1,
            patch=0,
        )
    
    @staticmethod
    def bump_patch(version: Any) -> Any:
        """Bump patch version (bug fixes)."""
        from .base_model import ModelVersion
        return ModelVersion(
            major=version.major,
            minor=version.minor,
            patch=version.patch + 1,
        )
    
    @staticmethod
    def compare(version1: Any, version2: Any) -> int:
        """
        Compare two versions.
        
        Returns:
            -1 if version1 < version2
             0 if version1 == version2
             1 if version1 > version2
        """
        v1 = (version1.major, version1.minor, version1.patch)
        v2 = (version2.major, version2.minor, version2.patch)
        
        if v1 < v2:
            return -1
        elif v1 > v2:
            return 1
        return 0
