"""
Feature Store for ML Feature Management

Centralized storage and serving of ML features with:
- Online feature serving (low latency)
- Offline feature storage (training data)
- Feature versioning and lineage
- Feature validation and monitoring

Author: Eng. llunzwe
"""

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple, Union
from uuid import UUID

try:
    import aioredis
except ImportError:
    aioredis = None


class FeatureType(Enum):
    """Types of ML features."""
    NUMERIC = "numeric"
    CATEGORICAL = "categorical"
    BOOLEAN = "boolean"
    DATETIME = "datetime"
    EMBEDDING = "embedding"
    TEXT = "text"
    ARRAY = "array"


class FeatureSource(Enum):
    """Source of feature data."""
    DATABASE = "database"
    STREAM = "stream"
    COMPUTED = "computed"
    EXTERNAL = "external"


@dataclass
class FeatureDefinition:
    """
    Definition of a feature.
    
    Attributes:
        name: Feature name
        type: Feature data type
        source: Where the feature comes from
        description: Human-readable description
        tags: Tags for categorization
        validation_rules: Validation constraints
        default_value: Default if feature is missing
        ttl_seconds: Time-to-live for cached values
    """
    name: str
    type: FeatureType
    source: FeatureSource
    description: str = ""
    tags: List[str] = field(default_factory=list)
    validation_rules: Dict[str, Any] = field(default_factory=dict)
    default_value: Any = None
    ttl_seconds: Optional[int] = None
    created_at: datetime = field(default_factory=datetime.utcnow)
    owner: Optional[str] = None
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "name": self.name,
            "type": self.type.value,
            "source": self.source.value,
            "description": self.description,
            "tags": self.tags,
            "validation_rules": self.validation_rules,
            "default_value": self.default_value,
            "ttl_seconds": self.ttl_seconds,
            "created_at": self.created_at.isoformat(),
            "owner": self.owner,
        }


@dataclass
class FeatureValue:
    """
    A feature value with metadata.
    
    Attributes:
        feature_name: Name of the feature
        entity_id: ID of the entity (account, user, etc.)
        value: The feature value
        timestamp: When the feature was computed/observed
        version: Feature version
        metadata: Additional metadata
    """
    feature_name: str
    entity_id: str
    value: Any
    timestamp: datetime = field(default_factory=datetime.utcnow)
    version: str = "1.0.0"
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    def compute_hash(self) -> str:
        """Compute hash of the feature value."""
        data = f"{self.feature_name}:{self.entity_id}:{self.value}:{self.timestamp}"
        return hashlib.sha256(data.encode()).hexdigest()[:16]


class FeatureStore:
    """
    Centralized feature store for ML feature management.
    
    Provides:
    - Online feature serving with low latency
    - Offline feature storage for training
    - Feature versioning and lineage
    - Point-in-time correctness
    
    Example:
        ```python
        store = FeatureStore(redis_client, db_connection)
        
        # Define features
        store.register_feature(FeatureDefinition(
            name="account_balance_avg_7d",
            type=FeatureType.NUMERIC,
            source=FeatureSource.DATABASE,
        ))
        
        # Get online features
        features = await store.get_online_features(
            entity_ids=["acc_123"],
            feature_names=["account_balance_avg_7d", "transaction_count_30d"]
        )
        
        # Get historical features for training
        df = await store.get_historical_features(
            entity_ids=["acc_123"],
            feature_names=["account_balance_avg_7d"],
            timestamps=[datetime(2024, 1, 1)],
        )
        ```
    """
    
    def __init__(
        self,
        redis_client: Optional[Any] = None,
        db_connection: Optional[Any] = None,
        config: Optional[Dict[str, Any]] = None,
    ):
        """
        Initialize the feature store.
        
        Args:
            redis_client: Redis client for online store
            db_connection: Database connection for offline store
            config: Configuration options
        """
        self.redis = redis_client
        self.db = db_connection
        self.config = config or {}
        
        # Feature registry
        self._feature_definitions: Dict[str, FeatureDefinition] = {}
        
        # Feature value cache (in-memory fallback)
        self._cache: Dict[str, FeatureValue] = {}
        
        # Feature statistics
        self._stats: Dict[str, Dict[str, Any]] = {}
    
    def register_feature(self, definition: FeatureDefinition) -> None:
        """
        Register a feature definition.
        
        Args:
            definition: Feature definition to register
        """
        self._feature_definitions[definition.name] = definition
        
        # Initialize statistics
        if definition.name not in self._stats:
            self._stats[definition.name] = {
                "request_count": 0,
                "hit_count": 0,
                "miss_count": 0,
                "last_accessed": None,
            }
    
    def get_feature_definition(self, feature_name: str) -> Optional[FeatureDefinition]:
        """
        Get the definition of a feature.
        
        Args:
            feature_name: Name of the feature
            
        Returns:
            Feature definition or None
        """
        return self._feature_definitions.get(feature_name)
    
    def list_features(
        self,
        feature_type: Optional[FeatureType] = None,
        source: Optional[FeatureSource] = None,
        tags: Optional[List[str]] = None,
    ) -> List[FeatureDefinition]:
        """
        List registered features with optional filtering.
        
        Args:
            feature_type: Filter by feature type
            source: Filter by source
            tags: Filter by tags
            
        Returns:
            List of matching feature definitions
        """
        results = []
        
        for name, definition in self._feature_definitions.items():
            if feature_type and definition.type != feature_type:
                continue
            if source and definition.source != source:
                continue
            if tags and not all(tag in definition.tags for tag in tags):
                continue
            results.append(definition)
        
        return results
    
    async def get_online_features(
        self,
        entity_ids: List[str],
        feature_names: List[str],
    ) -> Dict[str, Dict[str, Any]]:
        """
        Get online features for entities (low latency).
        
        Args:
            entity_ids: List of entity IDs
            feature_names: List of feature names to retrieve
            
        Returns:
            Dictionary mapping entity_id -> {feature_name -> value}
        """
        results: Dict[str, Dict[str, Any]] = {eid: {} for eid in entity_ids}
        
        for entity_id in entity_ids:
            for feature_name in feature_names:
                # Try cache first
                value = await self._get_from_cache(entity_id, feature_name)
                
                if value is None:
                    # Fetch from online store
                    value = await self._fetch_online_feature(entity_id, feature_name)
                    
                    if value is not None:
                        # Cache the value
                        await self._set_in_cache(entity_id, feature_name, value)
                
                if value is not None:
                    results[entity_id][feature_name] = value
                else:
                    # Use default value
                    definition = self._feature_definitions.get(feature_name)
                    if definition:
                        results[entity_id][feature_name] = definition.default_value
        
        return results
    
    async def get_historical_features(
        self,
        entity_ids: List[str],
        feature_names: List[str],
        timestamps: List[datetime],
    ) -> List[Dict[str, Any]]:
        """
        Get historical features at specific timestamps (point-in-time correctness).
        
        Args:
            entity_ids: List of entity IDs
            feature_names: List of feature names
            timestamps: List of timestamps (one per entity)
            
        Returns:
            List of feature dictionaries
        """
        results = []
        
        for entity_id, timestamp in zip(entity_ids, timestamps):
            row = {"entity_id": entity_id, "timestamp": timestamp}
            
            for feature_name in feature_names:
                value = await self._fetch_historical_feature(
                    entity_id, feature_name, timestamp
                )
                row[feature_name] = value
            
            results.append(row)
        
        return results
    
    async def write_feature(
        self,
        entity_id: str,
        feature_name: str,
        value: Any,
        timestamp: Optional[datetime] = None,
    ) -> None:
        """
        Write a feature value.
        
        Args:
            entity_id: Entity ID
            feature_name: Feature name
            value: Feature value
            timestamp: Optional timestamp (default: now)
        """
        feature_value = FeatureValue(
            feature_name=feature_name,
            entity_id=entity_id,
            value=value,
            timestamp=timestamp or datetime.utcnow(),
        )
        
        # Write to online store (Redis)
        if self.redis:
            await self._write_to_online_store(feature_value)
        
        # Write to offline store (Database)
        if self.db:
            await self._write_to_offline_store(feature_value)
        
        # Update cache
        await self._set_in_cache(entity_id, feature_name, value)
    
    async def write_feature_batch(
        self,
        feature_values: List[FeatureValue],
    ) -> None:
        """
        Write multiple feature values in batch.
        
        Args:
            feature_values: List of feature values to write
        """
        # Group by entity for efficient storage
        for fv in feature_values:
            await self.write_feature(
                entity_id=fv.entity_id,
                feature_name=fv.feature_name,
                value=fv.value,
                timestamp=fv.timestamp,
            )
    
    async def compute_feature(
        self,
        entity_id: str,
        feature_name: str,
        compute_fn: callable,
    ) -> Any:
        """
        Compute a feature on-demand and store it.
        
        Args:
            entity_id: Entity ID
            feature_name: Feature name
            compute_fn: Function to compute the feature value
            
        Returns:
            Computed feature value
        """
        value = await compute_fn(entity_id)
        await self.write_feature(entity_id, feature_name, value)
        return value
    
    async def _get_from_cache(
        self,
        entity_id: str,
        feature_name: str,
    ) -> Optional[Any]:
        """Get feature value from cache."""
        cache_key = f"{entity_id}:{feature_name}"
        
        # Try Redis first
        if self.redis:
            try:
                value = await self.redis.get(cache_key)
                if value:
                    return json.loads(value)
            except Exception as e:
                logger.debug(f"Redis cache get failed: {e}")
        
        # Fall back to in-memory cache
        if cache_key in self._cache:
            fv = self._cache[cache_key]
            definition = self._feature_definitions.get(feature_name)
            
            # Check TTL
            if definition and definition.ttl_seconds:
                age = (datetime.utcnow() - fv.timestamp).total_seconds()
                if age > definition.ttl_seconds:
                    del self._cache[cache_key]
                    return None
            
            return fv.value
        
        return None
    
    async def _set_in_cache(
        self,
        entity_id: str,
        feature_name: str,
        value: Any,
    ) -> None:
        """Set feature value in cache."""
        cache_key = f"{entity_id}:{feature_name}"
        
        feature_value = FeatureValue(
            feature_name=feature_name,
            entity_id=entity_id,
            value=value,
        )
        
        # Write to Redis
        if self.redis:
            try:
                definition = self._feature_definitions.get(feature_name)
                ttl = definition.ttl_seconds if definition else 3600
                await self.redis.setex(
                    cache_key,
                    ttl,
                    json.dumps(value, default=str),
                )
            except Exception as e:
                logger.debug(f"Redis cache write failed in _set_in_cache: {e}")
        
        # Update in-memory cache
        self._cache[cache_key] = feature_value
    
    async def _fetch_online_feature(
        self,
        entity_id: str,
        feature_name: str,
    ) -> Optional[Any]:
        """Fetch feature from online store."""
        # Try Redis
        if self.redis:
            try:
                cache_key = f"{entity_id}:{feature_name}"
                value = await self.redis.get(cache_key)
                if value:
                    return json.loads(value)
            except Exception as e:
                logger.debug(f"Redis online fetch failed: {e}")
        
        return None
    
    async def _fetch_historical_feature(
        self,
        entity_id: str,
        feature_name: str,
        timestamp: datetime,
    ) -> Optional[Any]:
        """Fetch historical feature from offline store."""
        # This would query the database for the feature value
        # at the specific timestamp
        if self.db:
            try:
                # Query historical feature value at specific timestamp
                # Using point-in-time query pattern
                query = """
                    SELECT feature_value, timestamp 
                    FROM feature_store 
                    WHERE entity_id = %s 
                    AND feature_name = %s 
                    AND timestamp <= %s
                    ORDER BY timestamp DESC
                    LIMIT 1
                """
                result = await self.db.fetch_one(
                    query, entity_id, feature_name, timestamp
                )
                if result:
                    return json.loads(result["feature_value"])
            except Exception as e:
                logger.warning(f"Historical feature fetch failed: {e}")
        
        return None
    
    async def _write_to_online_store(self, feature_value: FeatureValue) -> None:
        """Write feature to online store (Redis)."""
        if not self.redis:
            return
        
        cache_key = f"{feature_value.entity_id}:{feature_value.feature_name}"
        definition = self._feature_definitions.get(feature_value.feature_name)
        ttl = definition.ttl_seconds if definition else 3600
        
        try:
            await self.redis.setex(
                cache_key,
                ttl,
                json.dumps(feature_value.value, default=str),
            )
        except Exception as e:
            logger.debug(f"Redis cache write failed: {e}")
    
    async def _write_to_offline_store(self, feature_value: FeatureValue) -> None:
        """Write feature to offline store (Database)."""
        if not self.db:
            return
        
        try:
            # Insert feature value into offline store
            query = """
                INSERT INTO feature_store 
                (entity_id, feature_name, feature_value, timestamp, version)
                VALUES (%s, %s, %s, %s, %s)
                ON CONFLICT (entity_id, feature_name, timestamp) 
                DO UPDATE SET feature_value = EXCLUDED.feature_value,
                             version = EXCLUDED.version
            """
            await self.db.execute(
                query,
                feature_value.entity_id,
                feature_value.feature_name,
                json.dumps(feature_value.value, default=str),
                feature_value.timestamp,
                feature_value.version
            )
            logger.debug(
                f"Wrote feature {feature_value.feature_name} "
                f"for entity {feature_value.entity_id} to offline store"
            )
        except Exception as e:
            logger.warning(f"Failed to write to offline store: {e}")
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get feature store statistics."""
        return {
            "registered_features": len(self._feature_definitions),
            "cache_size": len(self._cache),
            "feature_stats": self._stats,
        }


class FeatureValidator:
    """
    Validates feature values against their definitions.
    """
    
    @staticmethod
    def validate(value: Any, definition: FeatureDefinition) -> Tuple[bool, List[str]]:
        """
        Validate a feature value.
        
        Args:
            value: The value to validate
            definition: Feature definition
            
        Returns:
            Tuple of (is_valid, list_of_errors)
        """
        errors = []
        
        # Type validation
        if definition.type == FeatureType.NUMERIC:
            if not isinstance(value, (int, float)):
                errors.append(f"Expected numeric, got {type(value).__name__}")
        elif definition.type == FeatureType.BOOLEAN:
            if not isinstance(value, bool):
                errors.append(f"Expected boolean, got {type(value).__name__}")
        elif definition.type == FeatureType.TEXT:
            if not isinstance(value, str):
                errors.append(f"Expected string, got {type(value).__name__}")
        
        # Range validation
        if "min" in definition.validation_rules:
            if value < definition.validation_rules["min"]:
                errors.append(f"Value {value} below minimum {definition.validation_rules['min']}")
        
        if "max" in definition.validation_rules:
            if value > definition.validation_rules["max"]:
                errors.append(f"Value {value} above maximum {definition.validation_rules['max']}")
        
        # Enum validation
        if "allowed_values" in definition.validation_rules:
            if value not in definition.validation_rules["allowed_values"]:
                errors.append(f"Value {value} not in allowed values")
        
        return len(errors) == 0, errors
