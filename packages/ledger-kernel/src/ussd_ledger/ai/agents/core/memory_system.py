"""
Memory System for AI Agents

Manages agent memory with short-term and long-term storage.
Supports episodic, semantic, and procedural memory types.

Author: Eng. llunzwe
"""

import hashlib
import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from typing import Any, Dict, List, Optional
from collections import deque

logger = logging.getLogger(__name__)


class MemoryType(Enum):
    """Types of agent memory."""
    EPISODIC = "episodic"      # Specific experiences/events
    SEMANTIC = "semantic"      # Facts and knowledge
    PROCEDURAL = "procedural"  # Skills and procedures


class MemoryScope(Enum):
    """Scope of memory."""
    SESSION = "session"        # Current session only
    SHORT_TERM = "short_term"  # Recent history
    LONG_TERM = "long_term"    # Persistent storage


@dataclass
class MemoryEntry:
    """A single memory entry."""
    content: str
    memory_type: MemoryType
    scope: MemoryScope
    timestamp: datetime = field(default_factory=datetime.utcnow)
    importance: float = 1.0  # 0-1
    tags: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    access_count: int = 0
    last_accessed: Optional[datetime] = None
    
    def compute_hash(self) -> str:
        """Compute hash of memory content."""
        data = f"{self.content}:{self.timestamp.isoformat()}"
        return hashlib.sha256(data.encode()).hexdigest()[:16]
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "content": self.content,
            "memory_type": self.memory_type.value,
            "scope": self.scope.value,
            "timestamp": self.timestamp.isoformat(),
            "importance": self.importance,
            "tags": self.tags,
            "metadata": self.metadata,
            "access_count": self.access_count,
            "last_accessed": self.last_accessed.isoformat() if self.last_accessed else None,
        }


class MemorySystem:
    """
    Memory management system for AI agents.
    
    Provides:
    - Short-term working memory
    - Long-term episodic memory
    - Semantic knowledge storage
    - Memory consolidation
    - Retrieval with relevance scoring
    
    Example:
        ```python
        memory = MemorySystem(agent_id="agent_123")
        
        # Store memory
        memory.store(
            content="User prefers concise responses",
            memory_type=MemoryType.SEMANTIC,
            scope=MemoryScope.LONG_TERM,
            tags=["preference", "user_profile"]
        )
        
        # Retrieve relevant memories
        memories = memory.retrieve(
            query="What does the user prefer?",
            top_k=5
        )
        ```
    """
    
    def __init__(
        self,
        agent_id: str,
        short_term_capacity: int = 50,
        consolidation_threshold: int = 100,
    ):
        """
        Initialize memory system.
        
        Args:
            agent_id: Agent identifier
            short_term_capacity: Max short-term memories
            consolidation_threshold: Memories before consolidation
        """
        self.agent_id = agent_id
        self.short_term_capacity = short_term_capacity
        self.consolidation_threshold = consolidation_threshold
        
        # Memory stores
        self._session_memory: List[MemoryEntry] = []
        self._short_term: deque = deque(maxlen=short_term_capacity)
        self._long_term: List[MemoryEntry] = []
        
        # Semantic memory (knowledge graph-like)
        self._semantic_memory: Dict[str, List[MemoryEntry]] = defaultdict(list)
        
        # Episodic memory (experiences)
        self._episodic_memory: List[MemoryEntry] = []
    
    def store(
        self,
        content: str,
        memory_type: MemoryType,
        scope: MemoryScope,
        importance: float = 1.0,
        tags: Optional[List[str]] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> str:
        """
        Store a memory.
        
        Args:
            content: Memory content
            memory_type: Type of memory
            scope: Memory scope
            importance: Importance score (0-1)
            tags: Optional tags
            metadata: Optional metadata
            
        Returns:
            Memory ID (hash)
        """
        entry = MemoryEntry(
            content=content,
            memory_type=memory_type,
            scope=scope,
            importance=importance,
            tags=tags or [],
            metadata=metadata or {},
        )
        
        memory_id = entry.compute_hash()
        entry.metadata["memory_id"] = memory_id
        
        # Store based on scope and type
        if scope == MemoryScope.SESSION:
            self._session_memory.append(entry)
        elif scope == MemoryScope.SHORT_TERM:
            self._short_term.append(entry)
        elif scope == MemoryScope.LONG_TERM:
            self._store_long_term(entry)
        
        # Also store by type
        if memory_type == MemoryType.SEMANTIC:
            for tag in tags or []:
                self._semantic_memory[tag].append(entry)
        elif memory_type == MemoryType.EPISODIC:
            self._episodic_memory.append(entry)
        
        # Check if consolidation needed
        if len(self._short_term) >= self.consolidation_threshold:
            self._consolidate_memories()
        
        return memory_id
    
    def retrieve(
        self,
        query: str,
        memory_type: Optional[MemoryType] = None,
        scope: Optional[MemoryScope] = None,
        tags: Optional[List[str]] = None,
        top_k: int = 5,
    ) -> List[MemoryEntry]:
        """
        Retrieve relevant memories.
        
        Args:
            query: Search query
            memory_type: Filter by memory type
            scope: Filter by scope
            tags: Filter by tags
            top_k: Number of results
            
        Returns:
            List of relevant memories
        """
        # Collect all candidate memories
        candidates = []
        
        # Always check session memory
        candidates.extend(self._session_memory)
        
        # Check short-term
        candidates.extend(list(self._short_term))
        
        # Check long-term if not scope-restricted
        if scope != MemoryScope.SHORT_TERM:
            candidates.extend(self._long_term)
        
        # Filter by type
        if memory_type:
            candidates = [m for m in candidates if m.memory_type == memory_type]
        
        # Filter by scope
        if scope:
            candidates = [m for m in candidates if m.scope == scope]
        
        # Filter by tags
        if tags:
            candidates = [
                m for m in candidates
                if any(tag in m.tags for tag in tags)
            ]
        
        # Score and rank
        scored = [
            (self._relevance_score(query, m), m)
            for m in candidates
        ]
        
        # Sort by score
        scored.sort(key=lambda x: x[0], reverse=True)
        
        # Update access stats
        results = []
        for score, memory in scored[:top_k]:
            memory.access_count += 1
            memory.last_accessed = datetime.utcnow()
            results.append(memory)
        
        return results
    
    def retrieve_episodic(
        self,
        time_range: Optional[tuple] = None,
        tags: Optional[List[str]] = None,
    ) -> List[MemoryEntry]:
        """
        Retrieve episodic memories.
        
        Args:
            time_range: Optional (start, end) datetime tuple
            tags: Optional tags
            
        Returns:
            List of episodic memories
        """
        memories = self._episodic_memory.copy()
        
        if time_range:
            start, end = time_range
            memories = [
                m for m in memories
                if start <= m.timestamp <= end
            ]
        
        if tags:
            memories = [
                m for m in memories
                if any(tag in m.tags for tag in tags)
            ]
        
        # Sort by recency
        memories.sort(key=lambda m: m.timestamp, reverse=True)
        
        return memories
    
    def retrieve_semantic(
        self,
        concept: str,
    ) -> List[MemoryEntry]:
        """
        Retrieve semantic memories by concept.
        
        Args:
            concept: Concept to look up
            
        Returns:
            List of semantic memories
        """
        return self._semantic_memory.get(concept, [])
    
    def get_working_memory(self) -> str:
        """
        Get current working memory context.
        
        Returns:
            Concatenated recent memories as context string
        """
        # Combine session and recent short-term memories
        memories = self._session_memory + list(self._short_term)[-10:]
        
        if not memories:
            return ""
        
        # Format as context
        context_parts = []
        for m in memories:
            context_parts.append(f"- {m.content}")
        
        return "\n".join(context_parts)
    
    def clear_session(self) -> None:
        """Clear session memory."""
        # Optionally store important session memories to short-term
        for memory in self._session_memory:
            if memory.importance > 0.7:
                self._short_term.append(memory)
        
        self._session_memory.clear()
    
    def forget(
        self,
        memory_id: str,
    ) -> bool:
        """
        Remove a specific memory.
        
        Args:
            memory_id: Memory ID to remove
            
        Returns:
            True if removed
        """
        # Search all stores
        for store in [self._session_memory, self._long_term, self._episodic_memory]:
            for i, memory in enumerate(store):
                if memory.metadata.get("memory_id") == memory_id:
                    store.pop(i)
                    return True
        
        # Check short-term
        for i, memory in enumerate(self._short_term):
            if memory.metadata.get("memory_id") == memory_id:
                del self._short_term[i]
                return True
        
        return False
    
    def consolidate(self) -> None:
        """Manually trigger memory consolidation."""
        self._consolidate_memories()
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get memory system statistics."""
        return {
            "session_memories": len(self._session_memory),
            "short_term_memories": len(self._short_term),
            "long_term_memories": len(self._long_term),
            "episodic_memories": len(self._episodic_memory),
            "semantic_concepts": len(self._semantic_memory),
            "total_memories": (
                len(self._session_memory) +
                len(self._short_term) +
                len(self._long_term)
            ),
        }
    
    def _store_long_term(self, entry: MemoryEntry) -> None:
        """Store in long-term memory."""
        self._long_term.append(entry)
        
        # Prune if too large (keep most important)
        if len(self._long_term) > 1000:
            self._long_term.sort(key=lambda m: (m.importance, m.access_count), reverse=True)
            self._long_term = self._long_term[:800]  # Keep top 80%
    
    def _consolidate_memories(self) -> None:
        """Consolidate short-term to long-term."""
        logger.info(f"Consolidating memories for agent {self.agent_id}")
        
        # Move high-importance short-term memories to long-term
        to_consolidate = [
            m for m in self._short_term
            if m.importance > 0.5 or m.access_count > 2
        ]
        
        for memory in to_consolidate:
            memory.scope = MemoryScope.LONG_TERM
            self._long_term.append(memory)
        
        # Clear short-term (deque handles capacity)
        logger.info(f"Consolidated {len(to_consolidate)} memories")
    
    def _relevance_score(self, query: str, memory: MemoryEntry) -> float:
        """Calculate relevance score for query-memory pair."""
        score = 0.0
        query_lower = query.lower()
        content_lower = memory.content.lower()
        
        # Simple keyword matching (could use embeddings in production)
        query_words = set(query_lower.split())
        content_words = set(content_lower.split())
        
        overlap = len(query_words & content_words)
        score += overlap * 10
        
        # Boost for exact phrase match
        if query_lower in content_lower:
            score += 50
        
        # Boost by importance
        score += memory.importance * 20
        
        # Boost by recency
        age_hours = (datetime.utcnow() - memory.timestamp).total_seconds() / 3600
        recency_boost = max(0, 20 - age_hours)  # Decay over 20 hours
        score += recency_boost
        
        # Boost by access frequency
        score += min(memory.access_count * 2, 20)
        
        return score


from collections import defaultdict
