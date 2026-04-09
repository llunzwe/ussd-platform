"""
================================================================================
MODULE: services.merkle_tree
PURPOSE: Merkle tree computation service for batch transaction verification.
         Provides efficient inclusion proofs and batch integrity verification
         for the USSD immutable ledger.
SCOPE: ISO 27001 (A.10.1, A.12.4), PCI DSS 4.0 (Req 4.1), SOC 2 Type II
AUTHOR: USSD Platform Team
VERSION: 1.0.0
DATE: 2024-04-08
REVIEW CYCLE: Quarterly

DEPENDENCIES:
    - hashlib: SHA-256 cryptographic hashing
    - typing: Type hints for proof structures

SECURITY CLASSIFICATION: Internal
================================================================================
"""

import hashlib
from typing import TYPE_CHECKING, List, Optional, Tuple

if TYPE_CHECKING:
    from ussd_ledger.domain.shared.value_objects import MerkleProof


class MerkleNode:
    """Node in a Merkle tree."""
    
    def __init__(self, hash_value: str, left: Optional["MerkleNode"] = None, right: Optional["MerkleNode"] = None):
        self.hash = hash_value
        self.left = left
        self.right = right
        self.is_leaf = left is None and right is None
    
    @classmethod
    def from_data(cls, data: bytes) -> "MerkleNode":
        """Create a leaf node from data."""
        hash_value = hashlib.sha256(data).hexdigest()
        return cls(hash_value)
    
    @classmethod
    def combine(cls, left: "MerkleNode", right: "MerkleNode") -> "MerkleNode":
        """Combine two nodes to create a parent node."""
        combined = bytes.fromhex(left.hash) + bytes.fromhex(right.hash)
        hash_value = hashlib.sha256(combined).hexdigest()
        return cls(hash_value, left, right)


class MerkleTree:
    """Merkle tree for batch verification."""
    
    def __init__(self, leaves: List[MerkleNode]):
        self.leaves = leaves
        self.root: Optional[MerkleNode] = None
        self._build_tree()
    
    def _build_tree(self) -> None:
        """Build the Merkle tree from leaves."""
        if not self.leaves:
            return
        
        current_level = self.leaves[:]
        
        # Build tree bottom-up
        while len(current_level) > 1:
            next_level = []
            
            for i in range(0, len(current_level), 2):
                left = current_level[i]
                
                # If odd number of nodes, duplicate the last one
                if i + 1 < len(current_level):
                    right = current_level[i + 1]
                else:
                    right = left
                
                parent = MerkleNode.combine(left, right)
                next_level.append(parent)
            
            current_level = next_level
        
        self.root = current_level[0]
    
    @property
    def root_hash(self) -> Optional[str]:
        """Get the Merkle root hash."""
        return self.root.hash if self.root else None
    
    def get_proof(self, leaf_index: int) -> Optional["MerkleProof"]:
        """Generate inclusion proof for a leaf."""
        from ussd_ledger.domain.shared.value_objects import MerkleProof
        
        if not (0 <= leaf_index < len(self.leaves)):
            return None
        
        proof_path = []
        current_index = leaf_index
        current_level = self.leaves[:]
        
        while len(current_level) > 1:
            next_level = []
            
            for i in range(0, len(current_level), 2):
                left = current_level[i]
                
                if i + 1 < len(current_level):
                    right = current_level[i + 1]
                else:
                    right = left
                
                # If this is our node pair, add sibling to proof
                if i == current_index or i + 1 == current_index:
                    if current_index == i:
                        # We're the left, sibling is right
                        proof_path.append(right.hash)
                    else:
                        # We're the right, sibling is left
                        proof_path.append(left.hash)
                
                parent = MerkleNode.combine(left, right)
                next_level.append(parent)
            
            current_index //= 2
            current_level = next_level
        
        return MerkleProof(
            root_hash=self.root_hash or "",
            leaf_hash=self.leaves[leaf_index].hash,
            proof_path=proof_path,
            leaf_index=leaf_index,
            total_leaves=len(self.leaves),
        )
    
    @classmethod
    def from_hashes(cls, hashes: List[str]) -> "MerkleTree":
        """Build tree from existing hashes."""
        leaves = [MerkleNode(h) for h in hashes]
        return cls(leaves)


class MerkleTreeService:
    """
    Merkle tree computation service
    
    Builds Merkle trees for batch transaction verification.
    Allows efficient verification that a transaction was included
    in a batch without revealing all transactions.
    """
    
    def build_tree(
        self,
        transaction_hashes: List[str],
    ) -> MerkleTree:
        """Build Merkle tree from transaction hashes."""
        return MerkleTree.from_hashes(transaction_hashes)
    
    def compute_root(
        self,
        transaction_hashes: List[str],
    ) -> Optional[str]:
        """Compute Merkle root hash."""
        tree = self.build_tree(transaction_hashes)
        return tree.root_hash
    
    def generate_proof(
        self,
        transaction_hashes: List[str],
        target_hash: str,
    ) -> Optional["MerkleProof"]:
        """
        Generate inclusion proof for a transaction.
        
        Returns proof that can be verified without access to all transactions.
        """
        try:
            leaf_index = transaction_hashes.index(target_hash)
        except ValueError:
            return None
        
        tree = self.build_tree(transaction_hashes)
        return tree.get_proof(leaf_index)
    
    def verify_proof(self, proof: "MerkleProof") -> bool:
        """Verify Merkle inclusion proof."""
        return proof.verify()
    
    def verify_batch(
        self,
        transaction_hashes: List[str],
        expected_root: str,
    ) -> bool:
        """Verify that a batch of transactions produces expected root."""
        computed_root = self.compute_root(transaction_hashes)
        return computed_root == expected_root


class Block:
    """Block containing multiple transactions for batch verification."""
    
    def __init__(
        self,
        block_id: str,
        transaction_hashes: List[str],
        previous_block_hash: Optional[str] = None,
        timestamp: Optional[str] = None,
    ):
        self.block_id = block_id
        self.transaction_hashes = transaction_hashes
        self.previous_block_hash = previous_block_hash
        self.timestamp = timestamp
        self.merkle_root: Optional[str] = None
        self._compute_merkle_root()
    
    def _compute_merkle_root(self) -> None:
        """Compute Merkle root for block."""
        service = MerkleTreeService()
        self.merkle_root = service.compute_root(self.transaction_hashes)
    
    def compute_block_hash(self) -> str:
        """Compute block hash including previous block reference."""
        import json
        
        data = {
            "block_id": self.block_id,
            "merkle_root": self.merkle_root,
            "previous_block_hash": self.previous_block_hash,
            "timestamp": self.timestamp,
            "transaction_count": len(self.transaction_hashes),
        }
        
        canonical = json.dumps(data, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
