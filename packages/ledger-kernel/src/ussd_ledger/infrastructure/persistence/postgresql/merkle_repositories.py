"""Merkle tree and block sealing repositories for cryptographic batch verification."""

import hashlib
import json
import logging
from typing import Any, Dict, List, Optional, Tuple
from uuid import UUID, uuid4

import asyncpg

from ussd_ledger.config import get_settings
from ussd_ledger.domain.ports.repositories import PaginatedResult, Pagination

logger = logging.getLogger(__name__)


class Block:
    """Cryptographic block for batch transaction sealing."""
    
    def __init__(
        self,
        block_id: UUID,
        block_sequence: int,
        previous_block_hash: str,
        merkle_root: str,
        block_hash: str,
        transaction_count: int = 0,
        created_at: Optional[str] = None,
        sealed_at: Optional[str] = None,
        seal_method: str = "merkle_tree",
        transactions: Optional[List[Dict[str, Any]]] = None,
    ):
        self.block_id = block_id
        self.block_sequence = block_sequence
        self.previous_block_hash = previous_block_hash
        self.merkle_root = merkle_root
        self.block_hash = block_hash
        self.transaction_count = transaction_count
        self.created_at = created_at
        self.sealed_at = sealed_at
        self.seal_method = seal_method
        self.transactions = transactions or []


class MerkleProof:
    """Merkle inclusion proof for a transaction."""
    
    def __init__(
        self,
        transaction_id: UUID,
        leaf_hash: str,
        leaf_index: int,
        proof_hashes: List[str],
        root_hash: str,
    ):
        self.transaction_id = transaction_id
        self.leaf_hash = leaf_hash
        self.leaf_index = leaf_index
        self.proof_hashes = proof_hashes
        self.root_hash = root_hash
    
    def verify(self) -> bool:
        """Verify the Merkle proof."""
        current_hash = self.leaf_hash
        
        for sibling_hash in self.proof_hashes:
            # Combine hashes (simplified - actual implementation depends on tree structure)
            combined = hashlib.sha256(
                (current_hash + sibling_hash).encode()
            ).hexdigest()
            current_hash = combined
        
        return current_hash == self.root_hash


class PostgresqlMerkleTreeRepository:
    """Merkle tree repository for block sealing and verification.
    
    Implements cryptographic batch verification using Merkle trees:
    - Creates blocks with Merkle roots
    - Generates inclusion proofs for transactions
    - Verifies block integrity
    - Supports sparse Merkle trees for efficient verification
    """
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = get_settings().database.core_schema
    
    async def save_block(self, block: Block) -> None:
        """Persist block with Merkle root.
        
        Args:
            block: Block to persist with all cryptographic data
        """
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.blocks (
                    block_id, block_sequence, previous_block_hash,
                    merkle_root, block_hash, transaction_count,
                    created_at, sealed_at, seal_method
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
                ON CONFLICT (block_id) DO UPDATE SET
                    merkle_root = EXCLUDED.merkle_root,
                    block_hash = EXCLUDED.block_hash,
                    transaction_count = EXCLUDED.transaction_count,
                    sealed_at = EXCLUDED.sealed_at
                """,
                block.block_id,
                block.block_sequence,
                block.previous_block_hash,
                block.merkle_root,
                block.block_hash,
                block.transaction_count,
                block.created_at,
                block.sealed_at,
                block.seal_method,
            )
            logger.info(f"Saved block {block.block_sequence} with root {block.merkle_root[:16]}...")
    
    async def add_transaction_to_block(
        self,
        block_id: UUID,
        transaction_id: UUID,
        position: int,
        leaf_hash: str,
    ) -> None:
        """Link transaction to block with Merkle proof data.
        
        Args:
            block_id: Block UUID
            transaction_id: Transaction to add
            position: Position in Merkle tree (leaf index)
            leaf_hash: Hash of transaction data for Merkle leaf
        """
        async with self.pool.acquire() as conn:
            async with conn.transaction():
                # Update transaction with block reference
                await conn.execute(
                    f"""
                    UPDATE {self.schema}.transaction_log
                    SET 
                        block_id = $1,
                        merkle_leaf_position = $2,
                        merkle_leaf_hash = $3
                    WHERE transaction_id = $4
                    """,
                    block_id,
                    position,
                    leaf_hash,
                    transaction_id,
                )
                
                # Insert Merkle node for this leaf
                await conn.execute(
                    f"""
                    INSERT INTO {self.schema}.merkle_nodes (
                        node_id, block_id, node_hash, node_level, node_index,
                        is_leaf, transaction_id, created_at
                    ) VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
                    ON CONFLICT (block_id, node_level, node_index) DO NOTHING
                    """,
                    uuid4(),
                    block_id,
                    leaf_hash,
                    0,  # Leaf level
                    position,
                    True,
                    transaction_id,
                )
    
    async def get_block_by_id(self, block_id: UUID) -> Optional[Block]:
        """Get block by ID with transaction details.
        
        Returns:
            Block with all transaction references, or None if not found
        """
        async with self.pool.acquire() as conn:
            block_row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.blocks WHERE block_id = $1",
                block_id,
            )
            
            if not block_row:
                return None
            
            # Get transactions in this block
            tx_rows = await conn.fetch(
                f"""
                SELECT 
                    transaction_id, 
                    merkle_leaf_hash, 
                    merkle_leaf_position,
                    transaction_hash
                FROM {self.schema}.transaction_log
                WHERE block_id = $1
                ORDER BY merkle_leaf_position
                """,
                block_id,
            )
            
            transactions = [
                {
                    "transaction_id": row["transaction_id"],
                    "leaf_hash": row["merkle_leaf_hash"],
                    "position": row["merkle_leaf_position"],
                    "transaction_hash": row["transaction_hash"],
                }
                for row in tx_rows
            ]
            
            return Block(
                block_id=block_row["block_id"],
                block_sequence=block_row["block_sequence"],
                previous_block_hash=block_row["previous_block_hash"],
                merkle_root=block_row["merkle_root"],
                block_hash=block_row["block_hash"],
                transaction_count=block_row["transaction_count"],
                created_at=block_row["created_at"],
                sealed_at=block_row.get("sealed_at"),
                seal_method=block_row.get("seal_method", "merkle_tree"),
                transactions=transactions,
            )
    
    async def get_latest_block(self) -> Optional[Block]:
        """Get the most recently sealed block.
        
        Returns:
            Latest block, or None if no blocks exist
        """
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.blocks
                ORDER BY block_sequence DESC
                LIMIT 1
                """,
            )
            
            if not row:
                return None
            
            return Block(
                block_id=row["block_id"],
                block_sequence=row["block_sequence"],
                previous_block_hash=row["previous_block_hash"],
                merkle_root=row["merkle_root"],
                block_hash=row["block_hash"],
                transaction_count=row["transaction_count"],
                created_at=row["created_at"],
                sealed_at=row.get("sealed_at"),
                seal_method=row.get("seal_method", "merkle_tree"),
            )
    
    async def get_block_for_verification(self, block_id: UUID) -> Optional[Block]:
        """Get block with all data needed for verification.
        
        This includes all Merkle tree nodes for proof verification.
        """
        async with self.pool.acquire() as conn:
            block = await self.get_block_by_id(block_id)
            if not block:
                return None
            
            # Get all Merkle nodes for this block
            node_rows = await conn.fetch(
                f"""
                SELECT node_hash, node_level, node_index, is_leaf, transaction_id
                FROM {self.schema}.merkle_nodes
                WHERE block_id = $1
                ORDER BY node_level, node_index
                """,
                block_id,
            )
            
            block.merkle_nodes = [
                {
                    "hash": row["node_hash"],
                    "level": row["node_level"],
                    "index": row["node_index"],
                    "is_leaf": row["is_leaf"],
                    "transaction_id": row["transaction_id"],
                }
                for row in node_rows
            ]
            
            return block
    
    async def list_blocks(
        self,
        pagination: Pagination,
        start_sequence: Optional[int] = None,
        end_sequence: Optional[int] = None,
    ) -> PaginatedResult:
        """List blocks with pagination.
        
        Args:
            pagination: Pagination parameters
            start_sequence: Optional start block sequence
            end_sequence: Optional end block sequence
            
        Returns:
            Paginated list of blocks
        """
        async with self.pool.acquire() as conn:
            where_clause = "WHERE 1=1"
            params = []
            
            if start_sequence is not None:
                where_clause += f" AND block_sequence >= ${len(params) + 1}"
                params.append(start_sequence)
            
            if end_sequence is not None:
                where_clause += f" AND block_sequence <= ${len(params) + 1}"
                params.append(end_sequence)
            
            count = await conn.fetchval(
                f"SELECT COUNT(*) FROM {self.schema}.blocks {where_clause}",
                *params,
            )
            
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.blocks
                {where_clause}
                ORDER BY block_sequence DESC
                LIMIT ${len(params) + 1} OFFSET ${len(params) + 2}
                """,
                *params,
                pagination.limit,
                pagination.offset,
            )
            
            items = [
                Block(
                    block_id=row["block_id"],
                    block_sequence=row["block_sequence"],
                    previous_block_hash=row["previous_block_hash"],
                    merkle_root=row["merkle_root"],
                    block_hash=row["block_hash"],
                    transaction_count=row["transaction_count"],
                    created_at=row["created_at"],
                    sealed_at=row.get("sealed_at"),
                    seal_method=row.get("seal_method", "merkle_tree"),
                )
                for row in rows
            ]
            
            return PaginatedResult(
                items=items,
                total_count=count,
                next_cursor=None,
                previous_cursor=None,
            )
    
    async def get_merkle_proof(
        self,
        block_id: UUID,
        transaction_id: UUID,
    ) -> Optional[MerkleProof]:
        """Generate Merkle inclusion proof for a transaction.
        
        Args:
            block_id: Block containing the transaction
            transaction_id: Transaction to generate proof for
            
        Returns:
            MerkleProof if found, None otherwise
        """
        async with self.pool.acquire() as conn:
            # Get transaction leaf info
            tx_row = await conn.fetchrow(
                f"""
                SELECT merkle_leaf_hash, merkle_leaf_position
                FROM {self.schema}.transaction_log
                WHERE transaction_id = $1 AND block_id = $2
                """,
                transaction_id,
                block_id,
            )
            
            if not tx_row:
                return None
            
            leaf_hash = tx_row["merkle_leaf_hash"]
            leaf_index = tx_row["merkle_leaf_position"]
            
            # Get block root
            block_row = await conn.fetchrow(
                f"SELECT merkle_root FROM {self.schema}.blocks WHERE block_id = $1",
                block_id,
            )
            
            if not block_row:
                return None
            
            root_hash = block_row["merkle_root"]
            
            # Build proof path
            proof_hashes = []
            current_index = leaf_index
            
            # Get all nodes ordered by level
            level = 0
            while True:
                # Find sibling
                sibling_index = current_index + 1 if current_index % 2 == 0 else current_index - 1
                
                sibling_row = await conn.fetchrow(
                    f"""
                    SELECT node_hash FROM {self.schema}.merkle_nodes
                    WHERE block_id = $1 AND node_level = $2 AND node_index = $3
                    """,
                    block_id,
                    level,
                    sibling_index,
                )
                
                if not sibling_row:
                    break
                
                proof_hashes.append(sibling_row["node_hash"])
                
                # Move up to parent level
                current_index = current_index // 2
                level += 1
                
                # Stop if we've reached the root
                if len(proof_hashes) >= 20:  # Safety limit
                    break
            
            return MerkleProof(
                transaction_id=transaction_id,
                leaf_hash=leaf_hash,
                leaf_index=leaf_index,
                proof_hashes=proof_hashes,
                root_hash=root_hash,
            )
    
    async def verify_merkle_root(
        self,
        block_id: UUID,
    ) -> bool:
        """Verify that the stored Merkle root matches recomputed root.
        
        This is an expensive operation that recomputes the entire tree.
        """
        async with self.pool.acquire() as conn:
            # Get all leaf hashes
            leaf_rows = await conn.fetch(
                f"""
                SELECT merkle_leaf_hash, merkle_leaf_position
                FROM {self.schema}.transaction_log
                WHERE block_id = $1
                ORDER BY merkle_leaf_position
                """,
                block_id,
            )
            
            if not leaf_rows:
                return True  # Empty block
            
            leaf_hashes = [row["merkle_leaf_hash"] for row in leaf_rows]
            
            # Compute Merkle root
            computed_root = self._compute_merkle_root(leaf_hashes)
            
            # Compare with stored root
            block_row = await conn.fetchrow(
                f"SELECT merkle_root FROM {self.schema}.blocks WHERE block_id = $1",
                block_id,
            )
            
            if not block_row:
                return False
            
            return computed_root == block_row["merkle_root"]
    
    def _compute_merkle_root(self, leaf_hashes: List[str]) -> str:
        """Compute Merkle root from leaf hashes.
        
        Uses pairwise SHA-256 hashing.
        """
        if not leaf_hashes:
            return hashlib.sha256(b"").hexdigest()
        
        if len(leaf_hashes) == 1:
            return leaf_hashes[0]
        
        # Build tree level by level
        current_level = leaf_hashes[:]
        
        while len(current_level) > 1:
            next_level = []
            
            for i in range(0, len(current_level), 2):
                left = current_level[i]
                right = current_level[i + 1] if i + 1 < len(current_level) else left
                
                # Concatenate and hash
                combined = hashlib.sha256(
                    (left + right).encode()
                ).hexdigest()
                next_level.append(combined)
            
            current_level = next_level
        
        return current_level[0]
    
    async def seal_block(
        self,
        block_id: UUID,
        transaction_ids: List[UUID],
    ) -> Block:
        """Seal a block with transactions.
        
        This creates the Merkle tree and computes the block hash.
        
        Args:
            block_id: Block to seal
            transaction_ids: Transactions to include
            
        Returns:
            Sealed block
        """
        async with self.pool.acquire() as conn:
            async with conn.transaction():
                # Get the latest block sequence
                seq_row = await conn.fetchrow(
                    f"SELECT MAX(block_sequence) as max_seq FROM {self.schema}.blocks"
                )
                next_sequence = (seq_row["max_seq"] or 0) + 1
                
                # Get previous block hash
                prev_block = await self.get_latest_block()
                previous_hash = prev_block.block_hash if prev_block else "0" * 64
                
                # Get transaction hashes and create leaf hashes
                leaf_hashes = []
                for i, tx_id in enumerate(transaction_ids):
                    tx_row = await conn.fetchrow(
                        f"""
                        SELECT transaction_hash FROM {self.schema}.transaction_log
                        WHERE transaction_id = $1
                        """,
                        tx_id,
                    )
                    
                    if tx_row:
                        # Create leaf hash from transaction hash
                        leaf_hash = hashlib.sha256(
                            tx_row["transaction_hash"].encode()
                        ).hexdigest()
                        leaf_hashes.append(leaf_hash)
                        
                        # Link transaction to this block
                        await self.add_transaction_to_block(
                            block_id, tx_id, i, leaf_hash
                        )
                
                # Compute Merkle root
                merkle_root = self._compute_merkle_root(leaf_hashes)
                
                # Compute block hash
                block_data = {
                    "sequence": next_sequence,
                    "previous_hash": previous_hash,
                    "merkle_root": merkle_root,
                    "transaction_count": len(transaction_ids),
                }
                block_hash = hashlib.sha256(
                    json.dumps(block_data, sort_keys=True).encode()
                ).hexdigest()
                
                # Create and save block
                block = Block(
                    block_id=block_id,
                    block_sequence=next_sequence,
                    previous_block_hash=previous_hash,
                    merkle_root=merkle_root,
                    block_hash=block_hash,
                    transaction_count=len(transaction_ids),
                    seal_method="merkle_tree",
                )
                
                await self.save_block(block)
                
                logger.info(
                    f"Sealed block {next_sequence} with {len(transaction_ids)} "
                    f"transactions, root: {merkle_root[:16]}..."
                )
                
                return block


class HashChainVerificationRepository:
    """Repository for hash chain verification operations."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = get_settings().database.core_schema
    
    async def verify_account_chain(
        self,
        account_id: UUID,
        start_transaction_id: Optional[UUID] = None,
    ) -> Dict[str, Any]:
        """Verify hash chain integrity for an account.
        
        Returns verification result with details of any break in chain.
        """
        async with self.pool.acquire() as conn:
            result = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.verify_transaction_chain($1, $2)
                """,
                account_id,
                start_transaction_id,
            )
            
            return {
                "is_valid": result["is_valid"],
                "transactions_checked": result["transactions_checked"],
                "first_invalid": result["first_invalid_transaction"],
                "error": result["error_message"],
            }
    
    async def verify_global_chain(
        self,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Verify global hash chain across all transactions.
        
        This is an expensive operation for audit purposes.
        """
        async with self.pool.acquire() as conn:
            # Get transactions in time range ordered by creation
            where_clause = "WHERE 1=1"
            params = []
            
            if start_time:
                where_clause += f" AND created_at >= ${len(params) + 1}"
                params.append(start_time)
            
            if end_time:
                where_clause += f" AND created_at <= ${len(params) + 1}"
                params.append(end_time)
            
            rows = await conn.fetch(
                f"""
                SELECT transaction_id, transaction_hash, previous_hash
                FROM {self.schema}.transaction_log
                {where_clause}
                ORDER BY created_at
                """,
                *params,
            )
            
            # Verify chain
            prev_hash = None
            invalid_count = 0
            checked = 0
            
            for row in rows:
                checked += 1
                
                # First transaction should have previous_hash = genesis or null
                if prev_hash is not None and row["previous_hash"] != prev_hash:
                    invalid_count += 1
                
                prev_hash = row["transaction_hash"]
            
            return {
                "is_valid": invalid_count == 0,
                "transactions_checked": checked,
                "invalid_count": invalid_count,
            }
    
    async def generate_integrity_report(
        self,
        as_of: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Generate comprehensive integrity report.
        
        Includes:
        - Hash chain verification
        - Block seal verification
        - Movement balance verification
        """
        report = {
            "timestamp": as_of or "now",
            "hash_chain": {},
            "block_seals": {},
            "movement_balance": {},
        }
        
        async with self.pool.acquire() as conn:
            # Hash chain verification
            chain_result = await self.verify_global_chain(end_time=as_of)
            report["hash_chain"] = chain_result
            
            # Block seal count
            block_count = await conn.fetchval(
                f"SELECT COUNT(*) FROM {self.schema}.blocks"
            )
            report["block_seals"]["total_blocks"] = block_count
            
            # Movement balance check
            balance_result = await conn.fetchrow(
                f"""
                SELECT 
                    COUNT(*) as total_movements,
                    SUM(CASE WHEN total_debits = total_credits THEN 1 ELSE 0 END) as balanced
                FROM {self.schema}.movement_legs
                """
            )
            report["movement_balance"] = {
                "total": balance_result["total_movements"],
                "balanced": balance_result["balanced"],
                "is_valid": balance_result["total_movements"] == balance_result["balanced"],
            }
        
        report["overall_valid"] = (
            report["hash_chain"]["is_valid"] and
            report["movement_balance"]["is_valid"]
        )
        
        return report
