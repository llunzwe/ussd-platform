"""PostgreSQL blockchain and advanced security repositories.

Implements blockchain and ZK tables:
- zk_proofs.proof_requests, zk_proofs.proof_results
- blockchain.witness_confirmations, blockchain.witness_quorums
- consensus.replicas, consensus.leader_election
- ab_testing.experiments, ab_testing.variants, ab_testing.assignments
"""

import json
import logging
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

import asyncpg

from ussd_ledger.domain.ports.repositories import PaginatedResult, Pagination

logger = logging.getLogger(__name__)


class PostgresqlZkProofRequestRepository:
    """Repository for zk_proofs.proof_requests - Zero-knowledge proofs."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "zk_proofs"
    
    async def create_request(
        self,
        proof_type: str,  # range, membership, ownership, compliance
        statement: str,
        witness_data: Dict[str, Any],
        public_inputs: Dict[str, Any],
        requested_by: UUID,
        priority: str = "normal",  # low, normal, high, critical
    ) -> UUID:
        """Create ZK proof request."""
        request_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.proof_requests (
                    request_id, proof_type, statement, witness_data, public_inputs,
                    status, requested_by, priority, created_at
                ) VALUES ($1, $2, $3, $4, $5, 'pending', $6, $7, NOW())
                """,
                request_id, proof_type, statement,
                json.dumps(witness_data), json.dumps(public_inputs),
                requested_by, priority,
            )
        
        return request_id
    
    async def get_request(self, request_id: UUID) -> Optional[Dict[str, Any]]:
        """Get proof request."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT pr.*, u.full_name as requester_name
                FROM {self.schema}.proof_requests pr
                JOIN {self.schema}.users u ON pr.requested_by = u.user_id
                WHERE pr.request_id = $1
                """,
                request_id,
            )
            return dict(row) if row else None
    
    async def update_status(
        self,
        request_id: UUID,
        status: str,  # pending, processing, completed, failed
        error_message: Optional[str] = None,
    ) -> bool:
        """Update request status."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.proof_requests
                SET status = $2, error_message = $3, updated_at = NOW()
                WHERE request_id = $1
                """,
                request_id, status, error_message,
            )
            return "UPDATE 1" in result
    
    async def get_pending_requests(
        self,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """Get pending proof requests."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.proof_requests
                WHERE status = 'pending'
                ORDER BY 
                    CASE priority
                        WHEN 'critical' THEN 1
                        WHEN 'high' THEN 2
                        WHEN 'normal' THEN 3
                        ELSE 4
                    END,
                    created_at ASC
                LIMIT $1
                """,
                limit,
            )
            return [dict(row) for row in rows]


class PostgresqlZkProofResultRepository:
    """Repository for zk_proofs.proof_results - ZK proof results."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "zk_proofs"
    
    async def store_result(
        self,
        request_id: UUID,
        proof_data: str,  # Serialized proof
        verification_key: str,
        is_valid: bool,
        verification_time_ms: int,
        prover_time_ms: int,
        proof_size_bytes: int,
    ) -> UUID:
        """Store proof result."""
        result_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.proof_results (
                    result_id, request_id, proof_data, verification_key,
                    is_valid, verification_time_ms, prover_time_ms,
                    proof_size_bytes, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())
                """,
                result_id, request_id, proof_data, verification_key,
                is_valid, verification_time_ms, prover_time_ms, proof_size_bytes,
            )
            
            # Update request status
            await conn.execute(
                f"""
                UPDATE {self.schema}.proof_requests
                SET status = 'completed', updated_at = NOW()
                WHERE request_id = $1
                """,
                request_id,
            )
        
        return result_id
    
    async def verify_proof(
        self,
        result_id: UUID,
        verifier: UUID,
        is_valid: bool,
        error_message: Optional[str] = None,
    ) -> UUID:
        """Record proof verification."""
        verification_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.proof_verifications (
                    verification_id, result_id, verifier, is_valid,
                    error_message, verified_at
                ) VALUES ($1, $2, $3, $4, $5, NOW())
                """,
                verification_id, result_id, verifier, is_valid, error_message,
            )
        
        return verification_id
    
    async def get_proof_for_statement(
        self,
        statement_hash: str,
    ) -> Optional[Dict[str, Any]]:
        """Get proof by statement hash."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT pr.* FROM {self.schema}.proof_results pr
                JOIN {self.schema}.proof_requests pq ON pr.request_id = pq.request_id
                WHERE pq.statement_hash = $1
                AND pr.is_valid = true
                ORDER BY pr.created_at DESC
                LIMIT 1
                """,
                statement_hash,
            )
            return dict(row) if row else None


class PostgresqlWitnessConfirmationRepository:
    """Repository for blockchain.witness_confirmations - Multi-party witness."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "blockchain"
    
    async def create_confirmation(
        self,
        ledger_entry_id: UUID,
        witness_node_id: str,
        confirmation_type: str = "hash",  # hash, signature, merkle
        confirmation_data: Optional[str] = None,
        witness_signature: Optional[str] = None,
    ) -> UUID:
        """Create witness confirmation."""
        confirmation_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.witness_confirmations (
                    confirmation_id, ledger_entry_id, witness_node_id,
                    confirmation_type, confirmation_data, witness_signature,
                    status, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, 'pending', NOW())
                ON CONFLICT (ledger_entry_id, witness_node_id) DO UPDATE
                SET confirmation_data = EXCLUDED.confirmation_data,
                    witness_signature = EXCLUDED.witness_signature,
                    updated_at = NOW()
                """,
                confirmation_id, ledger_entry_id, witness_node_id,
                confirmation_type, confirmation_data, witness_signature,
            )
        
        return confirmation_id
    
    async def confirm(
        self,
        confirmation_id: UUID,
        confirmation_data: str,
        witness_signature: str,
    ) -> bool:
        """Record witness confirmation."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.witness_confirmations
                SET confirmation_data = $2,
                    witness_signature = $3,
                    status = 'confirmed',
                    confirmed_at = NOW(),
                    updated_at = NOW()
                WHERE confirmation_id = $1
                """,
                confirmation_id, confirmation_data, witness_signature,
            )
            return "UPDATE 1" in result
    
    async def get_confirmations_for_entry(
        self,
        ledger_entry_id: UUID,
    ) -> List[Dict[str, Any]]:
        """Get all confirmations for ledger entry."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.witness_confirmations
                WHERE ledger_entry_id = $1
                ORDER BY created_at
                """,
                ledger_entry_id,
            )
            return [dict(row) for row in rows]
    
    async def check_quorum(
        self,
        ledger_entry_id: UUID,
        required_confirmations: int,
    ) -> bool:
        """Check if quorum is reached."""
        async with self.pool.acquire() as conn:
            count = await conn.fetchval(
                f"""
                SELECT COUNT(*) FROM {self.schema}.witness_confirmations
                WHERE ledger_entry_id = $1
                AND status = 'confirmed'
                """,
                ledger_entry_id,
            )
            return count >= required_confirmations


class PostgresqlWitnessQuorumRepository:
    """Repository for blockchain.witness_quorums - Quorum configuration."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "blockchain"
    
    async def configure_quorum(
        self,
        quorum_name: str,
        required_confirmations: int,
        total_witnesses: int,
        witness_node_ids: List[str],
        entry_types: List[str],  # Which entry types require this quorum
    ) -> UUID:
        """Configure witness quorum."""
        quorum_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.witness_quorums (
                    quorum_id, quorum_name, required_confirmations,
                    total_witnesses, witness_node_ids, entry_types,
                    is_active, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, true, NOW())
                ON CONFLICT (quorum_name) DO UPDATE
                SET required_confirmations = EXCLUDED.required_confirmations,
                    total_witnesses = EXCLUDED.total_witnesses,
                    witness_node_ids = EXCLUDED.witness_node_ids,
                    updated_at = NOW()
                """,
                quorum_id, quorum_name, required_confirmations,
                total_witnesses, witness_node_ids, entry_types,
            )
        
        return quorum_id
    
    async def get_quorum_for_entry_type(
        self,
        entry_type: str,
    ) -> Optional[Dict[str, Any]]:
        """Get quorum config for entry type."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.witness_quorums
                WHERE $1 = ANY(entry_types)
                AND is_active = true
                ORDER BY required_confirmations DESC
                LIMIT 1
                """,
                entry_type,
            )
            return dict(row) if row else None
    
    async def update_quorum_status(
        self,
        quorum_id: UUID,
        is_active: bool,
    ) -> bool:
        """Update quorum status."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.witness_quorums
                SET is_active = $2, updated_at = NOW()
                WHERE quorum_id = $1
                """,
                quorum_id, is_active,
            )
            return "UPDATE 1" in result


class PostgresqlConsensusReplicaRepository:
    """Repository for consensus.replicas - Raft/PBFT consensus."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "consensus"
    
    async def register_replica(
        self,
        replica_id: str,
        node_address: str,
        region: str,
        replica_type: str = "follower",  # leader, follower, candidate
    ) -> UUID:
        """Register consensus replica."""
        record_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.replicas (
                    record_id, replica_id, node_address, region,
                    replica_type, status, last_heartbeat, created_at
                ) VALUES ($1, $2, $3, $4, $5, 'active', NOW(), NOW())
                ON CONFLICT (replica_id) DO UPDATE
                SET node_address = EXCLUDED.node_address,
                    region = EXCLUDED.region,
                    last_heartbeat = NOW(),
                    updated_at = NOW()
                """,
                record_id, replica_id, node_address, region, replica_type,
            )
        
        return record_id
    
    async def update_heartbeat(self, replica_id: str) -> bool:
        """Update replica heartbeat."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.replicas
                SET last_heartbeat = NOW(), updated_at = NOW()
                WHERE replica_id = $1
                """,
                replica_id,
            )
            return "UPDATE 1" in result
    
    async def update_role(
        self,
        replica_id: str,
        new_role: str,
        term: int,
    ) -> bool:
        """Update replica role (leader election)."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.replicas
                SET replica_type = $2, current_term = $3,
                    last_role_change = NOW(), updated_at = NOW()
                WHERE replica_id = $1
                """,
                replica_id, new_role, term,
            )
            return "UPDATE 1" in result
    
    async def get_leader(self) -> Optional[Dict[str, Any]]:
        """Get current leader."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.replicas
                WHERE replica_type = 'leader'
                AND status = 'active'
                AND last_heartbeat > NOW() - INTERVAL '5 seconds'
                ORDER BY current_term DESC
                LIMIT 1
                """
            )
            return dict(row) if row else None
    
    async def get_active_replicas(self) -> List[Dict[str, Any]]:
        """Get active replicas."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.replicas
                WHERE status = 'active'
                AND last_heartbeat > NOW() - INTERVAL '10 seconds'
                ORDER BY replica_type, region
                """
            )
            return [dict(row) for row in rows]
    
    async def get_unhealthy_replicas(self) -> List[Dict[str, Any]]:
        """Get unhealthy replicas."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.replicas
                WHERE status = 'active'
                AND last_heartbeat < NOW() - INTERVAL '10 seconds'
                ORDER BY last_heartbeat
                """
            )
            return [dict(row) for row in rows]


class PostgresqlConsensusLogRepository:
    """Repository for consensus.log_entries - Distributed log."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "consensus"
    
    async def append_entry(
        self,
        term: int,
        index: int,
        command: str,
        data: Dict[str, Any],
        leader_id: str,
    ) -> UUID:
        """Append log entry."""
        entry_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.log_entries (
                    entry_id, term, index, command, data,
                    leader_id, status, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, 'uncommitted', NOW())
                ON CONFLICT (term, index) DO UPDATE
                SET command = EXCLUDED.command,
                    data = EXCLUDED.data,
                    leader_id = EXCLUDED.leader_id,
                    updated_at = NOW()
                """,
                entry_id, term, index, command, json.dumps(data), leader_id,
            )
        
        return entry_id
    
    async def commit_entry(self, entry_id: UUID) -> bool:
        """Commit log entry."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.log_entries
                SET status = 'committed', committed_at = NOW(), updated_at = NOW()
                WHERE entry_id = $1
                """,
                entry_id,
            )
            return "UPDATE 1" in result
    
    async def get_uncommitted_entries(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Get uncommitted entries."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.log_entries
                WHERE status = 'uncommitted'
                ORDER BY term, index
                LIMIT $1
                """,
                limit,
            )
            return [dict(row) for row in rows]
    
    async def get_entries_since(
        self,
        last_index: int,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """Get entries since index."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.log_entries
                WHERE index > $1
                ORDER BY term, index
                LIMIT $2
                """,
                last_index, limit,
            )
            return [dict(row) for row in rows]


class PostgresqlAbExperimentRepository:
    """Repository for ab_testing.experiments - A/B testing."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "ab_testing"
    
    async def create_experiment(
        self,
        experiment_name: str,
        experiment_type: str,  # ui, algorithm, pricing, feature
        hypothesis: str,
        success_metric: str,
        start_date: datetime,
        end_date: datetime,
        created_by: UUID,
        target_audience: Optional[Dict[str, Any]] = None,
        traffic_allocation: Decimal = Decimal("50.00"),
        min_sample_size: int = 1000,
        confidence_level: Decimal = Decimal("95.00"),
    ) -> UUID:
        """Create A/B experiment."""
        experiment_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.experiments (
                    experiment_id, experiment_name, experiment_type, hypothesis,
                    success_metric, start_date, end_date, target_audience,
                    traffic_allocation, min_sample_size, confidence_level,
                    status, created_by, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 
                          'draft', $12, NOW())
                """,
                experiment_id, experiment_name, experiment_type, hypothesis,
                success_metric, start_date, end_date, created_by,
                json.dumps(target_audience) if target_audience else None,
                traffic_allocation, min_sample_size, confidence_level,
            )
        
        return experiment_id
    
    async def get_experiment(self, experiment_id: UUID) -> Optional[Dict[str, Any]]:
        """Get experiment."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT e.*, u.full_name as creator_name,
                       (SELECT COUNT(*) FROM {self.schema}.variants 
                        WHERE experiment_id = e.experiment_id) as variant_count,
                       (SELECT COUNT(*) FROM {self.schema}.assignments 
                        WHERE experiment_id = e.experiment_id) as total_participants
                FROM {self.schema}.experiments e
                JOIN {self.schema}.users u ON e.created_by = u.user_id
                WHERE e.experiment_id = $1
                """,
                experiment_id,
            )
            return dict(row) if row else None
    
    async def start_experiment(self, experiment_id: UUID) -> bool:
        """Start experiment."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.experiments
                SET status = 'running', actual_start_date = NOW(), updated_at = NOW()
                WHERE experiment_id = $1
                AND status = 'draft'
                """,
                experiment_id,
            )
            return "UPDATE 1" in result
    
    async def stop_experiment(
        self,
        experiment_id: UUID,
        stopped_by: UUID,
        reason: str,
    ) -> bool:
        """Stop experiment early."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.experiments
                SET status = 'stopped',
                    actual_end_date = NOW(),
                    stop_reason = $3,
                    updated_at = NOW()
                WHERE experiment_id = $1
                """,
                experiment_id, stopped_by, reason,
            )
            return "UPDATE 1" in result
    
    async def complete_experiment(
        self,
        experiment_id: UUID,
        winner_variant_id: Optional[UUID] = None,
    ) -> bool:
        """Mark experiment as completed."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.experiments
                SET status = 'completed',
                    actual_end_date = NOW(),
                    winner_variant_id = $2,
                    updated_at = NOW()
                WHERE experiment_id = $1
                """,
                experiment_id, winner_variant_id,
            )
            return "UPDATE 1" in result
    
    async def list_running_experiments(
        self,
        experiment_type: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """List running experiments."""
        async with self.pool.acquire() as conn:
            query = f"SELECT * FROM {self.schema}.experiments WHERE status = 'running'"
            params = []
            
            if experiment_type:
                query += f" AND experiment_type = ${len(params) + 1}"
                params.append(experiment_type)
            
            query += " ORDER BY start_date"
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]


class PostgresqlAbVariantRepository:
    """Repository for ab_testing.variants - Experiment variants."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "ab_testing"
    
    async def create_variant(
        self,
        experiment_id: UUID,
        variant_name: str,  # control, variant_a, variant_b
        variant_config: Dict[str, Any],
        traffic_weight: Decimal = Decimal("50.00"),
        description: Optional[str] = None,
    ) -> UUID:
        """Create experiment variant."""
        variant_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.variants (
                    variant_id, experiment_id, variant_name, variant_config,
                    traffic_weight, description, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, NOW())
                """,
                variant_id, experiment_id, variant_name,
                json.dumps(variant_config), traffic_weight, description,
            )
        
        return variant_id
    
    async def get_variants_for_experiment(
        self,
        experiment_id: UUID,
    ) -> List[Dict[str, Any]]:
        """Get all variants for experiment."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT v.*,
                       COUNT(a.assignment_id) as participant_count,
                       COUNT(a.assignment_id) FILTER (WHERE a.converted = true) as conversions
                FROM {self.schema}.variants v
                LEFT JOIN {self.schema}.assignments a ON v.variant_id = a.variant_id
                WHERE v.experiment_id = $1
                GROUP BY v.variant_id
                ORDER BY v.variant_name
                """,
                experiment_id,
            )
            return [dict(row) for row in rows]
    
    async def calculate_conversion_rate(
        self,
        variant_id: UUID,
    ) -> Optional[Decimal]:
        """Calculate conversion rate for variant."""
        async with self.pool.acquire() as conn:
            result = await conn.fetchrow(
                f"""
                SELECT 
                    COUNT(*) as total,
                    COUNT(*) FILTER (WHERE converted = true) as conversions
                FROM {self.schema}.assignments
                WHERE variant_id = $1
                """,
                variant_id,
            )
            
            if result and result["total"] > 0:
                return Decimal(result["conversions"] / result["total"] * 100)
            return None


class PostgresqlAbAssignmentRepository:
    """Repository for ab_testing.assignments - User assignments."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "ab_testing"
    
    async def assign_user(
        self,
        experiment_id: UUID,
        user_id: str,
        variant_id: UUID,
    ) -> UUID:
        """Assign user to variant."""
        assignment_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.assignments (
                    assignment_id, experiment_id, user_id, variant_id, assigned_at
                ) VALUES ($1, $2, $3, $4, NOW())
                ON CONFLICT (experiment_id, user_id) DO UPDATE
                SET variant_id = EXCLUDED.variant_id,
                    assigned_at = NOW()
                """,
                assignment_id, experiment_id, user_id, variant_id,
            )
        
        return assignment_id
    
    async def get_variant_for_user(
        self,
        experiment_id: UUID,
        user_id: str,
    ) -> Optional[UUID]:
        """Get variant assignment for user."""
        async with self.pool.acquire() as conn:
            return await conn.fetchval(
                f"""
                SELECT variant_id FROM {self.schema}.assignments
                WHERE experiment_id = $1 AND user_id = $2
                """,
                experiment_id, user_id,
            )
    
    async def record_conversion(
        self,
        experiment_id: UUID,
        user_id: str,
        conversion_value: Optional[Decimal] = None,
    ) -> bool:
        """Record conversion for user."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.assignments
                SET converted = true,
                    conversion_value = $3,
                    converted_at = NOW()
                WHERE experiment_id = $1 AND user_id = $2
                AND converted = false
                """,
                experiment_id, user_id, conversion_value,
            )
            return "UPDATE 1" in result
    
    async def get_experiment_stats(
        self,
        experiment_id: UUID,
    ) -> Dict[str, Any]:
        """Get experiment statistics."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT 
                    v.variant_name,
                    COUNT(a.assignment_id) as participants,
                    COUNT(a.assignment_id) FILTER (WHERE a.converted = true) as conversions,
                    AVG(a.conversion_value) as avg_conversion_value
                FROM {self.schema}.variants v
                LEFT JOIN {self.schema}.assignments a ON v.variant_id = a.variant_id
                WHERE v.experiment_id = $1
                GROUP BY v.variant_id, v.variant_name
                ORDER BY v.variant_name
                """,
                experiment_id,
            )
            
            stats = {
                "total_participants": 0,
                "total_conversions": 0,
                "variants": [],
            }
            
            for row in rows:
                participants = row["participants"] or 0
                conversions = row["conversions"] or 0
                stats["total_participants"] += participants
                stats["total_conversions"] += conversions
                stats["variants"].append({
                    "variant_name": row["variant_name"],
                    "participants": participants,
                    "conversions": conversions,
                    "conversion_rate": (conversions / participants * 100) if participants > 0 else 0,
                    "avg_value": row["avg_conversion_value"] or 0,
                })
            
            return stats


__all__ = [
    "PostgresqlZkProofRequestRepository",
    "PostgresqlZkProofResultRepository",
    "PostgresqlWitnessConfirmationRepository",
    "PostgresqlWitnessQuorumRepository",
    "PostgresqlConsensusReplicaRepository",
    "PostgresqlConsensusLogRepository",
    "PostgresqlAbExperimentRepository",
    "PostgresqlAbVariantRepository",
    "PostgresqlAbAssignmentRepository",
]
