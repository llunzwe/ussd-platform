"""PostgreSQL workflow and process management repositories.

Implements workflow tables:
- workflow.definitions, workflow.instances, workflow.tasks
- workflow.transitions, workflow.history, workflow.schedules
- bpmn.process_models, bpmn.process_instances
- state_machines.states, state_machines.transitions
"""

import json
import logging
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from typing import Any, Dict, List, Optional, Set
from uuid import UUID, uuid4

import asyncpg

logger = logging.getLogger(__name__)


class PostgresqlWorkflowDefinitionRepository:
    """Repository for workflow.definitions - Workflow orchestration."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "workflow"
    
    async def create_definition(
        self,
        workflow_key: str,
        workflow_name: str,
        workflow_version: int,
        workflow_type: str,  # sequential, parallel, state_machine, bpmn
        definition_json: Dict[str, Any],
        created_by: UUID,
        description: Optional[str] = None,
        timeout_seconds: int = 3600,
        retry_policy: Optional[Dict[str, Any]] = None,
    ) -> UUID:
        """Create workflow definition."""
        definition_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.definitions (
                    definition_id, workflow_key, workflow_name, workflow_version,
                    workflow_type, definition_json, description, timeout_seconds,
                    retry_policy, is_active, created_by, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, true, $10, NOW())
                ON CONFLICT (workflow_key, workflow_version) DO UPDATE
                SET definition_json = EXCLUDED.definition_json,
                    updated_at = NOW()
                """,
                definition_id, workflow_key, workflow_name, workflow_version,
                workflow_type, json.dumps(definition_json), created_by, description,
                timeout_seconds, json.dumps(retry_policy) if retry_policy else None,
            )
        
        return definition_id
    
    async def get_definition(self, definition_id: UUID) -> Optional[Dict[str, Any]]:
        """Get workflow definition."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.definitions WHERE definition_id = $1",
                definition_id,
            )
            return dict(row) if row else None
    
    async def get_definition_by_key(
        self,
        workflow_key: str,
        version: Optional[int] = None,
    ) -> Optional[Dict[str, Any]]:
        """Get definition by key."""
        async with self.pool.acquire() as conn:
            if version:
                row = await conn.fetchrow(
                    f"""
                    SELECT * FROM {self.schema}.definitions
                    WHERE workflow_key = $1 AND workflow_version = $2
                    AND is_active = true
                    """,
                    workflow_key, version,
                )
            else:
                row = await conn.fetchrow(
                    f"""
                    SELECT * FROM {self.schema}.definitions
                    WHERE workflow_key = $1 AND is_active = true
                    ORDER BY workflow_version DESC
                    LIMIT 1
                    """,
                    workflow_key,
                )
            return dict(row) if row else None
    
    async def deprecate_definition(
        self,
        definition_id: UUID,
        deprecated_by: UUID,
    ) -> bool:
        """Deprecate workflow definition."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.definitions
                SET is_active = false, deprecated_at = NOW(), deprecated_by = $2
                WHERE definition_id = $1
                """,
                definition_id, deprecated_by,
            )
            return "UPDATE 1" in result
    
    async def list_definitions(
        self,
        workflow_type: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """List workflow definitions."""
        async with self.pool.acquire() as conn:
            if workflow_type:
                rows = await conn.fetch(
                    f"""
                    SELECT * FROM {self.schema}.definitions
                    WHERE workflow_type = $1 AND is_active = true
                    ORDER BY workflow_key, workflow_version DESC
                    """,
                    workflow_type,
                )
            else:
                rows = await conn.fetch(
                    f"""
                    SELECT * FROM {self.schema}.definitions
                    WHERE is_active = true
                    ORDER BY workflow_key, workflow_version DESC
                    """
                )
            return [dict(row) for row in rows]


class PostgresqlWorkflowInstanceRepository:
    """Repository for workflow.instances - Running workflows."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "workflow"
    
    async def create_instance(
        self,
        definition_id: UUID,
        business_key: Optional[str] = None,
        context_data: Optional[Dict[str, Any]] = None,
        priority: int = 5,
        parent_instance_id: Optional[UUID] = None,
        started_by: Optional[UUID] = None,
    ) -> UUID:
        """Create workflow instance."""
        instance_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.instances (
                    instance_id, definition_id, business_key, context_data,
                    status, priority, parent_instance_id, started_by, started_at
                ) VALUES ($1, $2, $3, $4, 'running', $5, $6, $7, NOW())
                """,
                instance_id, definition_id, business_key,
                json.dumps(context_data) if context_data else None,
                priority, parent_instance_id, started_by,
            )
        
        return instance_id
    
    async def get_instance(self, instance_id: UUID) -> Optional[Dict[str, Any]]:
        """Get workflow instance."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT wi.*, wd.workflow_name, wd.workflow_key
                FROM {self.schema}.instances wi
                JOIN {self.schema}.definitions wd ON wi.definition_id = wd.definition_id
                WHERE wi.instance_id = $1
                """,
                instance_id,
            )
            return dict(row) if row else None
    
    async def update_status(
        self,
        instance_id: UUID,
        status: str,  # running, suspended, completed, failed, cancelled
        error_message: Optional[str] = None,
    ) -> bool:
        """Update instance status."""
        async with self.pool.acquire() as conn:
            if status in ("completed", "failed", "cancelled"):
                result = await conn.execute(
                    f"""
                    UPDATE {self.schema}.instances
                    SET status = $2, error_message = $3, ended_at = NOW(), updated_at = NOW()
                    WHERE instance_id = $1
                    """,
                    instance_id, status, error_message,
                )
            else:
                result = await conn.execute(
                    f"""
                    UPDATE {self.schema}.instances
                    SET status = $2, error_message = $3, updated_at = NOW()
                    WHERE instance_id = $1
                    """,
                    instance_id, status, error_message,
                )
            return "UPDATE 1" in result
    
    async def suspend_instance(self, instance_id: UUID, reason: str) -> bool:
        """Suspend workflow instance."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.instances
                SET status = 'suspended', suspension_reason = $2, suspended_at = NOW(), updated_at = NOW()
                WHERE instance_id = $1 AND status = 'running'
                """,
                instance_id, reason,
            )
            return "UPDATE 1" in result
    
    async def resume_instance(self, instance_id: UUID) -> bool:
        """Resume suspended instance."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.instances
                SET status = 'running', resumed_at = NOW(), updated_at = NOW()
                WHERE instance_id = $1 AND status = 'suspended'
                """,
                instance_id,
            )
            return "UPDATE 1" in result
    
    async def get_running_instances(
        self,
        definition_id: Optional[UUID] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """Get running instances."""
        async with self.pool.acquire() as conn:
            if definition_id:
                rows = await conn.fetch(
                    f"""
                    SELECT * FROM {self.schema}.instances
                    WHERE definition_id = $1 AND status = 'running'
                    ORDER BY started_at DESC
                    LIMIT $2
                    """,
                    definition_id, limit,
                )
            else:
                rows = await conn.fetch(
                    f"""
                    SELECT * FROM {self.schema}.instances
                    WHERE status = 'running'
                    ORDER BY priority DESC, started_at ASC
                    LIMIT $1
                    """,
                    limit,
                )
            return [dict(row) for row in rows]
    
    async def get_stalled_instances(
        self,
        stalled_minutes: int = 60,
    ) -> List[Dict[str, Any]]:
        """Get stalled workflow instances."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT wi.*, wd.workflow_name
                FROM {self.schema}.instances wi
                JOIN {self.schema}.definitions wd ON wi.definition_id = wd.definition_id
                WHERE wi.status = 'running'
                AND wi.updated_at < NOW() - ($1 * INTERVAL '1 minute')
                ORDER BY wi.updated_at ASC
                """,
                stalled_minutes,
            )
            return [dict(row) for row in rows]


class PostgresqlWorkflowTaskRepository:
    """Repository for workflow.tasks - Individual workflow tasks."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "workflow"
    
    async def create_task(
        self,
        instance_id: UUID,
        task_key: str,
        task_type: str,  # service, user, script, sub_process, event
        task_config: Dict[str, Any],
        priority: int = 5,
        due_date: Optional[datetime] = None,
        assignee_id: Optional[UUID] = None,
        candidate_groups: Optional[List[str]] = None,
    ) -> UUID:
        """Create workflow task."""
        task_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.tasks (
                    task_id, instance_id, task_key, task_type, task_config,
                    status, priority, due_date, assignee_id, candidate_groups, created_at
                ) VALUES ($1, $2, $3, $4, $5, 'created', $6, $7, $8, $9, NOW())
                """,
                task_id, instance_id, task_key, task_type,
                json.dumps(task_config), priority, due_date,
                assignee_id, candidate_groups,
            )
        
        return task_id
    
    async def get_task(self, task_id: UUID) -> Optional[Dict[str, Any]]:
        """Get task."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT t.*, wi.business_key, wd.workflow_name
                FROM {self.schema}.tasks t
                JOIN {self.schema}.instances wi ON t.instance_id = wi.instance_id
                JOIN {self.schema}.definitions wd ON wi.definition_id = wd.definition_id
                WHERE t.task_id = $1
                """,
                task_id,
            )
            return dict(row) if row else None
    
    async def claim_task(self, task_id: UUID, assignee_id: UUID) -> bool:
        """Claim task for user."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.tasks
                SET assignee_id = $2, status = 'claimed', claimed_at = NOW(), updated_at = NOW()
                WHERE task_id = $1
                AND status IN ('created', 'ready')
                AND (assignee_id IS NULL OR assignee_id = $2)
                """,
                task_id, assignee_id,
            )
            return "UPDATE 1" in result
    
    async def complete_task(
        self,
        task_id: UUID,
        output_data: Optional[Dict[str, Any]] = None,
    ) -> bool:
        """Complete task."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.tasks
                SET status = 'completed',
                    output_data = $2,
                    completed_at = NOW(),
                    updated_at = NOW()
                WHERE task_id = $1
                AND status IN ('claimed', 'ready')
                """,
                task_id, json.dumps(output_data) if output_data else None,
            )
            return "UPDATE 1" in result
    
    async def fail_task(
        self,
        task_id: UUID,
        error_message: str,
        retry_count: int = 0,
    ) -> bool:
        """Mark task as failed."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.tasks
                SET status = 'failed',
                    error_message = $2,
                    retry_count = $3,
                    updated_at = NOW()
                WHERE task_id = $1
                """,
                task_id, error_message, retry_count,
            )
            return "UPDATE 1" in result
    
    async def get_tasks_for_user(
        self,
        user_id: UUID,
        user_groups: List[str],
        status: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Get tasks available to user."""
        async with self.pool.acquire() as conn:
            query = f"""
                SELECT t.*, wi.business_key, wd.workflow_name
                FROM {self.schema}.tasks t
                JOIN {self.schema}.instances wi ON t.instance_id = wi.instance_id
                JOIN {self.schema}.definitions wd ON wi.definition_id = wd.definition_id
                WHERE (t.assignee_id = $1 OR t.candidate_groups && $2)
            """
            params = [user_id, user_groups]
            
            if status:
                query += f" AND t.status = ${len(params) + 1}"
                params.append(status)
            else:
                query += " AND t.status IN ('created', 'ready', 'claimed')"
            
            query += " ORDER BY t.priority DESC, t.created_at ASC"
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]
    
    async def get_overdue_tasks(self) -> List[Dict[str, Any]]:
        """Get overdue tasks."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT t.*, wi.business_key, wd.workflow_name
                FROM {self.schema}.tasks t
                JOIN {self.schema}.instances wi ON t.instance_id = wi.instance_id
                JOIN {self.schema}.definitions wd ON wi.definition_id = wd.definition_id
                WHERE t.due_date < NOW()
                AND t.status NOT IN ('completed', 'cancelled')
                ORDER BY t.due_date ASC
                """
            )
            return [dict(row) for row in rows]


class PostgresqlWorkflowHistoryRepository:
    """Repository for workflow.history - Audit trail."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "workflow"
    
    async def record_event(
        self,
        instance_id: UUID,
        event_type: str,  # start, task_complete, transition, error, complete
        task_id: Optional[UUID] = None,
        from_state: Optional[str] = None,
        to_state: Optional[str] = None,
        event_data: Optional[Dict[str, Any]] = None,
        triggered_by: Optional[UUID] = None,
    ) -> UUID:
        """Record workflow history event."""
        history_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.history (
                    history_id, instance_id, event_type, task_id,
                    from_state, to_state, event_data, triggered_by, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())
                """,
                history_id, instance_id, event_type, task_id,
                from_state, to_state,
                json.dumps(event_data) if event_data else None,
                triggered_by,
            )
        
        return history_id
    
    async def get_instance_history(
        self,
        instance_id: UUID,
    ) -> List[Dict[str, Any]]:
        """Get full history for instance."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT h.*, u.full_name as triggered_by_name
                FROM {self.schema}.history h
                LEFT JOIN {self.schema}.users u ON h.triggered_by = u.user_id
                WHERE h.instance_id = $1
                ORDER BY h.created_at ASC
                """,
                instance_id,
            )
            return [dict(row) for row in rows]


class PostgresqlStateMachineRepository:
    """Repository for state_machines - State machine management."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "state_machines"
    
    async def define_machine(
        self,
        machine_key: str,
        machine_name: str,
        initial_state: str,
        states: List[Dict[str, Any]],
        transitions: List[Dict[str, Any]],
        created_by: UUID,
    ) -> UUID:
        """Define state machine."""
        machine_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.machines (
                    machine_id, machine_key, machine_name, initial_state,
                    states, transitions, is_active, created_by, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, true, $7, NOW())
                ON CONFLICT (machine_key) DO UPDATE
                SET states = EXCLUDED.states,
                    transitions = EXCLUDED.transitions,
                    updated_at = NOW()
                """,
                machine_id, machine_key, machine_name, initial_state,
                json.dumps(states), json.dumps(transitions), created_by,
            )
        
        return machine_id
    
    async def create_instance(
        self,
        machine_id: UUID,
        entity_type: str,
        entity_id: str,
        context_data: Optional[Dict[str, Any]] = None,
    ) -> UUID:
        """Create state machine instance."""
        instance_id = uuid4()
        
        async with self.pool.acquire() as conn:
            # Get initial state
            machine = await conn.fetchrow(
                f"SELECT initial_state FROM {self.schema}.machines WHERE machine_id = $1",
                machine_id,
            )
            
            if not machine:
                raise ValueError(f"State machine {machine_id} not found")
            
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.instances (
                    instance_id, machine_id, entity_type, entity_id,
                    current_state, context_data, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, NOW())
                """,
                instance_id, machine_id, entity_type, entity_id,
                machine["initial_state"],
                json.dumps(context_data) if context_data else None,
            )
        
        return instance_id
    
    async def transition(
        self,
        instance_id: UUID,
        event: str,
        triggered_by: Optional[UUID] = None,
    ) -> Optional[str]:
        """Process state transition."""
        async with self.pool.acquire() as conn:
            async with conn.transaction():
                # Get current state
                instance = await conn.fetchrow(
                    f"SELECT * FROM {self.schema}.instances WHERE instance_id = $1",
                    instance_id,
                )
                
                if not instance:
                    return None
                
                # Get machine transitions
                machine = await conn.fetchrow(
                    f"SELECT transitions FROM {self.schema}.machines WHERE machine_id = $1",
                    instance["machine_id"],
                )
                
                transitions = json.loads(machine["transitions"])
                
                # Find matching transition
                for transition in transitions:
                    if transition["from"] == instance["current_state"] and transition["on"] == event:
                        new_state = transition["to"]
                        
                        # Update state
                        await conn.execute(
                            f"""
                            UPDATE {self.schema}.instances
                            SET current_state = $2, updated_at = NOW()
                            WHERE instance_id = $1
                            """,
                            instance_id, new_state,
                        )
                        
                        # Record transition
                        await conn.execute(
                            f"""
                            INSERT INTO {self.schema}.transition_log (
                                log_id, instance_id, from_state, to_state,
                                event, triggered_by, created_at
                            ) VALUES ($1, $2, $3, $4, $5, $6, NOW())
                            """,
                            uuid4(), instance_id, instance["current_state"],
                            new_state, event, triggered_by,
                        )
                        
                        return new_state
                
                return None
    
    async def get_instance(self, instance_id: UUID) -> Optional[Dict[str, Any]]:
        """Get state machine instance."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT smi.*, sm.machine_name, sm.states, sm.transitions
                FROM {self.schema}.instances smi
                JOIN {self.schema}.machines sm ON smi.machine_id = sm.machine_id
                WHERE smi.instance_id = $1
                """,
                instance_id,
            )
            return dict(row) if row else None


class PostgresqlBpmnProcessRepository:
    """Repository for bpmn.process_models - BPMN 2.0 support."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "bpmn"
    
    async def deploy_model(
        self,
        process_key: str,
        process_name: str,
        bpmn_xml: str,
        deployment_version: int,
        deployed_by: UUID,
    ) -> UUID:
        """Deploy BPMN process model."""
        model_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.process_models (
                    model_id, process_key, process_name, bpmn_xml,
                    deployment_version, is_active, deployed_by, deployed_at
                ) VALUES ($1, $2, $3, $4, $5, true, $6, NOW())
                ON CONFLICT (process_key, deployment_version) DO UPDATE
                SET bpmn_xml = EXCLUDED.bpmn_xml,
                    updated_at = NOW()
                """,
                model_id, process_key, process_name, bpmn_xml,
                deployment_version, deployed_by,
            )
        
        return model_id
    
    async def start_process(
        self,
        model_id: UUID,
        business_key: Optional[str] = None,
        variables: Optional[Dict[str, Any]] = None,
        started_by: Optional[UUID] = None,
    ) -> UUID:
        """Start BPMN process instance."""
        instance_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.process_instances (
                    instance_id, model_id, business_key, variables,
                    status, started_by, started_at
                ) VALUES ($1, $2, $3, $4, 'active', $5, NOW())
                """,
                instance_id, model_id, business_key,
                json.dumps(variables) if variables else None,
                started_by,
            )
        
        return instance_id
    
    async def get_process_instance(self, instance_id: UUID) -> Optional[Dict[str, Any]]:
        """Get process instance."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT pi.*, pm.process_name, pm.process_key
                FROM {self.schema}.process_instances pi
                JOIN {self.schema}.process_models pm ON pi.model_id = pm.model_id
                WHERE pi.instance_id = $1
                """,
                instance_id,
            )
            return dict(row) if row else None


__all__ = [
    "PostgresqlWorkflowDefinitionRepository",
    "PostgresqlWorkflowInstanceRepository",
    "PostgresqlWorkflowTaskRepository",
    "PostgresqlWorkflowHistoryRepository",
    "PostgresqlStateMachineRepository",
    "PostgresqlBpmnProcessRepository",
]
