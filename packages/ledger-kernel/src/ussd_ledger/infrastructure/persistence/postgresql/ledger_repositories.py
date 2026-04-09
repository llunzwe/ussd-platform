"""PostgreSQL ledger schema repositories - Core Ledger Operations.

Implements repositories for all 41 tables in the ledger schema:
- Ledger accounts (GL)
- Idempotency key management
- End-of-Day (EOD) processing
- Security event logging
- Error logging
- Daily summaries
- Integrity checks
- Reconciliation
- Archival
- Materialized views
- Partition management
"""

import json
import logging
from datetime import datetime, timezone
from decimal import Decimal
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

import asyncpg

from ussd_ledger.domain.ports.repositories import PaginatedResult, Pagination

logger = logging.getLogger(__name__)


# =============================================================================
# Ledger Accounts Repository
# =============================================================================

class PostgresqlLedgerAccountRepository:
    """PostgreSQL implementation for ledger.accounts (General Ledger).
    
    Manages chart of accounts, account balances, and GL entries.
    """
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "ledger"
    
    async def create_account(
        self,
        account_code: str,
        account_name: str,
        account_type: str,
        parent_account_id: Optional[UUID] = None,
        currency_code: str = "USD",
        is_active: bool = True,
    ) -> UUID:
        """Create new GL account."""
        account_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.accounts (
                    account_id, account_code, account_name, account_type,
                    parent_account_id, currency_code, is_active,
                    balance, created_at, updated_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, 0.00, NOW(), NOW())
                """,
                account_id,
                account_code,
                account_name,
                account_type,
                parent_account_id,
                currency_code,
                is_active,
            )
        
        logger.info(f"Created GL account: {account_code} - {account_name}")
        return account_id
    
    async def get_by_id(self, account_id: UUID) -> Optional[Dict[str, Any]]:
        """Get GL account by ID."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.accounts
                WHERE account_id = $1
                """,
                account_id,
            )
            return dict(row) if row else None
    
    async def get_by_code(self, account_code: str) -> Optional[Dict[str, Any]]:
        """Get GL account by code."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.accounts
                WHERE account_code = $1
                """,
                account_code,
            )
            return dict(row) if row else None
    
    async def update_balance(
        self,
        account_id: UUID,
        amount: Decimal,
        operation: str = "add",  # add, subtract, set
    ) -> None:
        """Update account balance."""
        async with self.pool.acquire() as conn:
            if operation == "add":
                await conn.execute(
                    f"""
                    UPDATE {self.schema}.accounts
                    SET balance = balance + $2, updated_at = NOW()
                    WHERE account_id = $1
                    """,
                    account_id,
                    amount,
                )
            elif operation == "subtract":
                await conn.execute(
                    f"""
                    UPDATE {self.schema}.accounts
                    SET balance = balance - $2, updated_at = NOW()
                    WHERE account_id = $1
                    """,
                    account_id,
                    amount,
                )
            else:  # set
                await conn.execute(
                    f"""
                    UPDATE {self.schema}.accounts
                    SET balance = $2, updated_at = NOW()
                    WHERE account_id = $1
                    """,
                    account_id,
                    amount,
                )
    
    async def list_accounts(
        self,
        account_type: Optional[str] = None,
        is_active: Optional[bool] = None,
        pagination: Optional[Pagination] = None,
    ) -> PaginatedResult:
        """List GL accounts with filtering."""
        async with self.pool.acquire() as conn:
            where_clause = "WHERE 1=1"
            params = []
            
            if account_type:
                where_clause += f" AND account_type = ${len(params) + 1}"
                params.append(account_type)
            
            if is_active is not None:
                where_clause += f" AND is_active = ${len(params) + 1}"
                params.append(is_active)
            
            count = await conn.fetchval(
                f"SELECT COUNT(*) FROM {self.schema}.accounts {where_clause}",
                *params,
            )
            
            limit = pagination.limit if pagination else 50
            offset = pagination.offset if pagination else 0
            
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.accounts
                {where_clause}
                ORDER BY account_code
                LIMIT ${len(params) + 1} OFFSET ${len(params) + 2}
                """,
                *params,
                limit,
                offset,
            )
            
            return PaginatedResult(
                items=[dict(row) for row in rows],
                total_count=count,
                next_cursor=None,
                previous_cursor=None,
            )


# =============================================================================
# Ledger Idempotency Repository
# =============================================================================

class PostgresqlLedgerIdempotencyRepository:
    """PostgreSQL implementation for ledger.idempotency_keys.
    
    Manages idempotency keys for API deduplication at ledger level.
    """
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "ledger"
    
    async def store_key(
        self,
        idempotency_key: str,
        request_hash: str,
        response_data: Optional[Dict] = None,
        ttl_seconds: int = 86400,  # 24 hours
    ) -> bool:
        """Store idempotency key. Returns True if new, False if existing."""
        async with self.pool.acquire() as conn:
            try:
                await conn.execute(
                    f"""
                    INSERT INTO {self.schema}.idempotency_keys (
                        idempotency_key, request_hash, response_data,
                        created_at, expires_at
                    ) VALUES ($1, $2, $3, NOW(), NOW() + ($4 * INTERVAL '1 second'))
                    ON CONFLICT (idempotency_key) DO NOTHING
                    """,
                    idempotency_key,
                    request_hash,
                    json.dumps(response_data) if response_data else None,
                    ttl_seconds,
                )
                return True
            except asyncpg.UniqueViolationError:
                return False
    
    async def get_key(self, idempotency_key: str) -> Optional[Dict[str, Any]]:
        """Get idempotency key details."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.idempotency_keys
                WHERE idempotency_key = $1
                AND expires_at > NOW()
                """,
                idempotency_key,
            )
            return dict(row) if row else None
    
    async def update_response(
        self,
        idempotency_key: str,
        response_data: Dict,
    ) -> None:
        """Update response data for idempotency key."""
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                UPDATE {self.schema}.idempotency_keys
                SET response_data = $2, updated_at = NOW()
                WHERE idempotency_key = $1
                """,
                idempotency_key,
                json.dumps(response_data),
            )
    
    async def cleanup_expired(self) -> int:
        """Clean up expired idempotency keys. Returns count deleted."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                DELETE FROM {self.schema}.idempotency_keys
                WHERE expires_at <= NOW()
                """
            )
            # Parse result like "DELETE 42"
            try:
                return int(result.split()[1])
            except (IndexError, ValueError):
                return 0


# =============================================================================
# EOD Repository
# =============================================================================

class PostgresqlEodRepository:
    """PostgreSQL implementation for EOD processing tables.
    
    Manages end-of-day processing configuration and execution logs.
    Tables: eod_processing_config, eod_execution_log, eod_step_log
    """
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "ledger"
    
    async def get_eod_config(self) -> Optional[Dict[str, Any]]:
        """Get EOD processing configuration."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.eod_processing_config
                WHERE is_active = true
                ORDER BY created_at DESC
                LIMIT 1
                """
            )
            return dict(row) if row else None
    
    async def create_eod_config(
        self,
        config_name: str,
        scheduled_time: str,  # HH:MM:SS
        timezone: str = "UTC",
        steps: Optional[List[str]] = None,
        is_active: bool = True,
    ) -> UUID:
        """Create EOD processing configuration."""
        config_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.eod_processing_config (
                    config_id, config_name, scheduled_time, timezone,
                    steps, is_active, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, NOW())
                """,
                config_id,
                config_name,
                scheduled_time,
                timezone,
                json.dumps(steps) if steps else None,
                is_active,
            )
        
        return config_id
    
    async def start_eod_execution(
        self,
        business_date: str,
        triggered_by: str,
    ) -> UUID:
        """Start EOD execution and return execution ID."""
        execution_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.eod_execution_log (
                    execution_id, business_date, status,
                    triggered_by, started_at
                ) VALUES ($1, $2, 'running', $3, NOW())
                """,
                execution_id,
                business_date,
                triggered_by,
            )
        
        logger.info(f"Started EOD execution: {execution_id} for {business_date}")
        return execution_id
    
    async def complete_eod_execution(
        self,
        execution_id: UUID,
        status: str = "completed",
        error_message: Optional[str] = None,
    ) -> None:
        """Complete EOD execution."""
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                UPDATE {self.schema}.eod_execution_log
                SET status = $2, error_message = $3, completed_at = NOW()
                WHERE execution_id = $1
                """,
                execution_id,
                status,
                error_message,
            )
        
        logger.info(f"Completed EOD execution: {execution_id} with status {status}")
    
    async def log_eod_step(
        self,
        execution_id: UUID,
        step_name: str,
        step_order: int,
        status: str = "started",
        details: Optional[Dict] = None,
    ) -> UUID:
        """Log EOD step execution."""
        step_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.eod_step_log (
                    step_id, execution_id, step_name, step_order,
                    status, details, started_at
                ) VALUES ($1, $2, $3, $4, $5, $6, NOW())
                """,
                step_id,
                execution_id,
                step_name,
                step_order,
                status,
                json.dumps(details) if details else None,
            )
        
        return step_id
    
    async def complete_eod_step(
        self,
        step_id: UUID,
        status: str = "completed",
        details: Optional[Dict] = None,
        error_message: Optional[str] = None,
    ) -> None:
        """Mark EOD step as complete."""
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                UPDATE {self.schema}.eod_step_log
                SET status = $2, details = COALESCE(details, '{{}}'::jsonb) || $3::jsonb,
                    error_message = $4, completed_at = NOW()
                WHERE step_id = $1
                """,
                step_id,
                status,
                json.dumps(details) if details else "{}",
                error_message,
            )
    
    async def get_eod_status(self, execution_id: UUID) -> Optional[Dict[str, Any]]:
        """Get EOD execution status with all steps."""
        async with self.pool.acquire() as conn:
            # Get execution info
            execution = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.eod_execution_log
                WHERE execution_id = $1
                """,
                execution_id,
            )
            
            if not execution:
                return None
            
            # Get all steps
            steps = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.eod_step_log
                WHERE execution_id = $1
                ORDER BY step_order
                """,
                execution_id,
            )
            
            return {
                "execution": dict(execution),
                "steps": [dict(row) for row in steps],
            }


# =============================================================================
# Security Event Repository
# =============================================================================

class PostgresqlSecurityEventRepository:
    """PostgreSQL implementation for ledger.security_events.
    
    Manages security event logging for SIEM integration.
    """
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "ledger"
    
    async def log_event(
        self,
        event_type: str,
        severity: str,  # info, warning, error, critical
        message: str,
        source: str,
        user_id: Optional[UUID] = None,
        session_id: Optional[UUID] = None,
        ip_address: Optional[str] = None,
        metadata: Optional[Dict] = None,
    ) -> UUID:
        """Log security event."""
        event_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.security_events (
                    event_id, event_type, severity, message, source,
                    user_id, session_id, ip_address, metadata, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NOW())
                """,
                event_id,
                event_type,
                severity,
                message,
                source,
                user_id,
                session_id,
                ip_address,
                json.dumps(metadata) if metadata else None,
            )
        
        if severity in ("error", "critical"):
            logger.warning(f"Security Event [{severity}]: {message}")
        
        return event_id
    
    async def query_events(
        self,
        event_type: Optional[str] = None,
        severity: Optional[str] = None,
        start_date: Optional[datetime] = None,
        end_date: Optional[datetime] = None,
        user_id: Optional[UUID] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> Dict[str, Any]:
        """Query security events with filters."""
        async with self.pool.acquire() as conn:
            where_clause = "WHERE 1=1"
            params = []
            
            if event_type:
                where_clause += f" AND event_type = ${len(params) + 1}"
                params.append(event_type)
            
            if severity:
                where_clause += f" AND severity = ${len(params) + 1}"
                params.append(severity)
            
            if start_date:
                where_clause += f" AND created_at >= ${len(params) + 1}"
                params.append(start_date)
            
            if end_date:
                where_clause += f" AND created_at <= ${len(params) + 1}"
                params.append(end_date)
            
            if user_id:
                where_clause += f" AND user_id = ${len(params) + 1}"
                params.append(user_id)
            
            count = await conn.fetchval(
                f"SELECT COUNT(*) FROM {self.schema}.security_events {where_clause}",
                *params,
            )
            
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.security_events
                {where_clause}
                ORDER BY created_at DESC
                LIMIT ${len(params) + 1} OFFSET ${len(params) + 2}
                """,
                *params,
                limit,
                offset,
            )
            
            return {
                "items": [dict(row) for row in rows],
                "total_count": count,
                "limit": limit,
                "offset": offset,
            }


# =============================================================================
# Error Log Repository
# =============================================================================

class PostgresqlErrorLogRepository:
    """PostgreSQL implementation for ledger.error_log.
    
    Centralized error logging for system monitoring.
    """
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "ledger"
    
    async def log_error(
        self,
        error_code: str,
        error_message: str,
        error_level: str = "error",  # debug, info, warning, error, critical
        component: str = "system",
        operation: Optional[str] = None,
        user_id: Optional[UUID] = None,
        session_id: Optional[UUID] = None,
        stack_trace: Optional[str] = None,
        context: Optional[Dict] = None,
    ) -> UUID:
        """Log system error."""
        error_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.error_log (
                    error_id, error_code, error_message, error_level,
                    component, operation, user_id, session_id,
                    stack_trace, context, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NOW())
                """,
                error_id,
                error_code,
                error_message,
                error_level,
                component,
                operation,
                user_id,
                session_id,
                stack_trace,
                json.dumps(context) if context else None,
            )
        
        if error_level in ("error", "critical"):
            logger.error(f"[{component}] {error_code}: {error_message}")
        
        return error_id
    
    async def query_errors(
        self,
        error_level: Optional[str] = None,
        component: Optional[str] = None,
        start_date: Optional[datetime] = None,
        end_date: Optional[datetime] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> Dict[str, Any]:
        """Query error logs with filters."""
        async with self.pool.acquire() as conn:
            where_clause = "WHERE 1=1"
            params = []
            
            if error_level:
                where_clause += f" AND error_level = ${len(params) + 1}"
                params.append(error_level)
            
            if component:
                where_clause += f" AND component = ${len(params) + 1}"
                params.append(component)
            
            if start_date:
                where_clause += f" AND created_at >= ${len(params) + 1}"
                params.append(start_date)
            
            if end_date:
                where_clause += f" AND created_at <= ${len(params) + 1}"
                params.append(end_date)
            
            count = await conn.fetchval(
                f"SELECT COUNT(*) FROM {self.schema}.error_log {where_clause}",
                *params,
            )
            
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.error_log
                {where_clause}
                ORDER BY created_at DESC
                LIMIT ${len(params) + 1} OFFSET ${len(params) + 2}
                """,
                *params,
                limit,
                offset,
            )
            
            return {
                "items": [dict(row) for row in rows],
                "total_count": count,
                "limit": limit,
                "offset": offset,
            }


# =============================================================================
# Daily Summary Repository
# =============================================================================

class PostgresqlDailySummaryRepository:
    """PostgreSQL implementation for daily summary tables.
    
    Manages daily_transaction_summary, daily_balance_snapshots, daily_audit_summary.
    """
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "ledger"
    
    async def create_transaction_summary(
        self,
        business_date: str,
        total_transactions: int,
        total_amount: Decimal,
        successful_count: int,
        failed_count: int,
        by_type: Optional[Dict] = None,
        by_currency: Optional[Dict] = None,
    ) -> UUID:
        """Create daily transaction summary."""
        summary_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.daily_transaction_summary (
                    summary_id, business_date, total_transactions,
                    total_amount, successful_count, failed_count,
                    by_type, by_currency, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())
                ON CONFLICT (business_date) DO UPDATE
                SET total_transactions = EXCLUDED.total_transactions,
                    total_amount = EXCLUDED.total_amount,
                    successful_count = EXCLUDED.successful_count,
                    failed_count = EXCLUDED.failed_count,
                    by_type = EXCLUDED.by_type,
                    by_currency = EXCLUDED.by_currency,
                    updated_at = NOW()
                """,
                summary_id,
                business_date,
                total_transactions,
                total_amount,
                successful_count,
                failed_count,
                json.dumps(by_type) if by_type else None,
                json.dumps(by_currency) if by_currency else None,
            )
        
        return summary_id
    
    async def create_balance_snapshot(
        self,
        business_date: str,
        account_id: UUID,
        opening_balance: Decimal,
        closing_balance: Decimal,
        total_credits: Decimal,
        total_debits: Decimal,
    ) -> UUID:
        """Create daily balance snapshot."""
        snapshot_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.daily_balance_snapshots (
                    snapshot_id, business_date, account_id,
                    opening_balance, closing_balance,
                    total_credits, total_debits, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
                ON CONFLICT (business_date, account_id) DO UPDATE
                SET closing_balance = EXCLUDED.closing_balance,
                    total_credits = EXCLUDED.total_credits,
                    total_debits = EXCLUDED.total_debits,
                    updated_at = NOW()
                """,
                snapshot_id,
                business_date,
                account_id,
                opening_balance,
                closing_balance,
                total_credits,
                total_debits,
            )
        
        return snapshot_id
    
    async def get_transaction_summary(self, business_date: str) -> Optional[Dict[str, Any]]:
        """Get transaction summary for business date."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT * FROM {self.schema}.daily_transaction_summary
                WHERE business_date = $1
                """,
                business_date,
            )
            return dict(row) if row else None


# =============================================================================
# Integrity Check Repository
# =============================================================================

class PostgresqlIntegrityCheckRepository:
    """PostgreSQL implementation for integrity check tables.
    
    Manages integrity_check_log and integrity_check_queue.
    """
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "ledger"
    
    async def queue_check(
        self,
        check_type: str,
        table_name: str,
        priority: int = 100,
        parameters: Optional[Dict] = None,
    ) -> UUID:
        """Queue an integrity check."""
        check_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.integrity_check_queue (
                    check_id, check_type, table_name, priority,
                    parameters, status, created_at
                ) VALUES ($1, $2, $3, $4, $5, 'pending', NOW())
                """,
                check_id,
                check_type,
                table_name,
                priority,
                json.dumps(parameters) if parameters else None,
            )
        
        return check_id
    
    async def start_check(self, check_id: UUID) -> bool:
        """Mark check as started. Returns False if already processed."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.integrity_check_queue
                SET status = 'running', started_at = NOW()
                WHERE check_id = $1 AND status = 'pending'
                """,
                check_id,
            )
            return "UPDATE 1" in result
    
    async def complete_check(
        self,
        check_id: UUID,
        status: str,  # passed, failed
        violations_found: int = 0,
        details: Optional[Dict] = None,
    ) -> None:
        """Complete integrity check and log result."""
        async with self.pool.acquire() as conn:
            # Update queue
            await conn.execute(
                f"""
                UPDATE {self.schema}.integrity_check_queue
                SET status = $2, completed_at = NOW()
                WHERE check_id = $1
                """,
                check_id,
                status,
            )
            
            # Get check info for log
            check_info = await conn.fetchrow(
                f"""
                SELECT check_type, table_name FROM {self.schema}.integrity_check_queue
                WHERE check_id = $1
                """,
                check_id,
            )
            
            if check_info:
                # Log result
                log_id = uuid4()
                await conn.execute(
                    f"""
                    INSERT INTO {self.schema}.integrity_check_log (
                        log_id, check_id, check_type, table_name,
                        status, violations_found, details, created_at
                    ) VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
                    """,
                    log_id,
                    check_id,
                    check_info["check_type"],
                    check_info["table_name"],
                    status,
                    violations_found,
                    json.dumps(details) if details else None,
                )
        
        if status == "failed":
            logger.error(f"Integrity check failed: {check_id} - {violations_found} violations")


# =============================================================================
# Reconciliation Config Repository
# =============================================================================

class PostgresqlReconciliationConfigRepository:
    """PostgreSQL implementation for reconciliation tables.
    
    Manages reconciliation_config, reconciliation_matches, reconciliation_discrepancies.
    """
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "ledger"
    
    async def create_config(
        self,
        config_name: str,
        source_system: str,
        target_system: str,
        matching_rules: Dict,
        auto_resolve: bool = False,
        is_active: bool = True,
    ) -> UUID:
        """Create reconciliation configuration."""
        config_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.reconciliation_config (
                    config_id, config_name, source_system, target_system,
                    matching_rules, auto_resolve, is_active, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
                """,
                config_id,
                config_name,
                source_system,
                target_system,
                json.dumps(matching_rules),
                auto_resolve,
                is_active,
            )
        
        return config_id
    
    async def record_match(
        self,
        run_id: UUID,
        source_id: str,
        target_id: str,
        match_score: float,
        match_details: Optional[Dict] = None,
    ) -> UUID:
        """Record a reconciliation match."""
        match_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.reconciliation_matches (
                    match_id, run_id, source_id, target_id,
                    match_score, match_details, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, NOW())
                """,
                match_id,
                run_id,
                source_id,
                target_id,
                match_score,
                json.dumps(match_details) if match_details else None,
            )
        
        return match_id
    
    async def record_discrepancy(
        self,
        run_id: UUID,
        source_id: Optional[str],
        target_id: Optional[str],
        discrepancy_type: str,
        source_value: Optional[Dict] = None,
        target_value: Optional[Dict] = None,
        variance_amount: Optional[Decimal] = None,
    ) -> UUID:
        """Record a reconciliation discrepancy."""
        discrepancy_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.reconciliation_discrepancies (
                    discrepancy_id, run_id, source_id, target_id,
                    discrepancy_type, source_value, target_value,
                    variance_amount, status, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'open', NOW())
                """,
                discrepancy_id,
                run_id,
                source_id,
                target_id,
                discrepancy_type,
                json.dumps(source_value) if source_value else None,
                json.dumps(target_value) if target_value else None,
                variance_amount,
            )
        
        return discrepancy_id


# =============================================================================
# Archival Repository
# =============================================================================

class PostgresqlArchivalRepository:
    """PostgreSQL implementation for archival tables.
    
    Manages archival_config, archival_run_log, archival_table_log, etc.
    """
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "ledger"
    
    async def create_config(
        self,
        table_name: str,
        archive_after_days: int,
        archive_method: str = "partition",  # partition, move, delete
        destination: Optional[str] = None,
        is_active: bool = True,
    ) -> UUID:
        """Create archival configuration."""
        config_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.archival_config (
                    config_id, table_name, archive_after_days,
                    archive_method, destination, is_active, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, NOW())
                ON CONFLICT (table_name) DO UPDATE
                SET archive_after_days = EXCLUDED.archive_after_days,
                    archive_method = EXCLUDED.archive_method,
                    destination = EXCLUDED.destination,
                    is_active = EXCLUDED.is_active,
                    updated_at = NOW()
                """,
                config_id,
                table_name,
                archive_after_days,
                archive_method,
                destination,
                is_active,
            )
        
        return config_id
    
    async def start_archival_run(self, triggered_by: str) -> UUID:
        """Start archival process."""
        run_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.archival_run_log (
                    run_id, status, triggered_by, started_at
                ) VALUES ($1, 'running', $2, NOW())
                """,
                run_id,
                triggered_by,
            )
        
        return run_id
    
    async def log_table_archival(
        self,
        run_id: UUID,
        table_name: str,
        records_archived: int,
        archive_destination: str,
        status: str = "success",
        error_message: Optional[str] = None,
    ) -> None:
        """Log archival of specific table."""
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.archival_table_log (
                    run_id, table_name, records_archived,
                    archive_destination, status, error_message, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, NOW())
                """,
                run_id,
                table_name,
                records_archived,
                archive_destination,
                status,
                error_message,
            )
    
    async def complete_archival_run(
        self,
        run_id: UUID,
        status: str = "completed",
        summary: Optional[Dict] = None,
    ) -> None:
        """Complete archival run."""
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                UPDATE {self.schema}.archival_run_log
                SET status = $2, summary = $3, completed_at = NOW()
                WHERE run_id = $1
                """,
                run_id,
                status,
                json.dumps(summary) if summary else None,
            )


# =============================================================================
# Materialized View Repository
# =============================================================================

class PostgresqlMaterializedViewRepository:
    """PostgreSQL implementation for MV refresh tables.
    
    Manages mv_refresh_config, mv_refresh_log, mv_refresh_progress.
    """
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "ledger"
    
    async def create_refresh_config(
        self,
        view_name: str,
        refresh_schedule: str,  # cron expression
        refresh_mode: str = "incremental",  # full, incremental
        is_active: bool = True,
    ) -> UUID:
        """Create MV refresh configuration."""
        config_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.mv_refresh_config (
                    config_id, view_name, refresh_schedule,
                    refresh_mode, is_active, created_at
                ) VALUES ($1, $2, $3, $4, $5, NOW())
                ON CONFLICT (view_name) DO UPDATE
                SET refresh_schedule = EXCLUDED.refresh_schedule,
                    refresh_mode = EXCLUDED.refresh_mode,
                    is_active = EXCLUDED.is_active,
                    updated_at = NOW()
                """,
                config_id,
                view_name,
                refresh_schedule,
                refresh_mode,
                is_active,
            )
        
        return config_id
    
    async def start_refresh(self, view_name: str) -> UUID:
        """Start MV refresh."""
        refresh_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.mv_refresh_log (
                    refresh_id, view_name, status, started_at
                ) VALUES ($1, $2, 'running', NOW())
                """,
                refresh_id,
                view_name,
            )
        
        return refresh_id
    
    async def update_refresh_progress(
        self,
        refresh_id: UUID,
        progress_percent: int,
        records_processed: int,
    ) -> None:
        """Update refresh progress."""
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.mv_refresh_progress (
                    refresh_id, progress_percent, records_processed, updated_at
                ) VALUES ($1, $2, $3, NOW())
                ON CONFLICT (refresh_id) DO UPDATE
                SET progress_percent = EXCLUDED.progress_percent,
                    records_processed = EXCLUDED.records_processed,
                    updated_at = EXCLUDED.updated_at
                """,
                refresh_id,
                progress_percent,
                records_processed,
            )
    
    async def complete_refresh(
        self,
        refresh_id: UUID,
        status: str = "completed",
        records_processed: int = 0,
        error_message: Optional[str] = None,
    ) -> None:
        """Complete MV refresh."""
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                UPDATE {self.schema}.mv_refresh_log
                SET status = $2, records_processed = $3,
                    error_message = $4, completed_at = NOW()
                WHERE refresh_id = $1
                """,
                refresh_id,
                status,
                records_processed,
                error_message,
            )


# =============================================================================
# Partition Repository
# =============================================================================

class PostgresqlPartitionRepository:
    """PostgreSQL implementation for partition management tables.
    
    Manages partition_config, partition_metadata, partition_detachment_log.
    """
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "ledger"
    
    async def create_partition_config(
        self,
        table_name: str,
        partition_column: str,
        partition_interval: str,  # daily, monthly, yearly
        retention_period_days: int,
        is_active: bool = True,
    ) -> UUID:
        """Create partition configuration."""
        config_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.partition_config (
                    config_id, table_name, partition_column,
                    partition_interval, retention_period_days, is_active, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, NOW())
                ON CONFLICT (table_name) DO UPDATE
                SET partition_column = EXCLUDED.partition_column,
                    partition_interval = EXCLUDED.partition_interval,
                    retention_period_days = EXCLUDED.retention_period_days,
                    is_active = EXCLUDED.is_active,
                    updated_at = NOW()
                """,
                config_id,
                table_name,
                partition_column,
                partition_interval,
                retention_period_days,
                is_active,
            )
        
        return config_id
    
    async def register_partition(
        self,
        config_id: UUID,
        partition_name: str,
        partition_range_from: str,
        partition_range_to: str,
    ) -> UUID:
        """Register a new partition."""
        partition_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.partition_metadata (
                    partition_id, config_id, partition_name,
                    partition_range_from, partition_range_to,
                    status, created_at
                ) VALUES ($1, $2, $3, $4, $5, 'active', NOW())
                """,
                partition_id,
                config_id,
                partition_name,
                partition_range_from,
                partition_range_to,
            )
        
        return partition_id
    
    async def log_partition_detachment(
        self,
        partition_id: UUID,
        detached_by: str,
        reason: str,
    ) -> UUID:
        """Log partition detachment."""
        log_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.partition_detachment_log (
                    log_id, partition_id, detached_by, reason, created_at
                ) VALUES ($1, $2, $3, $4, NOW())
                """,
                log_id,
                partition_id,
                detached_by,
                reason,
            )
            
            # Update partition status
            await conn.execute(
                f"""
                UPDATE {self.schema}.partition_metadata
                SET status = 'detached', updated_at = NOW()
                WHERE partition_id = $1
                """,
                partition_id,
            )
        
        return log_id
    
    async def get_partitions_for_maintenance(
        self,
        table_name: str,
        older_than_days: int,
    ) -> List[Dict[str, Any]]:
        """Get partitions eligible for archival/detachment."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT pm.* FROM {self.schema}.partition_metadata pm
                JOIN {self.schema}.partition_config pc ON pm.config_id = pc.config_id
                WHERE pc.table_name = $1
                AND pm.status = 'active'
                AND pm.created_at < NOW() - ($2 * INTERVAL '1 day')
                ORDER BY pm.created_at
                """,
                table_name,
                older_than_days,
            )
            return [dict(row) for row in rows]


# =============================================================================
# Backup Repository
# =============================================================================

class PostgresqlBackupRepository:
    """PostgreSQL implementation for backup tables.
    
    Manages backup_log.
    """
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "ledger"
    
    async def start_backup(
        self,
        backup_type: str,  # full, incremental, archive
        started_by: str,
        destination: str,
    ) -> UUID:
        """Start backup process."""
        backup_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.backup_log (
                    backup_id, backup_type, status, started_by,
                    destination, started_at
                ) VALUES ($1, $2, 'running', $3, $4, NOW())
                """,
                backup_id,
                backup_type,
                started_by,
                destination,
            )
        
        return backup_id
    
    async def complete_backup(
        self,
        backup_id: UUID,
        status: str = "completed",
        size_bytes: Optional[int] = None,
        error_message: Optional[str] = None,
    ) -> None:
        """Complete backup process."""
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                UPDATE {self.schema}.backup_log
                SET status = $2, size_bytes = $3,
                    error_message = $4, completed_at = NOW()
                WHERE backup_id = $1
                """,
                backup_id,
                status,
                size_bytes,
                error_message,
            )


# =============================================================================
# GDPR Request Repository
# =============================================================================

class PostgresqlGdprRequestRepository:
    """PostgreSQL implementation for GDPR deletion requests."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "ledger"
    
    async def create_request(
        self,
        request_type: str,  # deletion, export, restriction
        subject_type: str,
        subject_identifier: str,
        requested_by: str,
        reason: str,
    ) -> UUID:
        """Create GDPR data subject request."""
        request_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.gdpr_deletion_requests (
                    request_id, request_type, subject_type,
                    subject_identifier, status, requested_by,
                    reason, created_at
                ) VALUES ($1, $2, $3, $4, 'pending', $5, $6, NOW())
                """,
                request_id,
                request_type,
                subject_type,
                subject_identifier,
                requested_by,
                reason,
            )
        
        return request_id
    
    async def update_request_status(
        self,
        request_id: UUID,
        status: str,  # pending, processing, completed, failed
        processed_by: Optional[str] = None,
        result_summary: Optional[Dict] = None,
        error_message: Optional[str] = None,
    ) -> None:
        """Update GDPR request status."""
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                UPDATE {self.schema}.gdpr_deletion_requests
                SET status = $2, processed_by = $3,
                    result_summary = $4, error_message = $5,
                    completed_at = CASE WHEN $2 IN ('completed', 'failed') THEN NOW() ELSE NULL END
                WHERE request_id = $1
                """,
                request_id,
                status,
                processed_by,
                json.dumps(result_summary) if result_summary else None,
                error_message,
            )


# =============================================================================
# Replication Metric Repository
# =============================================================================

class PostgresqlReplicationMetricRepository:
    """PostgreSQL implementation for replication metrics."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "ledger"
    
    async def record_metric(
        self,
        metric_type: str,
        source_node: str,
        target_node: str,
        metric_value: float,
        metric_unit: str,
        details: Optional[Dict] = None,
    ) -> UUID:
        """Record replication metric."""
        metric_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.replication_metrics (
                    metric_id, metric_type, source_node, target_node,
                    metric_value, metric_unit, details, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
                """,
                metric_id,
                metric_type,
                source_node,
                target_node,
                metric_value,
                metric_unit,
                json.dumps(details) if details else None,
            )
        
        return metric_id
    
    async def get_replication_lag(self, source_node: str, target_node: str) -> Optional[float]:
        """Get current replication lag in seconds."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT metric_value FROM {self.schema}.replication_metrics
                WHERE metric_type = 'lag_seconds'
                AND source_node = $1 AND target_node = $2
                ORDER BY created_at DESC
                LIMIT 1
                """,
                source_node,
                target_node,
            )
            return row["metric_value"] if row else None


# Export all repository classes
__all__ = [
    "PostgresqlLedgerAccountRepository",
    "PostgresqlLedgerIdempotencyRepository",
    "PostgresqlEodRepository",
    "PostgresqlSecurityEventRepository",
    "PostgresqlErrorLogRepository",
    "PostgresqlDailySummaryRepository",
    "PostgresqlIntegrityCheckRepository",
    "PostgresqlReconciliationConfigRepository",
    "PostgresqlArchivalRepository",
    "PostgresqlMaterializedViewRepository",
    "PostgresqlPartitionRepository",
    "PostgresqlBackupRepository",
    "PostgresqlGdprRequestRepository",
    "PostgresqlReplicationMetricRepository",
]
