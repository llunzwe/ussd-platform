"""Data Access Layer for USSD Applications.

Provides secure, permission-controlled access to immutable ledger tables
with Row-Level Security enforcement.
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from uuid import UUID

import asyncpg

from ussd_ledger.config import get_settings


class DataAccessError(Exception):
    """Data access error.
    
    Raised when a database operation fails due to:
    - Connection issues
    - Query errors
    - Timeout issues
    - Data integrity violations
    """
    
    def __init__(self, message: str, operation: Optional[str] = None, table: Optional[str] = None):
        """Initialize data access error.
        
        Args:
            message: Error message
            operation: Database operation that failed (select, insert, update, delete)
            table: Table name if applicable
        """
        super().__init__(message)
        self.message = message
        self.operation = operation
        self.table = table
        self.timestamp = datetime.now(timezone.utc)
    
    def __str__(self) -> str:
        parts = [self.message]
        if self.operation:
            parts.append(f"operation={self.operation}")
        if self.table:
            parts.append(f"table={self.table}")
        return f"DataAccessError({' | '.join(parts)})"
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert error to dictionary for logging/serialization."""
        return {
            "error_type": "DataAccessError",
            "message": self.message,
            "operation": self.operation,
            "table": self.table,
            "timestamp": self.timestamp.isoformat(),
        }


class PermissionDeniedError(DataAccessError):
    """Permission denied for operation.
    
    Raised when an application attempts an operation that is not
    allowed by its configured permissions or RLS policies.
    
    Attributes:
        application_id: The application that was denied access
        required_permission: The permission that was needed
    """
    
    def __init__(
        self,
        message: str,
        application_id: Optional[UUID] = None,
        operation: Optional[str] = None,
        table: Optional[str] = None,
        required_permission: Optional[str] = None,
    ):
        """Initialize permission denied error.
        
        Args:
            message: Error message
            application_id: Application UUID if available
            operation: Operation that was denied
            table: Table that access was attempted on
            required_permission: Specific permission needed
        """
        super().__init__(message, operation=operation, table=table)
        self.application_id = application_id
        self.required_permission = required_permission
    
    def __str__(self) -> str:
        parts = [self.message]
        if self.application_id:
            parts.append(f"app_id={self.application_id}")
        if self.operation:
            parts.append(f"operation={self.operation}")
        if self.table:
            parts.append(f"table={self.table}")
        if self.required_permission:
            parts.append(f"required={self.required_permission}")
        return f"PermissionDeniedError({' | '.join(parts)})"
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert error to dictionary for logging/serialization."""
        return {
            "error_type": "PermissionDeniedError",
            "message": self.message,
            "application_id": str(self.application_id) if self.application_id else None,
            "operation": self.operation,
            "table": self.table,
            "required_permission": self.required_permission,
            "timestamp": self.timestamp.isoformat(),
        }


class ApplicationRepository:
    """Repository with RLS enforcement for applications.
    
    Provides controlled access to database tables based on
    application permissions and Row-Level Security policies.
    """
    
    def __init__(
        self,
        pool: asyncpg.Pool,
        application_id: UUID,
        permissions: Dict[str, Any],
    ):
        """Initialize repository.
        
        Args:
            pool: Database connection pool
            application_id: Application UUID for RLS
            permissions: Table access permissions
        """
        self.pool = pool
        self.application_id = application_id
        self.permissions = permissions
        self.schema = get_settings().database.core_schema
    
    async def _set_rls_context(self, conn: asyncpg.Connection) -> None:
        """Set RLS context for queries."""
        await conn.execute(
            f"SET LOCAL app.current_application_id = '{str(self.application_id)}'"
        )
    
    def _check_permission(
        self,
        table: str,
        operation: str,
    ) -> bool:
        """Check if operation is allowed on table.
        
        Args:
            table: Table name (schema.table or table)
            operation: Operation (select, insert, update, delete)
            
        Returns:
            True if allowed
        """
        # Normalize table name
        if '.' not in table:
            table = f"{self.schema}.{table}"
        
        table_perms = self.permissions.get(table, {})
        allowed_ops = table_perms.get('operations', [])
        
        # Map operation names
        op_mapping = {
            'read': 'select',
            'write': ['insert', 'update'],
            'create': 'insert',
            'update': 'update',
            'delete': 'delete',
            'select': 'select',
            'insert': 'insert',
        }
        
        mapped_ops = op_mapping.get(operation, [operation])
        if not isinstance(mapped_ops, list):
            mapped_ops = [mapped_ops]
        
        return any(op in allowed_ops for op in mapped_ops)
    
    async def query(
        self,
        table: str,
        filters: Optional[Dict[str, Any]] = None,
        fields: Optional[List[str]] = None,
        order_by: Optional[str] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> List[Dict[str, Any]]:
        """Execute safe SELECT query with RLS.
        
        Args:
            table: Table name
            filters: WHERE clause filters
            fields: Specific fields to select
            order_by: ORDER BY clause
            limit: Maximum rows
            offset: Skip rows
            
        Returns:
            List of row dictionaries
            
        Raises:
            PermissionDeniedError: If select not allowed
        """
        if not self._check_permission(table, 'select'):
            raise PermissionDeniedError(f"SELECT not allowed on {table}")
        
        # Normalize table name
        if '.' not in table:
            table = f"{self.schema}.{table}"
        
        # Get allowed fields
        table_perms = self.permissions.get(table, {})
        allowed_fields = table_perms.get('fields')
        
        # Build field list
        if fields:
            # Check if requested fields are allowed
            if allowed_fields:
                fields = [f for f in fields if f in allowed_fields]
            select_fields = ', '.join(fields)
        elif allowed_fields:
            select_fields = ', '.join(allowed_fields)
        else:
            select_fields = '*'
        
        async with self.pool.acquire() as conn:
            await self._set_rls_context(conn)
            
            # Build query
            params = []
            query = f"SELECT {select_fields} FROM {table}"
            
            if filters:
                conditions = []
                for key, value in filters.items():
                    conditions.append(f"{key} = ${len(params) + 1}")
                    params.append(value)
                query += " WHERE " + " AND ".join(conditions)
            
            if order_by:
                query += f" ORDER BY {order_by}"
            
            query += f" LIMIT ${len(params) + 1} OFFSET ${len(params) + 2}"
            params.extend([limit, offset])
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]
    
    async def get_by_id(
        self,
        table: str,
        record_id: UUID,
        id_field: str = "id",
    ) -> Optional[Dict[str, Any]]:
        """Get record by ID.
        
        Args:
            table: Table name
            record_id: Record UUID
            id_field: ID column name
            
        Returns:
            Record dictionary or None
        """
        results = await self.query(
            table=table,
            filters={id_field: record_id},
            limit=1,
        )
        return results[0] if results else None
    
    async def insert(
        self,
        table: str,
        data: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Insert record.
        
        Args:
            table: Table name
            data: Record data
            
        Returns:
            Inserted record
        """
        if not self._check_permission(table, 'insert'):
            raise PermissionDeniedError(f"INSERT not allowed on {table}")
        
        if '.' not in table:
            table = f"{self.schema}.{table}"
        
        async with self.pool.acquire() as conn:
            await self._set_rls_context(conn)
            
            # Build INSERT
            columns = list(data.keys())
            values = list(data.values())
            
            col_str = ', '.join(columns)
            val_str = ', '.join(f"${i+1}" for i in range(len(values)))
            
            query = f"INSERT INTO {table} ({col_str}) VALUES ({val_str}) RETURNING *"
            
            row = await conn.fetchrow(query, *values)
            return dict(row) if row else {}
    
    async def update(
        self,
        table: str,
        record_id: UUID,
        data: Dict[str, Any],
        id_field: str = "id",
    ) -> Dict[str, Any]:
        """Update record.
        
        Args:
            table: Table name
            record_id: Record UUID
            data: Fields to update
            id_field: ID column name
            
        Returns:
            Updated record
        """
        if not self._check_permission(table, 'update'):
            raise PermissionDeniedError(f"UPDATE not allowed on {table}")
        
        if '.' not in table:
            table = f"{self.schema}.{table}"
        
        async with self.pool.acquire() as conn:
            await self._set_rls_context(conn)
            
            # Build UPDATE
            params = []
            set_clauses = []
            
            for key, value in data.items():
                set_clauses.append(f"{key} = ${len(params) + 1}")
                params.append(value)
            
            params.append(record_id)
            
            query = f"""
                UPDATE {table} 
                SET {', '.join(set_clauses)}, updated_at = NOW()
                WHERE {id_field} = ${len(params)}
                RETURNING *
            """
            
            row = await conn.fetchrow(query, *params)
            return dict(row) if row else {}
    
    async def execute_function(
        self,
        function_name: str,
        parameters: List[Any],
    ) -> Any:
        """Execute database function.
        
        Args:
            function_name: Function name (schema.function)
            parameters: Function parameters
            
        Returns:
            Function result
        """
        async with self.pool.acquire() as conn:
            await self._set_rls_context(conn)
            
            params_str = ', '.join(f"${i+1}" for i in range(len(parameters)))
            query = f"SELECT * FROM {function_name}({params_str})"
            
            return await conn.fetch(query, *parameters)
    
    async def get_account_by_msisdn(
        self,
        msisdn: str,
    ) -> Optional[Dict[str, Any]]:
        """Get account by MSISDN.
        
        Convenience method for common query.
        """
        accounts = await self.query(
            table="core.accounts",
            filters={"msisdn": msisdn},
            limit=1,
        )
        return accounts[0] if accounts else None
    
    async def get_account_balance(
        self,
        account_id: UUID,
    ) -> Optional[Dict[str, Any]]:
        """Get account balance."""
        account = await self.get_by_id(
            table="core.accounts",
            record_id=account_id,
            id_field="account_id",
        )
        
        if account:
            return {
                "account_id": account_id,
                "available_balance": account.get("available_balance"),
                "pending_balance": account.get("pending_balance"),
                "hold_balance": account.get("hold_balance"),
                "currency_code": account.get("currency_code"),
            }
        return None
    
    async def list_transactions(
        self,
        account_id: UUID,
        limit: int = 50,
        offset: int = 0,
    ) -> List[Dict[str, Any]]:
        """List transactions for account."""
        return await self.query(
            table="core.transaction_log",
            filters={
                "initiator_account_id": account_id,
            },
            order_by="created_at DESC",
            limit=limit,
            offset=offset,
        )


class TableAccessPolicy:
    """Defines access policy for a table."""
    
    def __init__(
        self,
        table: str,
        operations: List[str],
        fields: Optional[List[str]] = None,
        row_filter: Optional[str] = None,
        audit: bool = False,
    ):
        """Initialize policy.
        
        Args:
            table: Table name
            operations: Allowed operations
            fields: Allowed fields (None = all)
            row_filter: Additional row filter expression
            audit: Whether to audit access
        """
        self.table = table
        self.operations = operations
        self.fields = fields
        self.row_filter = row_filter
        self.audit = audit
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "operations": self.operations,
            "fields": self.fields,
            "row_filter": self.row_filter,
            "audit": self.audit,
        }
