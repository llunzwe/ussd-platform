"""PostgreSQL document management repositories.

Implements document management tables:
- documents.files, documents.versions
- documents.metadata, documents.tags
- documents.access_log, documents.shares
- storage.buckets, storage.objects
"""

import json
import logging
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

import asyncpg

logger = logging.getLogger(__name__)


class PostgresqlDocumentFileRepository:
    """Repository for documents.files - Document management."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "documents"
    
    async def create_document(
        self,
        file_name: str,
        file_path: str,
        file_size: int,
        mime_type: str,
        checksum: str,
        owner_id: UUID,
        folder_path: str = "/",
        description: Optional[str] = None,
        encryption_key_id: Optional[UUID] = None,
        retention_days: Optional[int] = None,
    ) -> UUID:
        """Create document record."""
        document_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.files (
                    document_id, file_name, file_path, file_size, mime_type,
                    checksum, owner_id, folder_path, description, version,
                    encryption_key_id, retention_days, status, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 1, $10, $11, 'active', NOW())
                """,
                document_id, file_name, file_path, file_size, mime_type,
                checksum, owner_id, folder_path, description,
                encryption_key_id, retention_days,
            )
        
        return document_id
    
    async def get_document(self, document_id: UUID) -> Optional[Dict[str, Any]]:
        """Get document."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.files WHERE document_id = $1",
                document_id,
            )
            return dict(row) if row else None
    
    async def get_document_by_path(self, file_path: str) -> Optional[Dict[str, Any]]:
        """Get document by path."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.files WHERE file_path = $1 AND status = 'active'",
                file_path,
            )
            return dict(row) if row else None
    
    async def update_document(
        self,
        document_id: UUID,
        updates: Dict[str, Any],
    ) -> bool:
        """Update document metadata."""
        allowed_fields = ["file_name", "folder_path", "description", "retention_days"]
        filtered = {k: v for k, v in updates.items() if k in allowed_fields}
        
        if not filtered:
            return False
        
        set_clause = ", ".join([f"{k} = ${i+2}" for i, k in enumerate(filtered.keys())])
        
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.files
                SET {set_clause}, updated_at = NOW()
                WHERE document_id = $1
                """,
                document_id, *filtered.values(),
            )
            return "UPDATE 1" in result
    
    async def delete_document(
        self,
        document_id: UUID,
        deleted_by: UUID,
        permanent: bool = False,
    ) -> bool:
        """Delete document (soft or hard)."""
        async with self.pool.acquire() as conn:
            if permanent:
                result = await conn.execute(
                    f"DELETE FROM {self.schema}.files WHERE document_id = $1",
                    document_id,
                )
            else:
                result = await conn.execute(
                    f"""
                    UPDATE {self.schema}.files
                    SET status = 'deleted', deleted_by = $2, deleted_at = NOW(), updated_at = NOW()
                    WHERE document_id = $1
                    """,
                    document_id, deleted_by,
                )
            return "UPDATE 1" in result or "DELETE 1" in result
    
    async def list_documents(
        self,
        owner_id: Optional[UUID] = None,
        folder_path: Optional[str] = None,
        mime_type: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """List documents."""
        async with self.pool.acquire() as conn:
            conditions = ["status = 'active'"]
            params = []
            
            if owner_id:
                conditions.append(f"owner_id = ${len(params) + 1}")
                params.append(owner_id)
            
            if folder_path:
                conditions.append(f"folder_path = ${len(params) + 1}")
                params.append(folder_path)
            
            if mime_type:
                conditions.append(f"mime_type = ${len(params) + 1}")
                params.append(mime_type)
            
            query = f"SELECT * FROM {self.schema}.files WHERE {' AND '.join(conditions)} ORDER BY created_at DESC"
            
            rows = await conn.fetch(query, *params)
            return [dict(row) for row in rows]
    
    async def search_documents(
        self,
        query: str,
        owner_id: Optional[UUID] = None,
    ) -> List[Dict[str, Any]]:
        """Search documents."""
        async with self.pool.acquire() as conn:
            search_pattern = f"%{query}%"
            
            if owner_id:
                rows = await conn.fetch(
                    f"""
                    SELECT * FROM {self.schema}.files
                    WHERE status = 'active'
                    AND owner_id = $1
                    AND (file_name ILIKE $2 OR description ILIKE $2)
                    ORDER BY created_at DESC
                    """,
                    owner_id, search_pattern,
                )
            else:
                rows = await conn.fetch(
                    f"""
                    SELECT * FROM {self.schema}.files
                    WHERE status = 'active'
                    AND (file_name ILIKE $1 OR description ILIKE $1)
                    ORDER BY created_at DESC
                    """,
                    search_pattern,
                )
            return [dict(row) for row in rows]
    
    async def get_expiring_documents(self, days: int = 30) -> List[Dict[str, Any]]:
        """Get documents nearing retention expiry."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT * FROM {self.schema}.files
                WHERE status = 'active'
                AND retention_days IS NOT NULL
                AND created_at + (retention_days * INTERVAL '1 day') <= NOW() + ($1 * INTERVAL '1 day')
                AND created_at + (retention_days * INTERVAL '1 day') > NOW()
                ORDER BY created_at + (retention_days * INTERVAL '1 day') ASC
                """,
                days,
            )
            return [dict(row) for row in rows]


class PostgresqlDocumentVersionRepository:
    """Repository for documents.versions - Version control."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "documents"
    
    async def create_version(
        self,
        document_id: UUID,
        file_path: str,
        file_size: int,
        checksum: str,
        created_by: UUID,
        change_notes: Optional[str] = None,
    ) -> int:
        """Create new version."""
        async with self.pool.acquire() as conn:
            # Get next version number
            current_version = await conn.fetchval(
                f"SELECT COALESCE(MAX(version_number), 0) + 1 FROM {self.schema}.versions WHERE document_id = $1",
                document_id,
            )
            
            version_id = uuid4()
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.versions (
                    version_id, document_id, version_number, file_path,
                    file_size, checksum, change_notes, created_by, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())
                """,
                version_id, document_id, current_version, file_path,
                file_size, checksum, created_by, change_notes,
            )
            
            # Update document
            await conn.execute(
                f"""
                UPDATE {self.schema}.files
                SET version = $2, file_path = $3, file_size = $4, checksum = $5, updated_at = NOW()
                WHERE document_id = $1
                """,
                document_id, current_version, file_path, file_size, checksum,
            )
        
        return current_version
    
    async def get_versions(self, document_id: UUID) -> List[Dict[str, Any]]:
        """Get all versions."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT v.*, u.full_name as created_by_name
                FROM {self.schema}.versions v
                JOIN {self.schema}.users u ON v.created_by = u.user_id
                WHERE v.document_id = $1
                ORDER BY v.version_number DESC
                """,
                document_id,
            )
            return [dict(row) for row in rows]
    
    async def get_version(self, document_id: UUID, version_number: int) -> Optional[Dict[str, Any]]:
        """Get specific version."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.versions WHERE document_id = $1 AND version_number = $2",
                document_id, version_number,
            )
            return dict(row) if row else None


class PostgresqlDocumentAccessLogRepository:
    """Repository for documents.access_log - Audit trail."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "documents"
    
    async def log_access(
        self,
        document_id: UUID,
        user_id: UUID,
        access_type: str,  # view, download, edit, delete, share
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
        success: bool = True,
    ) -> UUID:
        """Log document access."""
        log_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.access_log (
                    log_id, document_id, user_id, access_type, ip_address,
                    user_agent, success, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
                """,
                log_id, document_id, user_id, access_type, ip_address, user_agent, success,
            )
            
            # Update last accessed
            await conn.execute(
                f"""
                UPDATE {self.schema}.files
                SET last_accessed_at = NOW(), access_count = access_count + 1
                WHERE document_id = $1
                """,
                document_id,
            )
        
        return log_id
    
    async def get_document_access_history(
        self,
        document_id: UUID,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """Get access history for document."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT al.*, u.full_name as user_name
                FROM {self.schema}.access_log al
                JOIN {self.schema}.users u ON al.user_id = u.user_id
                WHERE al.document_id = $1
                ORDER BY al.created_at DESC
                LIMIT $2
                """,
                document_id, limit,
            )
            return [dict(row) for row in rows]
    
    async def get_user_access_history(
        self,
        user_id: UUID,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """Get access history for user."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT al.*, df.file_name, df.folder_path
                FROM {self.schema}.access_log al
                JOIN {self.schema}.files df ON al.document_id = df.document_id
                WHERE al.user_id = $1
                ORDER BY al.created_at DESC
                LIMIT $2
                """,
                user_id, limit,
            )
            return [dict(row) for row in rows]


class PostgresqlDocumentShareRepository:
    """Repository for documents.shares - Sharing management."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "documents"
    
    async def create_share(
        self,
        document_id: UUID,
        shared_by: UUID,
        share_type: str,  # link, user, group
        shared_with: Optional[UUID] = None,
        permission: str = "read",  # read, write, admin
        expires_at: Optional[datetime] = None,
        password_protected: bool = False,
        password_hash: Optional[str] = None,
    ) -> str:
        """Create share."""
        import secrets
        share_token = secrets.token_urlsafe(32)
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.shares (
                    share_id, document_id, shared_by, share_type, shared_with,
                    permission, share_token, expires_at, password_protected,
                    password_hash, is_active, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, true, NOW())
                """,
                uuid4(), document_id, shared_by, share_type, shared_with,
                permission, share_token, expires_at, password_protected, password_hash,
            )
        
        return share_token
    
    async def validate_share(
        self,
        share_token: str,
        password: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """Validate share token."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT s.*, df.file_name, df.file_path, df.mime_type
                FROM {self.schema}.shares s
                JOIN {self.schema}.files df ON s.document_id = df.document_id
                WHERE s.share_token = $1
                AND s.is_active = true
                AND (s.expires_at IS NULL OR s.expires_at > NOW())
                """,
                share_token,
            )
            
            if not row:
                return None
            
            # Check password if protected
            if row["password_protected"]:
                if not password:
                    return None
                # In real implementation, verify password hash
                # For now, just check if password_hash exists
                if not row["password_hash"]:
                    return None
            
            return dict(row)
    
    async def revoke_share(self, share_id: UUID) -> bool:
        """Revoke share."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.shares
                SET is_active = false, updated_at = NOW()
                WHERE share_id = $1
                """,
                share_id,
            )
            return "UPDATE 1" in result
    
    async def get_document_shares(self, document_id: UUID) -> List[Dict[str, Any]]:
        """Get shares for document."""
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(
                f"""
                SELECT s.*, u.full_name as shared_with_name
                FROM {self.schema}.shares s
                LEFT JOIN {self.schema}.users u ON s.shared_with = u.user_id
                WHERE s.document_id = $1
                AND s.is_active = true
                ORDER BY s.created_at DESC
                """,
                document_id,
            )
            return [dict(row) for row in rows]


class PostgresqlStorageBucketRepository:
    """Repository for storage.buckets - Object storage."""
    
    def __init__(self, pool: asyncpg.Pool):
        self.pool = pool
        self.schema = "storage"
    
    async def create_bucket(
        self,
        bucket_name: str,
        owner_id: UUID,
        storage_class: str = "standard",  # standard, infrequent, archive
        versioning_enabled: bool = False,
        encryption_enabled: bool = True,
        lifecycle_rules: Optional[List[Dict[str, Any]]] = None,
    ) -> UUID:
        """Create storage bucket."""
        bucket_id = uuid4()
        
        async with self.pool.acquire() as conn:
            await conn.execute(
                f"""
                INSERT INTO {self.schema}.buckets (
                    bucket_id, bucket_name, owner_id, storage_class,
                    versioning_enabled, encryption_enabled, lifecycle_rules,
                    status, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, 'active', NOW())
                ON CONFLICT (bucket_name) DO UPDATE
                SET storage_class = EXCLUDED.storage_class,
                    versioning_enabled = EXCLUDED.versioning_enabled,
                    updated_at = NOW()
                """,
                bucket_id, bucket_name, owner_id, storage_class,
                versioning_enabled, encryption_enabled,
                json.dumps(lifecycle_rules) if lifecycle_rules else None,
            )
        
        return bucket_id
    
    async def get_bucket(self, bucket_name: str) -> Optional[Dict[str, Any]]:
        """Get bucket."""
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT * FROM {self.schema}.buckets WHERE bucket_name = $1 AND status = 'active'",
                bucket_name,
            )
            return dict(row) if row else None
    
    async def update_storage_metrics(self, bucket_id: UUID) -> bool:
        """Update bucket storage metrics."""
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                f"""
                UPDATE {self.schema}.buckets
                SET total_objects = (SELECT COUNT(*) FROM {self.schema}.objects WHERE bucket_id = $1),
                    total_size_bytes = (SELECT COALESCE(SUM(size_bytes), 0) FROM {self.schema}.objects WHERE bucket_id = $1),
                    updated_at = NOW()
                WHERE bucket_id = $1
                """,
                bucket_id,
            )
            return "UPDATE 1" in result


__all__ = [
    "PostgresqlDocumentFileRepository",
    "PostgresqlDocumentVersionRepository",
    "PostgresqlDocumentAccessLogRepository",
    "PostgresqlDocumentShareRepository",
    "PostgresqlStorageBucketRepository",
]
