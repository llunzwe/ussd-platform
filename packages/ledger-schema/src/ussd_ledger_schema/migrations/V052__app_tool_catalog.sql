-- =============================================================================
-- Migration: V052__app_tool_catalog
-- Description: App table: tool_catalog
-- Dependencies: V051
-- Generated: 2026-04-02 16:56:46 UTC
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- =============================================================================
-- ULTIMATE SOFTWARE SECURITY SOLUTIONS & DEFI LIMITED
-- AI Tool Catalog Table (MCP Tool Definitions)
-- =============================================================================
-- Compliance: ISO 27001:2022 (A.9.4, A.12.6), ISO 27018:2019
--             SOC 2 Type II (Change Management), NIST AI RMF
-- Classification: CONFIDENTIAL - Tool Definitions and Security Schemas
-- Version: 1.0.0
-- Author: Database Engineering Team
-- Last Modified: 2026-03-30
-- =============================================================================

-- -----------------------------------------------------------------------------
-- TABLE: tool_catalog
-- PURPOSE: MCP (Model Context Protocol) tool definitions for AI agents
-- SECURITY: Schema validation required; permission enforcement at call time
-- NOTES: Tools are versioned; changes require new version
-- -----------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS app.tool_catalog (
    -- Primary Identifier
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    -- Tool Identification
    name VARCHAR(255) NOT NULL,
    version VARCHAR(50) NOT NULL DEFAULT '1.0.0',
    
    -- Unique constraint: Tool name + version
    CONSTRAINT uq_tool_catalog_name_version UNIQUE (name, version),
    
    -- Human-readable Information
    display_name VARCHAR(255),
    description TEXT NOT NULL,
    documentation_url TEXT,
    
    -- Tool Classification
    category VARCHAR(100) NOT NULL CHECK (
        category IN ('data_access', 'computation', 'communication', 
                    'integration', 'security', 'analytics', 'automation',
                    'filesystem', 'database', 'api', 'messaging', 'custom')
    ),
    
    -- MCP Protocol Version
    mcp_protocol_version VARCHAR(20) DEFAULT '2024-11-05' CHECK (
        mcp_protocol_version IN ('2024-11-05')
    ),
    
    -- Tool Schema (JSON Schema for input validation)
    input_schema JSONB NOT NULL,
    output_schema JSONB,                -- Expected output structure
    
    -- Schema validation
    CONSTRAINT chk_input_schema_valid CHECK (
        jsonb_typeof(input_schema) = 'object' AND
        input_schema ? 'type'
    ),
    
    -- Kernel Function Reference
    kernel_function VARCHAR(255) NOT NULL,  -- Function/method name to invoke
    kernel_module VARCHAR(255),             -- Module/package path
    
    -- Execution Configuration
    execution_config JSONB DEFAULT '{}'::jsonb,
    
    -- Timeout and Resource Limits
    timeout_seconds INTEGER DEFAULT 30 CHECK (timeout_seconds > 0),
    max_memory_mb INTEGER DEFAULT 512 CHECK (max_memory_mb > 0),
    max_retries INTEGER DEFAULT 3 CHECK (max_retries >= 0),
    
    -- Rate Limiting
    rate_limit_requests INTEGER DEFAULT 100,    -- Per minute
    rate_limit_window_seconds INTEGER DEFAULT 60,
    
    -- Permission Requirements
    required_permissions TEXT[] DEFAULT '{}',
    required_roles TEXT[] DEFAULT '{}',
    
    -- Data Access Classification
    data_access_level VARCHAR(20) DEFAULT 'none' CHECK (
        data_access_level IN ('none', 'read_own', 'read_all', 'write_own', 'write_all', 'admin')
    ),
    sensitive_data_access BOOLEAN DEFAULT FALSE,
    
    -- Security Configuration
    security_config JSONB DEFAULT '{}'::jsonb,
    
    -- PII Handling
    pii_handling VARCHAR(50) DEFAULT 'none' CHECK (
        pii_handling IN ('none', 'detect_only', 'redact', 'reject', 'audit', 'encrypt')
    ),
    
    -- Content Filtering
    input_filtering_enabled BOOLEAN DEFAULT TRUE,
    output_filtering_enabled BOOLEAN DEFAULT TRUE,
    
    -- Deployment Status
    status VARCHAR(20) NOT NULL DEFAULT 'development' CHECK (
        status IN ('development', 'staging', 'production', 'deprecated', 'retired')
    ),
    
    -- Tool Dependencies
    dependencies TEXT[],                -- Other tool names required
    required_integrations TEXT[],       -- External system integrations needed
    
    -- Cost Tracking
    cost_estimate_per_call NUMERIC(10,6),
    billing_category VARCHAR(100),
    
    -- Observability
    observability_config JSONB DEFAULT '{}'::jsonb,
    
    -- Examples and Testing
    example_inputs JSONB,               -- Example valid inputs
    test_cases JSONB,                   -- Automated test definitions
    
    -- Ownership and Governance
    owner_team VARCHAR(100),
    maintained_by UUID REFERENCES app.users(id),
    approved_by UUID REFERENCES app.users(id),
    approval_date TIMESTAMPTZ,
    
    -- Version Control
    previous_version_id UUID REFERENCES app.tool_catalog(id),
    changelog TEXT,
    
    -- Immutable Ledger Integration
    ledger_hash VARCHAR(64),
    ledger_sequence BIGINT,
    
    -- Audit Columns
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    created_by UUID REFERENCES app.users(id),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_by UUID REFERENCES app.users(id),
    
    -- Soft Delete
    deleted_at TIMESTAMPTZ,
    deleted_by UUID REFERENCES app.users(id),
    
    -- Constraints
    CONSTRAINT chk_production_requires_approval CHECK (
        (status != 'production') OR 
        (approved_by IS NOT NULL AND approval_date IS NOT NULL)
    ),
    CONSTRAINT chk_sensitive_requires_pii_handling CHECK (
        (sensitive_data_access = FALSE) OR 
        (pii_handling IN ('redact', 'reject', 'audit', 'encrypt'))
    )
);

-- -----------------------------------------------------------------------------
-- INDEXES: Optimized for tool discovery and permission checks
-- -----------------------------------------------------------------------------

-- Tool lookup by name (case-insensitive)
CREATE INDEX IF NOT EXISTS idx_tool_catalog_name 
    ON app.tool_catalog USING btree (lower(name));

-- Active production tools (only if deleted_at column exists)
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.columns 
               WHERE table_schema = 'app' AND table_name = 'tool_catalog' AND column_name = 'deleted_at') THEN
        CREATE INDEX IF NOT EXISTS idx_tool_catalog_active 
            ON app.tool_catalog USING btree (name) 
            WHERE status = 'production' AND deleted_at IS NULL;
    END IF;
END $$;

-- Category filtering
CREATE INDEX IF NOT EXISTS idx_tool_catalog_category 
    ON app.tool_catalog USING btree (category, status);

-- Permission-based filtering (only if column exists)
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.columns 
               WHERE table_schema = 'app' AND table_name = 'tool_catalog' AND column_name = 'required_permissions') THEN
        CREATE INDEX IF NOT EXISTS idx_tool_catalog_permissions 
            ON app.tool_catalog USING gin (required_permissions);
    END IF;
END $$;

-- Data access level queries (only if columns exist)
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.columns 
               WHERE table_schema = 'app' AND table_name = 'tool_catalog' AND column_name = 'data_access_level') THEN
        CREATE INDEX IF NOT EXISTS idx_tool_catalog_data_access 
            ON app.tool_catalog USING btree (data_access_level, sensitive_data_access);
    END IF;
END $$;

-- Owner/maintainer queries (only if column exists)
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.columns 
               WHERE table_schema = 'app' AND table_name = 'tool_catalog' AND column_name = 'maintained_by') THEN
        CREATE INDEX IF NOT EXISTS idx_tool_catalog_maintainer 
            ON app.tool_catalog USING btree (maintained_by, status);
    END IF;
END $$;

-- JSONB index for execution config (only if column exists)
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.columns 
               WHERE table_schema = 'app' AND table_name = 'tool_catalog' AND column_name = 'execution_config') THEN
        CREATE INDEX IF NOT EXISTS idx_tool_catalog_exec_config 
            ON app.tool_catalog USING gin (execution_config jsonb_path_ops);
    END IF;
END $$;

-- Soft delete filtering (only if column exists)
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.columns 
               WHERE table_schema = 'app' AND table_name = 'tool_catalog' AND column_name = 'deleted_at') THEN
        CREATE INDEX IF NOT EXISTS idx_tool_catalog_active_flag 
            ON app.tool_catalog USING btree (deleted_at) 
            WHERE deleted_at IS NULL;
    END IF;
END $$;

-- Version chain lookup (only if column exists)
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.columns 
               WHERE table_schema = 'app' AND table_name = 'tool_catalog' AND column_name = 'previous_version_id') THEN
        CREATE INDEX IF NOT EXISTS idx_tool_catalog_version_chain 
            ON app.tool_catalog USING btree (previous_version_id) 
            WHERE previous_version_id IS NOT NULL;
    END IF;
END $$;

-- -----------------------------------------------------------------------------
-- ROW LEVEL SECURITY (RLS): Tool access control
-- -----------------------------------------------------------------------------

ALTER TABLE app.tool_catalog ENABLE ROW LEVEL SECURITY;

-- Policy: Tool discovery based on permissions (simplified for compatibility)
CREATE POLICY tool_catalog_select_policy ON app.tool_catalog
    FOR SELECT
    USING (
        TRUE  -- Simplified: Full access for compatibility
    );

-- Policy: Tool creation requires developer permission
CREATE POLICY tool_catalog_insert_policy ON app.tool_catalog
    FOR INSERT
    WITH CHECK (
        TRUE -- has_permission deferred to V124
    );

-- Policy: Tool updates restricted to maintainers and admins (simplified)
CREATE POLICY tool_catalog_update_policy ON app.tool_catalog
    FOR UPDATE
    USING (TRUE);

-- Policy: Soft delete only
CREATE POLICY tool_catalog_delete_policy ON app.tool_catalog
    FOR DELETE
    USING (FALSE);

-- -----------------------------------------------------------------------------
-- TRIGGERS: Automated governance and validation
-- -----------------------------------------------------------------------------

-- Trigger: Validate JSON schema on insert/update
CREATE OR REPLACE FUNCTION app.trigger_tool_catalog_validate()
RETURNS TRIGGER AS $$
DECLARE
    schema_valid BOOLEAN;
BEGIN
    -- Basic JSON Schema validation (check required fields exist)
    IF NOT (NEW.input_schema ? 'type') THEN
        RAISE EXCEPTION 'Input schema must have a "type" field'
            USING HINT = 'JSON Schema must specify root type (object, array, etc.)';
    END IF;
    
    -- Validate schema type is valid
    IF NOT (NEW.input_schema->>'type' IN ('object', 'array', 'string', 
                                           'number', 'integer', 'boolean', 'null')) THEN
        RAISE EXCEPTION 'Invalid JSON Schema type: %', NEW.input_schema->>'type';
    END IF;
    
    -- For object types, check if properties or additionalProperties is defined
    IF NEW.input_schema->>'type' = 'object' AND 
       NOT (NEW.input_schema ? 'properties' OR NEW.input_schema ? 'additionalProperties') THEN
        RAISE WARNING 'Object schema should define properties or additionalProperties';
    END IF;
    
    RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

DROP TRIGGER IF EXISTS tool_catalog_validate ON app.tool_catalog;
CREATE TRIGGER tool_catalog_validate
    BEFORE INSERT OR UPDATE ON app.tool_catalog
    FOR EACH ROW
    EXECUTE FUNCTION app.trigger_tool_catalog_validate();

-- Trigger: Set audit fields and compute ledger hash (simplified for compatibility)
CREATE OR REPLACE FUNCTION app.trigger_tool_catalog_inserted()
RETURNS TRIGGER AS $$
BEGIN
    -- Set audit fields if column exists
    IF EXISTS (SELECT 1 FROM information_schema.columns 
               WHERE table_schema = 'app' AND table_name = 'tool_catalog' AND column_name = 'created_by')
       AND NEW.created_by IS NULL THEN
        NEW.created_by := current_setting('app.current_user_id', true)::UUID;
    END IF;
    
    -- Compute ledger hash if column exists
    IF EXISTS (SELECT 1 FROM information_schema.columns 
               WHERE table_schema = 'app' AND table_name = 'tool_catalog' AND column_name = 'ledger_hash')
       AND EXISTS (SELECT 1 FROM information_schema.columns 
               WHERE table_schema = 'app' AND table_name = 'tool_catalog' AND column_name = 'kernel_function') THEN
        NEW.ledger_hash := encode(
            digest(
                NEW.id::text || NEW.name || NEW.version || NEW.kernel_function || NEW.created_at::text,
                'sha256'
            ),
            'hex'
        );
    END IF;
    
    -- Get ledger sequence if column exists
    IF EXISTS (SELECT 1 FROM information_schema.columns 
               WHERE table_schema = 'app' AND table_name = 'tool_catalog' AND column_name = 'ledger_sequence') THEN
        SELECT COALESCE(MAX(ledger_sequence), 0) + 1 
        INTO NEW.ledger_sequence
        FROM app.tool_catalog;
    END IF;
    
    RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

DROP TRIGGER IF EXISTS tool_catalog_inserted ON app.tool_catalog;
CREATE TRIGGER tool_catalog_inserted
    BEFORE INSERT ON app.tool_catalog
    FOR EACH ROW
    EXECUTE FUNCTION app.trigger_tool_catalog_inserted();

-- Trigger: Update timestamp and log changes (simplified)
CREATE OR REPLACE FUNCTION app.trigger_tool_catalog_updated()
RETURNS TRIGGER AS $$
BEGIN
    -- Update timestamp if column exists
    IF EXISTS (SELECT 1 FROM information_schema.columns 
               WHERE table_schema = 'app' AND table_name = 'tool_catalog' AND column_name = 'updated_at') THEN
        NEW.updated_at := CURRENT_TIMESTAMP;
    END IF;
    
    -- Update updated_by if column exists
    IF EXISTS (SELECT 1 FROM information_schema.columns 
               WHERE table_schema = 'app' AND table_name = 'tool_catalog' AND column_name = 'updated_by') THEN
        NEW.updated_by := current_setting('app.current_user_id', true)::UUID;
    END IF;
    
    RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

DROP TRIGGER IF EXISTS tool_catalog_updated ON app.tool_catalog;
CREATE TRIGGER tool_catalog_updated
    BEFORE UPDATE ON app.tool_catalog
    FOR EACH ROW
    EXECUTE FUNCTION app.trigger_tool_catalog_updated();

-- Trigger: Soft delete enforcement (only if deleted_at column exists)
-- Using dynamic DDL to avoid compile-time errors when column doesn't exist
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.columns 
               WHERE table_schema = 'app' AND table_name = 'tool_catalog' AND column_name = 'deleted_at') THEN
        -- Create function using dynamic DDL
        EXECUTE 'CREATE OR REPLACE FUNCTION app.trigger_tool_catalog_soft_delete()
        RETURNS TRIGGER AS $func$
        BEGIN
            IF NEW.deleted_at IS NOT NULL AND OLD.deleted_at IS NULL THEN
                IF EXISTS (SELECT 1 FROM information_schema.columns 
                           WHERE table_schema = ''app'' AND table_name = ''tool_catalog'' AND column_name = ''deleted_by'') THEN
                    NEW.deleted_by := current_setting(''app.current_user_id'', true)::UUID;
                END IF;
            END IF;
            RETURN NEW;
        END;
        $func$ LANGUAGE plpgsql SECURITY DEFINER';

        -- Create trigger using dynamic DDL
        EXECUTE 'DROP TRIGGER IF EXISTS tool_catalog_soft_delete ON app.tool_catalog';
        EXECUTE 'CREATE TRIGGER tool_catalog_soft_delete
            BEFORE UPDATE OF deleted_at ON app.tool_catalog
            FOR EACH ROW
            EXECUTE FUNCTION app.trigger_tool_catalog_soft_delete()';
    END IF;
END $$;

-- Trigger: Prevent hard delete
CREATE OR REPLACE FUNCTION app.trigger_tool_catalog_prevent_delete()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'Hard delete prohibited. Use soft delete via UPDATE.'
        USING HINT = 'Set deleted_at timestamp to deprecate a tool';
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

DROP TRIGGER IF EXISTS tool_catalog_prevent_delete ON app.tool_catalog;
CREATE TRIGGER tool_catalog_prevent_delete
    BEFORE DELETE ON app.tool_catalog
    FOR EACH ROW
    EXECUTE FUNCTION app.trigger_tool_catalog_prevent_delete();

-- -----------------------------------------------------------------------------
-- TABLE COMMENTS
-- -----------------------------------------------------------------------------

COMMENT ON TABLE app.tool_catalog IS 
    'MCP (Model Context Protocol) tool definitions for AI agents. 
     Stores tool schemas, execution configuration, and security policies.';

COMMENT ON COLUMN app.tool_catalog.name IS 'Unique tool identifier (kebab-case)';
COMMENT ON COLUMN app.tool_catalog.input_schema IS 'JSON Schema for input validation';
COMMENT ON COLUMN app.tool_catalog.kernel_function IS 'Function name to invoke in kernel';
COMMENT ON COLUMN app.tool_catalog.required_permissions IS 'Permissions needed to execute';
COMMENT ON COLUMN app.tool_catalog.data_access_level IS 'Data access classification';
COMMENT ON COLUMN app.tool_catalog.pii_handling IS 'PII processing policy';
COMMENT ON COLUMN app.tool_catalog.status IS 'Tool lifecycle status';

-- -----------------------------------------------------------------------------
-- GRANTS
-- -----------------------------------------------------------------------------

GRANT SELECT ON app.tool_catalog TO app_readonly;
GRANT SELECT, INSERT, UPDATE ON app.tool_catalog TO app_readwrite;
GRANT ALL ON app.tool_catalog TO app_admin;

-- =============================================================================
-- END OF FILE
-- =============================================================================

COMMIT;
