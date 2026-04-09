-- =============================================================================
-- Migration: V100__improvements_geographic_anchors
-- Description: Improvements: geographic_anchors
-- Dependencies: V099
-- Generated: 2026-04-02 16:56:46 UTC
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- =============================================================================
-- USSD KERNEL IMPROVEMENTS - Phase 2C: Geographic Anchors
-- Enterprise-Grade Immutable Ledger System
-- =============================================================================
-- FILENAME:    006_geographic_anchors.sql
-- SCHEMA:      core
-- DESCRIPTION: Multi-region consistency verification through geographic anchors
--              Ensures ledger integrity across distributed deployments
-- 
-- COMPLIANCE:  ISO 27001:2022 (Business Continuity)
--              ISO 27031:2025 (ICT Readiness)
--              Multi-Region Data Residency Requirements
-- =============================================================================

/*
================================================================================
ARCHITECTURAL CONTEXT
================================================================================

This improvement adds GEOGRAPHIC ANCHOR capability:

┌─────────────────────────────────────────────────────────────────┐
│               GEOGRAPHIC ANCHOR ARCHITECTURE                     │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│     Region: US-EAST-1          Region: EU-WEST-1                │
│     ┌──────────────┐           ┌──────────────┐                 │
│     │  Block N     │◄─────────►│  Block N     │                 │
│     │  Root: ABC   │  Sync     │  Root: ABC   │                 │
│     │  Seq: 1000   │           │  Seq: 1000   │                 │
│     └──────────────┘           └──────────────┘                 │
│           │                           │                         │
│           │     Region: AP-SOUTH-1    │                         │
│           │     ┌──────────────┐      │                         │
│           └────►│  Block N     │◄─────┘                         │
│                 │  Root: ABC   │                                 │
│                 │  Seq: 1000   │                                 │
│                 └──────────────┘                                 │
│                                                                  │
│  CONSISTENCY CHECK:                                             │
│  • All regions must agree on block root hash                    │
│  • Divergence triggers alert and investigation                  │
│  • Automated reconciliation for minor delays                    │
│                                                                  │
│  ANCHOR TYPES:                                                  │
│  • REALTIME  - Synchronous replication                          │
│  • ASYNC     - Asynchronous with lag tracking                   │
│  • SNAPSHOT  - Point-in-time consistency                        │
│  • BACKUP    - Cold storage anchoring                           │
│                                                                  │
└─────────────────────────────────────────────────────────────────┘

================================================================================
*/

-- =============================================================================
-- STEP 1: Region Registry
-- =============================================================================

CREATE TABLE IF NOT EXISTS core.regions (
    region_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    -- Region identification
    region_code VARCHAR(20) UNIQUE NOT NULL,  -- 'us-east-1', 'eu-west-1', etc.
    region_name VARCHAR(100) NOT NULL,
    cloud_provider VARCHAR(50),  -- 'aws', 'gcp', 'azure', 'on-premise'
    
    -- Geographic info
    country_code VARCHAR(2),
    timezone VARCHAR(50),
    
    -- Replication role
    replication_role VARCHAR(20) NOT NULL DEFAULT 'REPLICA' 
        CHECK (replication_role IN ('PRIMARY', 'REPLICA', 'STANDBY', 'BACKUP')),
    
    -- Connection details (encrypted at application layer)
    connection_endpoint VARCHAR(255),
    replication_slot_name VARCHAR(100),
    
    -- Status
    is_active BOOLEAN DEFAULT TRUE,
    is_writable BOOLEAN DEFAULT FALSE,
    last_heartbeat TIMESTAMPTZ,
    
    -- Lag tracking
    replication_lag_seconds INTEGER,
    replication_lag_bytes BIGINT,
    
    -- Metadata
    region_metadata JSONB DEFAULT '{}',
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

-- Seed default regions
INSERT INTO core.regions (region_code, region_name, cloud_provider, replication_role, is_writable) VALUES
    ('us-east-1', 'US East (N. Virginia)', 'aws', 'PRIMARY', TRUE),
    ('eu-west-1', 'EU (Ireland)', 'aws', 'REPLICA', FALSE),
    ('ap-south-1', 'Asia Pacific (Mumbai)', 'aws', 'REPLICA', FALSE)
ON CONFLICT (region_code) DO NOTHING;

CREATE INDEX IF NOT EXISTS idx_regions_active ON core.regions(is_active, replication_role) WHERE is_active = TRUE;

COMMENT ON TABLE core.regions IS 
    'Registry of deployment regions for multi-region consistency';

-- =============================================================================
-- STEP 2: Geographic Anchors for Blocks
-- =============================================================================

CREATE TABLE IF NOT EXISTS core.geographic_anchors (
    anchor_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    -- What is anchored
    block_id UUID NOT NULL REFERENCES core.blocks(block_id),
    chain_sequence BIGINT NOT NULL,
    
    -- Where it is anchored
    region_code VARCHAR(20) NOT NULL REFERENCES core.regions(region_code),
    
    -- Anchor details
    anchor_type VARCHAR(20) NOT NULL 
        CHECK (anchor_type IN ('REALTIME', 'ASYNC', 'SNAPSHOT', 'BACKUP')),
    
    -- Consistency data
    local_block_hash VARCHAR(64) NOT NULL,
    local_merkle_root VARCHAR(64),
    local_transaction_count INTEGER,
    
    -- Consensus tracking
    consensus_reached BOOLEAN DEFAULT FALSE,
    consensus_reached_at TIMESTAMPTZ,
    
    -- Replication status
    replication_status VARCHAR(20) DEFAULT 'PENDING' 
        CHECK (replication_status IN ('PENDING', 'IN_PROGRESS', 'REPLICATED', 'DIVERGED', 'FAILED')),
    
    -- Lag metrics
    replication_lag_ms INTEGER,
    committed_at TIMESTAMPTZ,
    replicated_at TIMESTAMPTZ,
    
    -- Verification
    verified BOOLEAN DEFAULT FALSE,
    verified_at TIMESTAMPTZ,
    verification_result JSONB,
    
    -- Metadata
    anchor_metadata JSONB DEFAULT '{}',
    created_at TIMESTAMPTZ DEFAULT NOW(),
    
    UNIQUE(block_id, region_code)
);

-- Indexes
CREATE INDEX IF NOT EXISTS idx_geo_anchors_block ON core.geographic_anchors(block_id, consensus_reached);
CREATE INDEX IF NOT EXISTS idx_geo_anchors_region ON core.geographic_anchors(region_code, replication_status);
CREATE INDEX IF NOT EXISTS idx_geo_anchors_diverged ON core.geographic_anchors(block_id, region_code) 
    WHERE replication_status = 'DIVERGED';
CREATE INDEX IF NOT EXISTS idx_geo_anchors_sequence ON core.geographic_anchors(chain_sequence, consensus_reached);

COMMENT ON TABLE core.geographic_anchors IS 
    'Tracks block replication and consistency across geographic regions';

-- =============================================================================
-- STEP 3: Cross-Region Consistency Checks
-- =============================================================================

CREATE TABLE IF NOT EXISTS core.consistency_checks (
    check_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    -- Check scope
    check_type VARCHAR(50) NOT NULL 
        CHECK (check_type IN ('BLOCK_HASH', 'MERKLE_ROOT', 'TRANSACTION_COUNT', 'LEDGER_STATE')),
    scope_start_sequence BIGINT,
    scope_end_sequence BIGINT,
    
    -- Regions involved
    primary_region VARCHAR(20) NOT NULL,
    compared_regions VARCHAR(20)[],
    
    -- Check results
    is_consistent BOOLEAN,
    inconsistency_count INTEGER DEFAULT 0,
    
    -- Details
    check_results JSONB,  -- [{"region": "eu-west-1", "block_hash": "abc", "matches": true}, ...]
    
    -- Timing
    started_at TIMESTAMPTZ DEFAULT NOW(),
    completed_at TIMESTAMPTZ,
    execution_time_ms INTEGER,
    
    -- Status
    status VARCHAR(20) DEFAULT 'RUNNING' 
        CHECK (status IN ('RUNNING', 'CONSISTENT', 'DIVERGENCE_DETECTED', 'FAILED')),
    
    -- Alert
    alert_generated BOOLEAN DEFAULT FALSE,
    alert_acknowledged BOOLEAN DEFAULT FALSE,
    acknowledged_by UUID,
    acknowledged_at TIMESTAMPTZ,
    
    created_by UUID,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_consistency_checks_status ON core.consistency_checks(status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_consistency_checks_divergence ON core.consistency_checks(check_id) 
    WHERE status = 'DIVERGENCE_DETECTED' AND alert_acknowledged = FALSE;

COMMENT ON TABLE core.consistency_checks IS 
    'Records of cross-region consistency verification checks';

-- =============================================================================
-- STEP 4: Consensus State Table
-- =============================================================================

CREATE TABLE IF NOT EXISTS core.consensus_state (
    state_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    
    -- Block reference
    chain_sequence BIGINT NOT NULL UNIQUE,
    block_id UUID REFERENCES core.blocks(block_id),
    
    -- Consensus data
    global_block_hash VARCHAR(64) NOT NULL,
    global_merkle_root VARCHAR(64),
    
    -- Region participation
    total_regions INTEGER NOT NULL,
    confirming_regions INTEGER NOT NULL,
    confirming_region_codes VARCHAR(20)[],
    
    -- Consensus status
    consensus_status VARCHAR(20) DEFAULT 'FORMING' 
        CHECK (consensus_status IN ('FORMING', 'REACHED', 'FAILED', 'TIMEOUT')),
    
    -- Thresholds
    required_confirmations INTEGER DEFAULT 2,  -- e.g., 2 of 3 regions
    
    -- Timing
    first_anchor_at TIMESTAMPTZ,
    consensus_at TIMESTAMPTZ,
    
    -- Metadata
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_consensus_state_sequence ON core.consensus_state(chain_sequence, consensus_status);
CREATE INDEX IF NOT EXISTS idx_consensus_state_pending ON core.consensus_state(chain_sequence) 
    WHERE consensus_status IN ('FORMING', 'TIMEOUT');

COMMENT ON TABLE core.consensus_state IS 
    'Tracks consensus formation across regions for each block';

-- =============================================================================
-- STEP 5: Core Geographic Anchor Functions
-- =============================================================================

-- Function: Record anchor from region
CREATE OR REPLACE FUNCTION core.record_geographic_anchor(
    p_block_id UUID,
    p_region_code VARCHAR(20),
    p_anchor_type VARCHAR(20),
    p_local_block_hash VARCHAR(64),
    p_local_merkle_root VARCHAR(64) DEFAULT NULL,
    p_transaction_count INTEGER DEFAULT NULL
) RETURNS UUID AS $$
DECLARE
    v_anchor_id UUID;
    v_chain_sequence BIGINT;
    v_existing_hash VARCHAR(64);
BEGIN
    -- Get block sequence
    SELECT chain_sequence INTO v_chain_sequence
    FROM core.blocks WHERE block_id = p_block_id;
    
    IF v_chain_sequence IS NULL THEN
        RAISE EXCEPTION 'BLOCK_NOT_FOUND: %', p_block_id;
    END IF;
    
    -- Check for existing hash from other regions
    SELECT local_block_hash INTO v_existing_hash
    FROM core.geographic_anchors
    WHERE block_id = p_block_id
    AND region_code != p_region_code
    AND consensus_reached = TRUE
    LIMIT 1;
    
    -- Insert anchor
    INSERT INTO core.geographic_anchors (
        block_id, chain_sequence, region_code, anchor_type,
        local_block_hash, local_merkle_root, local_transaction_count,
        replication_status, committed_at
    ) VALUES (
        p_block_id, v_chain_sequence, p_region_code, p_anchor_type,
        p_local_block_hash, p_local_merkle_root, p_transaction_count,
        'REPLICATED', NOW()
    )
    ON CONFLICT (block_id, region_code) 
    DO UPDATE SET
        local_block_hash = EXCLUDED.local_block_hash,
        local_merkle_root = EXCLUDED.local_merkle_root,
        local_transaction_count = EXCLUDED.local_transaction_count,
        replication_status = 'REPLICATED',
        replicated_at = NOW()
    RETURNING anchor_id INTO v_anchor_id;
    
    -- Check for divergence
    IF v_existing_hash IS NOT NULL AND v_existing_hash != p_local_block_hash THEN
        UPDATE core.geographic_anchors
        SET replication_status = 'DIVERGED'
        WHERE anchor_id = v_anchor_id;
        
        -- Log divergence alert
        RAISE WARNING 'REGION_DIVERGENCE: Block % has different hash in region % vs other regions',
            p_block_id, p_region_code;
    END IF;
    
    -- Update or create consensus state
    PERFORM core.update_consensus_state(p_block_id, v_chain_sequence);
    
    RETURN v_anchor_id;
END;
$$ LANGUAGE plpgsql;

COMMENT ON FUNCTION core.record_geographic_anchor IS 
    'Records a geographic anchor for a block from a specific region';

-- Function: Update consensus state
CREATE OR REPLACE FUNCTION core.update_consensus_state(
    p_block_id UUID,
    p_chain_sequence BIGINT
) RETURNS VOID AS $$
DECLARE
    v_global_hash VARCHAR(64);
    v_confirming_regions INTEGER;
    v_total_regions INTEGER;
    v_region_codes VARCHAR(20)[];
    v_required INTEGER;
BEGIN
    -- Count regions that have anchored this block with same hash
    SELECT 
        mode() WITHIN GROUP (ORDER BY local_block_hash),
        COUNT(DISTINCT region_code),
        array_agg(DISTINCT region_code)
    INTO v_global_hash, v_confirming_regions, v_region_codes
    FROM core.geographic_anchors
    WHERE block_id = p_block_id
    AND replication_status = 'REPLICATED';
    
    -- Get total active regions
    SELECT COUNT(*) INTO v_total_regions
    FROM core.regions WHERE is_active = TRUE;
    
    -- Required confirmations (majority)
    v_required := (v_total_regions / 2) + 1;
    
    -- Insert or update consensus state
    INSERT INTO core.consensus_state (
        chain_sequence, block_id, global_block_hash,
        total_regions, confirming_regions, confirming_region_codes,
        consensus_status, required_confirmations, first_anchor_at
    ) VALUES (
        p_chain_sequence, p_block_id, v_global_hash,
        v_total_regions, v_confirming_regions, v_region_codes,
        CASE WHEN v_confirming_regions >= v_required THEN 'REACHED' ELSE 'FORMING' END,
        v_required, NOW()
    )
    ON CONFLICT (chain_sequence) 
    DO UPDATE SET
        global_block_hash = EXCLUDED.global_block_hash,
        confirming_regions = EXCLUDED.confirming_regions,
        confirming_region_codes = EXCLUDED.confirming_region_codes,
        consensus_status = CASE 
            WHEN EXCLUDED.confirming_regions >= v_required THEN 'REACHED' 
            ELSE 'FORMING' 
        END,
        consensus_at = CASE 
            WHEN EXCLUDED.confirming_regions >= v_required AND cs.consensus_at IS NULL 
            THEN NOW() 
            ELSE cs.consensus_at 
        END,
        updated_at = NOW()
    FROM core.consensus_state cs
    WHERE cs.chain_sequence = EXCLUDED.chain_sequence;
    
    -- Update geographic_anchors with consensus status
    UPDATE core.geographic_anchors
    SET consensus_reached = TRUE,
        consensus_reached_at = NOW()
    WHERE block_id = p_block_id
    AND local_block_hash = v_global_hash
    AND consensus_reached = FALSE;
END;
$$ LANGUAGE plpgsql;

COMMENT ON FUNCTION core.update_consensus_state IS 
    'Updates the consensus state based on current geographic anchors';

-- Function: Run cross-region consistency check
CREATE OR REPLACE FUNCTION core.run_consistency_check(
    p_start_sequence BIGINT,
    p_end_sequence BIGINT,
    p_regions VARCHAR(20)[] DEFAULT NULL
) RETURNS UUID AS $$
DECLARE
    v_check_id UUID;
    v_primary VARCHAR(20);
    v_regions VARCHAR(20)[];
    v_results JSONB := '[]'::JSONB;
    v_is_consistent BOOLEAN := TRUE;
    v_inconsistency_count INTEGER := 0;
    v_seq BIGINT;
    v_block_id UUID;
    v_hashes JSONB;
BEGIN
    -- Determine regions to check
    IF p_regions IS NULL THEN
        SELECT array_agg(region_code) INTO v_regions
        FROM core.regions WHERE is_active = TRUE;
    ELSE
        v_regions := p_regions;
    END IF;
    
    v_primary := v_regions[1];
    
    -- Create check record
    INSERT INTO core.consistency_checks (
        check_type, scope_start_sequence, scope_end_sequence,
        primary_region, compared_regions, status, created_by
    ) VALUES (
        'BLOCK_HASH', p_start_sequence, p_end_sequence,
        v_primary, v_regions, 'RUNNING', 
        current_setting('app.current_user_id', true)::UUID
    )
    RETURNING check_id INTO v_check_id;
    
    -- Check each block in range
    FOR v_seq IN p_start_sequence..p_end_sequence LOOP
        -- Get block ID
        SELECT block_id INTO v_block_id
        FROM core.blocks WHERE chain_sequence = v_seq;
        
        IF v_block_id IS NULL THEN
            CONTINUE;
        END IF;
        
        -- Get hashes from all regions
        SELECT jsonb_object_agg(region_code, local_block_hash)
        INTO v_hashes
        FROM core.geographic_anchors
        WHERE block_id = v_block_id;
        
        -- Check consistency
        IF v_hashes IS NOT NULL THEN
            -- Check if all hashes match
            IF (SELECT COUNT(DISTINCT value) FROM jsonb_each_text(v_hashes)) > 1 THEN
                v_is_consistent := FALSE;
                v_inconsistency_count := v_inconsistency_count + 1;
            END IF;
            
            v_results := v_results || jsonb_build_object(
                'sequence', v_seq,
                'block_id', v_block_id,
                'hashes', v_hashes,
                'consistent', (SELECT COUNT(DISTINCT value) = 1 FROM jsonb_each_text(v_hashes))
            );
        END IF;
    END LOOP;
    
    -- Update check results
    UPDATE core.consistency_checks
    SET is_consistent = v_is_consistent,
        inconsistency_count = v_inconsistency_count,
        check_results = v_results,
        status = CASE 
            WHEN v_is_consistent THEN 'CONSISTENT' 
            ELSE 'DIVERGENCE_DETECTED' 
        END,
        completed_at = NOW(),
        execution_time_ms = EXTRACT(EPOCH FROM (NOW() - started_at)) * 1000
    WHERE check_id = v_check_id;
    
    RETURN v_check_id;
END;
$$ LANGUAGE plpgsql;

COMMENT ON FUNCTION core.run_consistency_check IS 
    'Runs a consistency check across regions for a range of blocks';

-- Function: Get region consistency report
CREATE OR REPLACE FUNCTION core.get_region_consistency_report(
    p_chain_sequence BIGINT
) RETURNS TABLE (
    region VARCHAR(20),
    block_hash VARCHAR(64),
    merkle_root VARCHAR(64),
    transaction_count INTEGER,
    replicated_at TIMESTAMPTZ,
    consensus_reached BOOLEAN,
    matches_global BOOLEAN
) AS $$
DECLARE
    v_global_hash VARCHAR(64);
BEGIN
    SELECT global_block_hash INTO v_global_hash
    FROM core.consensus_state
    WHERE chain_sequence = p_chain_sequence;
    
    RETURN QUERY
    SELECT 
        ga.region_code::VARCHAR(20),
        ga.local_block_hash::VARCHAR(64),
        ga.local_merkle_root::VARCHAR(64),
        ga.local_transaction_count::INTEGER,
        ga.replicated_at,
        ga.consensus_reached,
        (ga.local_block_hash = v_global_hash)::BOOLEAN as matches_global
    FROM core.geographic_anchors ga
    WHERE ga.chain_sequence = p_chain_sequence
    ORDER BY ga.region_code;
END;
$$ LANGUAGE plpgsql STABLE;

COMMENT ON FUNCTION core.get_region_consistency_report IS 
    'Returns consistency report for a specific block across all regions';

-- Function: Verify cross-region consistency (for external audit)
CREATE OR REPLACE FUNCTION core.verify_cross_region_consistency(
    p_block_id UUID
) RETURNS TABLE (
    region VARCHAR(50),
    local_hash VARCHAR(64),
    global_hash VARCHAR(64),
    is_consistent BOOLEAN,
    lag_seconds INTEGER
) AS $$
DECLARE
    v_consensus_hash VARCHAR(64);
    v_consensus_at TIMESTAMPTZ;
BEGIN
    SELECT global_block_hash, consensus_at 
    INTO v_consensus_hash, v_consensus_at
    FROM core.consensus_state cs
    JOIN core.blocks b ON cs.chain_sequence = b.chain_sequence
    WHERE b.block_id = p_block_id;
    
    RETURN QUERY
    SELECT 
        ga.region_code::VARCHAR(50),
        ga.local_block_hash::VARCHAR(64),
        v_consensus_hash::VARCHAR(64),
        (ga.local_block_hash = v_consensus_hash)::BOOLEAN,
        EXTRACT(EPOCH FROM (ga.replicated_at - v_consensus_at))::INTEGER
    FROM core.geographic_anchors ga
    WHERE ga.block_id = p_block_id;
END;
$$ LANGUAGE plpgsql STABLE;

COMMENT ON FUNCTION core.verify_cross_region_consistency IS 
    'Verifies that all regions have consistent view of a block';

-- =============================================================================
-- STEP 6: Triggers for automated consensus
-- =============================================================================

-- Trigger: Auto-update consensus when anchor is recorded
CREATE OR REPLACE FUNCTION core.auto_update_consensus()
RETURNS TRIGGER AS $$
BEGIN
    PERFORM core.update_consensus_state(NEW.block_id, NEW.chain_sequence);
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_geographic_anchors_consensus ON core.consensus_state;
CREATE TRIGGER trg_geographic_anchors_consensus
    AFTER INSERT OR UPDATE ON core.geographic_anchors
    FOR EACH ROW
    EXECUTE FUNCTION core.auto_update_consensus();

-- =============================================================================
-- STEP 7: RLS Policies
-- =============================================================================

ALTER TABLE core.regions ENABLE ROW LEVEL SECURITY;
ALTER TABLE core.geographic_anchors ENABLE ROW LEVEL SECURITY;
ALTER TABLE core.consistency_checks ENABLE ROW LEVEL SECURITY;
ALTER TABLE core.consensus_state ENABLE ROW LEVEL SECURITY;

CREATE POLICY regions_kernel ON core.regions FOR ALL TO ussd_kernel_role USING (true);
CREATE POLICY geo_anchors_kernel ON core.geographic_anchors FOR ALL TO ussd_kernel_role USING (true);
CREATE POLICY consistency_checks_kernel ON core.consistency_checks FOR ALL TO ussd_kernel_role USING (true);
CREATE POLICY consensus_state_kernel ON core.consensus_state FOR ALL TO ussd_kernel_role USING (true);

CREATE POLICY regions_read ON core.regions FOR SELECT TO ussd_app_user USING (is_active = TRUE);
CREATE POLICY geo_anchors_read ON core.geographic_anchors FOR SELECT TO ussd_app_user USING (true);
CREATE POLICY consistency_read ON core.consistency_checks FOR SELECT TO ussd_app_user USING (true);
CREATE POLICY consensus_read ON core.consensus_state FOR SELECT TO ussd_app_user USING (true);

-- =============================================================================
-- END OF PHASE 2C: Geographic Anchors
-- =============================================================================

COMMIT;
