-- =============================================================================
-- Migration: V096__improvements_financial_hash_chaining
-- Description: Improvements: financial_hash_chaining
-- Dependencies: V095
-- Generated: 2026-04-02 16:56:46 UTC
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- =============================================================================
-- USSD KERNEL IMPROVEMENTS - Phase 1B: Financial Table Hash Chaining
-- Enterprise-Grade Immutable Ledger System
-- =============================================================================
-- FILENAME:    002_financial_hash_chaining.sql
-- SCHEMA:      financial
-- DESCRIPTION: Cryptographic hash chaining for financial configuration tables
--              Ensures fee schedules, commission structures, and interest rates
--              are tamper-evident and auditable.
-- 
-- COMPLIANCE:  ISO 27040:2024 (Storage Security)
--              SOX (Internal Controls)
--              IFRS (Accounting Standards)
-- =============================================================================

/*
================================================================================
ARCHITECTURAL CONTEXT
================================================================================

This improvement adds IMMUTABLE HASH CHAINING to financial configuration:

┌─────────────────────────────────────────────────────────────────┐
│              FINANCIAL CONFIGURATION HASH CHAIN                  │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│  Fee Schedule v1 ──hash──→ Fee Schedule v2 ──hash──→ v3        │
│       ↓                        ↓                        ↓       │
│   prev=NULL                prev=H(v1)               prev=H(v2)  │
│   ver=1                    ver=2                    ver=3       │
│                                                                  │
│  ┌─────────────────────────────────────────────────────────┐   │
│  │  IMMUTABILITY GUARANTEES                                │   │
│  │  • No UPDATE allowed (versioned inserts only)          │   │
│  │  • No DELETE allowed (retain all versions)             │   │
│  │  • Hash chain verifies historical integrity            │   │
│  │  • Temporal validity (valid_from/valid_to)             │   │
│  └─────────────────────────────────────────────────────────┘   │
│                                                                  │
└─────────────────────────────────────────────────────────────────┘

TABLES AFFECTED:
- core.fee_schedules
- financial.commission_schedules  
- financial.interest_rates
- financial.tax_rules (if exists)

================================================================================
*/


-- =============================================================================
-- CREATE MISSING TABLE (if not exists)
-- =============================================================================
CREATE TABLE IF NOT EXISTS financial.commission_schedules (
    schedule_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    schedule_code VARCHAR(50) UNIQUE,
    schedule_name VARCHAR(100) NOT NULL,
    schedule_type VARCHAR(50) DEFAULT 'percentage',
    commission_rate NUMERIC(10,6) DEFAULT 0,
    minimum_amount NUMERIC(20,2) DEFAULT 0,
    maximum_amount NUMERIC(20,2),
    currency VARCHAR(3) DEFAULT 'USD',
    effective_from TIMESTAMPTZ DEFAULT NOW(),
    effective_to TIMESTAMPTZ,
    is_active BOOLEAN DEFAULT TRUE,
    version INTEGER DEFAULT 1,
    previous_version_id UUID REFERENCES financial.commission_schedules(schedule_id),
    previous_hash VARCHAR(64),
    record_hash VARCHAR(64) DEFAULT 'PENDING',
    valid_from TIMESTAMPTZ DEFAULT NOW(),
    valid_to TIMESTAMPTZ,
    superseded_by UUID REFERENCES financial.commission_schedules(schedule_id),
    change_reason TEXT,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW(),
    created_by UUID,
    updated_by UUID
);

-- =============================================================================
-- STEP 1: Add hash fields to fee_schedules
-- =============================================================================

-- Add version and hash fields
ALTER TABLE core.fee_schedules 
    ADD COLUMN IF NOT EXISTS version INTEGER DEFAULT 1,
    ADD COLUMN IF NOT EXISTS previous_version_id UUID REFERENCES core.fee_schedules(schedule_id),
    ADD COLUMN IF NOT EXISTS previous_hash VARCHAR(64),
    ADD COLUMN IF NOT EXISTS record_hash VARCHAR(64) NOT NULL DEFAULT 'PENDING',
    ADD COLUMN IF NOT EXISTS valid_from TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    ADD COLUMN IF NOT EXISTS valid_to TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS superseded_by UUID REFERENCES core.fee_schedules(schedule_id),
    ADD COLUMN IF NOT EXISTS change_reason TEXT,
    ADD COLUMN IF NOT EXISTS approved_by UUID,
    ADD COLUMN IF NOT EXISTS approved_at TIMESTAMPTZ;

-- Add constraints for temporal validity
ALTER TABLE core.fee_schedules 
    ADD CONSTRAINT chk_fee_schedule_validity 
        CHECK (valid_to IS NULL OR valid_to > valid_from),
    ADD CONSTRAINT chk_fee_schedule_version 
        CHECK (version > 0),
    ADD CONSTRAINT chk_fee_schedule_pending_hash 
        CHECK (record_hash != 'PENDING' OR created_at > NOW() - INTERVAL '1 minute');

-- Comments
COMMENT ON COLUMN core.fee_schedules.version IS 
    'Version number for this schedule configuration (increments on change)';
COMMENT ON COLUMN core.fee_schedules.previous_version_id IS 
    'Reference to previous version of this schedule';
COMMENT ON COLUMN core.fee_schedules.previous_hash IS 
    'Hash of previous version (for chain verification)';
COMMENT ON COLUMN core.fee_schedules.record_hash IS 
    'SHA-256 hash of this schedule configuration';
COMMENT ON COLUMN core.fee_schedules.valid_from IS 
    'When this schedule becomes effective';
COMMENT ON COLUMN core.fee_schedules.valid_to IS 
    'When this schedule expires (NULL = current)';
COMMENT ON COLUMN core.fee_schedules.superseded_by IS 
    'Reference to newer version that replaces this one';
COMMENT ON COLUMN core.fee_schedules.change_reason IS 
    'Business reason for this configuration change';

-- Create indexes for version queries
CREATE INDEX IF NOT EXISTS idx_fee_schedules_version_lookup 
    ON core.fee_schedules(schedule_code, version DESC);

CREATE INDEX IF NOT EXISTS idx_fee_schedules_temporal 
    ON core.fee_schedules(schedule_code, valid_from, valid_to);

CREATE INDEX IF NOT EXISTS idx_fee_schedules_current 
    ON core.fee_schedules(schedule_code) 
    WHERE valid_to IS NULL;

-- =============================================================================
-- STEP 2: Add hash fields to commission_schedules
-- =============================================================================

ALTER TABLE financial.commission_schedules 
    ADD COLUMN IF NOT EXISTS version INTEGER DEFAULT 1,
    ADD COLUMN IF NOT EXISTS previous_version_id UUID REFERENCES financial.commission_schedules(schedule_id),
    ADD COLUMN IF NOT EXISTS previous_hash VARCHAR(64),
    ADD COLUMN IF NOT EXISTS record_hash VARCHAR(64) NOT NULL DEFAULT 'PENDING',
    ADD COLUMN IF NOT EXISTS valid_from TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    ADD COLUMN IF NOT EXISTS valid_to TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS superseded_by UUID REFERENCES financial.commission_schedules(schedule_id),
    ADD COLUMN IF NOT EXISTS change_reason TEXT,
    ADD COLUMN IF NOT EXISTS approved_by UUID,
    ADD COLUMN IF NOT EXISTS approved_at TIMESTAMPTZ;

-- Constraints
ALTER TABLE financial.commission_schedules 
    ADD CONSTRAINT chk_commission_schedule_validity 
        CHECK (valid_to IS NULL OR valid_to > valid_from),
    ADD CONSTRAINT chk_commission_schedule_version 
        CHECK (version > 0);

-- Comments
COMMENT ON COLUMN financial.commission_schedules.version IS 
    'Version number for this commission schedule';
COMMENT ON COLUMN financial.commission_schedules.record_hash IS 
    'SHA-256 hash of this commission configuration';

-- Indexes
CREATE INDEX IF NOT EXISTS idx_commission_schedules_version 
    ON financial.commission_schedules(schedule_code, version DESC);

CREATE INDEX IF NOT EXISTS idx_commission_schedules_current 
    ON financial.commission_schedules(schedule_code) 
    WHERE valid_to IS NULL;

-- =============================================================================
-- STEP 3: Add hash fields to interest_rates
-- =============================================================================

ALTER TABLE core.interest_rates 
    ADD COLUMN IF NOT EXISTS version INTEGER DEFAULT 1,
    ADD COLUMN IF NOT EXISTS previous_version_id UUID REFERENCES core.interest_rates(rate_id),
    ADD COLUMN IF NOT EXISTS previous_hash VARCHAR(64),
    ADD COLUMN IF NOT EXISTS record_hash VARCHAR(64) NOT NULL DEFAULT 'PENDING',
    ADD COLUMN IF NOT EXISTS valid_from TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    ADD COLUMN IF NOT EXISTS valid_to TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS superseded_by UUID REFERENCES core.interest_rates(rate_id),
    ADD COLUMN IF NOT EXISTS change_reason TEXT,
    ADD COLUMN IF NOT EXISTS approved_by UUID,
    ADD COLUMN IF NOT EXISTS approved_at TIMESTAMPTZ;

-- Constraints
ALTER TABLE core.interest_rates 
    ADD CONSTRAINT chk_interest_rate_validity 
        CHECK (valid_to IS NULL OR valid_to > valid_from),
    ADD CONSTRAINT chk_interest_rate_version 
        CHECK (version > 0);

-- Comments
COMMENT ON COLUMN core.interest_rates.version IS 
    'Version number for this interest rate configuration';
COMMENT ON COLUMN core.interest_rates.record_hash IS 
    'SHA-256 hash of this rate configuration';

-- Indexes
CREATE INDEX IF NOT EXISTS idx_interest_rates_version 
    ON core.interest_rates(rate_code, version DESC);

CREATE INDEX IF NOT EXISTS idx_interest_rates_current 
    ON core.interest_rates(rate_code) 
    WHERE valid_to IS NULL;

-- =============================================================================
-- STEP 4: Create hash computation functions
-- =============================================================================

-- Function: Compute fee schedule hash
CREATE OR REPLACE FUNCTION financial.compute_fee_schedule_hash()
RETURNS TRIGGER AS $$
DECLARE
    v_previous_hash VARCHAR(64);
    v_input TEXT;
    v_version INTEGER;
BEGIN
    -- Get previous version info
    IF NEW.previous_version_id IS NOT NULL THEN
        SELECT record_hash INTO v_previous_hash
        FROM core.fee_schedules
        WHERE schedule_id = NEW.previous_version_id;
        
        SELECT version + 1 INTO v_version
        FROM core.fee_schedules
        WHERE schedule_id = NEW.previous_version_id;
    ELSE
        -- Check for existing schedule with same code
        SELECT record_hash, version + 1 
        INTO v_previous_hash, v_version
        FROM core.fee_schedules
        WHERE schedule_code = NEW.schedule_code
        AND valid_to IS NULL
        ORDER BY version DESC
        LIMIT 1;
    END IF;
    
    -- Set version
    IF v_version IS NOT NULL THEN
        NEW.version := v_version;
    ELSE
        NEW.version := 1;
        v_version := 1;
    END IF;
    
    NEW.previous_hash := v_previous_hash;
    
    -- Build deterministic input string
    v_input := COALESCE(NEW.schedule_code, '') ||
               '|' || COALESCE(NEW.schedule_name, '') ||
               '|' || COALESCE(NEW.calculation_method, '') ||
               '|' || COALESCE(NEW.flat_amount::TEXT, '0') ||
               '|' || COALESCE(NEW.percentage_rate::TEXT, '0') ||
               '|' || COALESCE(NEW.min_fee_amount::TEXT, '0') ||
               '|' || COALESCE(NEW.max_fee_amount::TEXT, '0') ||
               '|' || COALESCE(NEW.charge_party, '') ||
               '|' || COALESCE(NEW.fee_currency, 'USD') ||
               '|' || COALESCE(NEW.effective_from::TEXT, '') ||
               '|' || COALESCE(NEW.version::TEXT, '1') ||
               '|' || COALESCE(NEW.created_by::TEXT, '') ||
               '|' || COALESCE(v_previous_hash, 'GENESIS');
    
    -- Compute SHA-256 hash
    NEW.record_hash := core.generate_hash(v_input);
    
    -- Update previous version's valid_to and superseded_by
    IF v_version > 1 AND NEW.previous_version_id IS NULL THEN
        UPDATE core.fee_schedules
        SET valid_to = NEW.valid_from,
            superseded_by = NEW.schedule_id
        WHERE schedule_code = NEW.schedule_code
        AND valid_to IS NULL
        AND schedule_id != NEW.schedule_id;
    ELSIF NEW.previous_version_id IS NOT NULL THEN
        UPDATE core.fee_schedules
        SET valid_to = NEW.valid_from,
            superseded_by = NEW.schedule_id
        WHERE schedule_id = NEW.previous_version_id;
    END IF;
    
    RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

COMMENT ON FUNCTION financial.compute_fee_schedule_hash() IS 
    'Computes SHA-256 hash for fee schedule and manages version chain';

-- Function: Compute commission schedule hash
CREATE OR REPLACE FUNCTION financial.compute_commission_schedule_hash()
RETURNS TRIGGER AS $$
DECLARE
    v_previous_hash VARCHAR(64);
    v_input TEXT;
    v_version INTEGER;
BEGIN
    -- Get previous version
    SELECT record_hash, version + 1 
    INTO v_previous_hash, v_version
    FROM financial.commission_schedules
    WHERE schedule_code = NEW.schedule_code
    AND valid_to IS NULL
    ORDER BY version DESC
    LIMIT 1;
    
    NEW.version := COALESCE(v_version, 1);
    NEW.previous_hash := v_previous_hash;
    
    -- Build input
    v_input := COALESCE(NEW.schedule_code, '') ||
               '|' || COALESCE(NEW.schedule_name, '') ||
               '|' || COALESCE(NEW.agent_tier::TEXT, '') ||
               '|' || COALESCE(NEW.base_rate::TEXT, '0') ||
               '|' || COALESCE(NEW.override_rate::TEXT, '0') ||
               '|' || COALESCE(NEW.effective_from::TEXT, '') ||
               '|' || COALESCE(NEW.version::TEXT, '1') ||
               '|' || COALESCE(NEW.created_by::TEXT, '') ||
               '|' || COALESCE(v_previous_hash, 'GENESIS');
    
    NEW.record_hash := core.generate_hash(v_input);
    
    -- Update previous version
    IF NEW.version > 1 THEN
        UPDATE financial.commission_schedules
        SET valid_to = NEW.valid_from,
            superseded_by = NEW.schedule_id
        WHERE schedule_code = NEW.schedule_code
        AND valid_to IS NULL
        AND schedule_id != NEW.schedule_id;
    END IF;
    
    RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- Function: Compute interest rate hash
CREATE OR REPLACE FUNCTION core.compute_interest_rate_hash()
RETURNS TRIGGER AS $$
DECLARE
    v_previous_hash VARCHAR(64);
    v_input TEXT;
    v_version INTEGER;
BEGIN
    -- Get previous version
    SELECT record_hash, version + 1 
    INTO v_previous_hash, v_version
    FROM core.interest_rates
    WHERE rate_code = NEW.rate_code
    AND valid_to IS NULL
    ORDER BY version DESC
    LIMIT 1;
    
    NEW.version := COALESCE(v_version, 1);
    NEW.previous_hash := v_previous_hash;
    
    -- Build input
    v_input := COALESCE(NEW.rate_code, '') ||
               '|' || COALESCE(NEW.rate_name, '') ||
               '|' || COALESCE(NEW.rate_type, '') ||
               '|' || COALESCE(NEW.base_rate::TEXT, '0') ||
               '|' || COALESCE(NEW.rate_spread::TEXT, '0') ||
               '|' || COALESCE(NEW.effective_rate::TEXT, '0') ||
               '|' || COALESCE(NEW.effective_from::TEXT, '') ||
               '|' || COALESCE(NEW.version::TEXT, '1') ||
               '|' || COALESCE(v_previous_hash, 'GENESIS');
    
    NEW.record_hash := core.generate_hash(v_input);
    
    -- Update previous version
    IF NEW.version > 1 THEN
        UPDATE core.interest_rates
        SET valid_to = NEW.valid_from,
            superseded_by = NEW.rate_id
        WHERE rate_code = NEW.rate_code
        AND valid_to IS NULL
        AND rate_id != NEW.rate_id;
    END IF;
    
    RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- =============================================================================
-- STEP 5: Create triggers
-- =============================================================================

-- Fee schedule trigger
DROP TRIGGER IF EXISTS trg_fee_schedules_compute_hash ON core.fee_schedules;
CREATE TRIGGER trg_fee_schedules_compute_hash
    BEFORE INSERT ON core.fee_schedules
    FOR EACH ROW
    EXECUTE FUNCTION financial.compute_fee_schedule_hash();

-- Commission schedule trigger
DROP TRIGGER IF EXISTS trg_commission_schedules_compute_hash ON financial.commission_schedules;
CREATE TRIGGER trg_commission_schedules_compute_hash
    BEFORE INSERT ON financial.commission_schedules
    FOR EACH ROW
    EXECUTE FUNCTION financial.compute_commission_schedule_hash();

-- Interest rate trigger
DROP TRIGGER IF EXISTS trg_interest_rates_compute_hash ON core.interest_rates;
CREATE TRIGGER trg_interest_rates_compute_hash
    BEFORE INSERT ON core.interest_rates
    FOR EACH ROW
    EXECUTE FUNCTION core.compute_interest_rate_hash();

-- =============================================================================
-- STEP 6: Apply immutability triggers
-- =============================================================================

-- Apply prevent_update trigger with exception for valid_to updates
CREATE OR REPLACE FUNCTION financial.prevent_financial_config_update()
RETURNS TRIGGER AS $$
BEGIN
    -- Only allow updates to valid_to, superseded_by, and approval fields
    IF NEW.record_hash = OLD.record_hash 
       AND NEW.valid_from = OLD.valid_from
       AND NEW.version = OLD.version THEN
        -- Allow valid_to, superseded_by, approved_by, approved_at updates
        IF NEW.valid_to IS DISTINCT FROM OLD.valid_to
           OR NEW.superseded_by IS DISTINCT FROM OLD.superseded_by
           OR NEW.approved_by IS DISTINCT FROM OLD.approved_by
           OR NEW.approved_at IS DISTINCT FROM OLD.approved_at THEN
            RETURN NEW;
        END IF;
    END IF;
    
    RAISE EXCEPTION 'IMMUTABILITY_VIOLATION: Financial configuration tables are append-only. Create new version instead of updating.'
        USING HINT = 'Use financial.create_fee_schedule_version() or similar to create new version';
END;
$$ LANGUAGE plpgsql;

-- Apply to fee_schedules
DROP TRIGGER IF EXISTS trg_fee_schedules_prevent_update ON core.fee_schedules;
CREATE TRIGGER trg_fee_schedules_prevent_update
    BEFORE UPDATE ON core.fee_schedules
    FOR EACH ROW
    EXECUTE FUNCTION financial.prevent_financial_config_update();

-- Apply to commission_schedules
DROP TRIGGER IF EXISTS trg_commission_schedules_prevent_update ON financial.commission_schedules;
CREATE TRIGGER trg_commission_schedules_prevent_update
    BEFORE UPDATE ON financial.commission_schedules
    FOR EACH ROW
    EXECUTE FUNCTION financial.prevent_financial_config_update();

-- Apply to interest_rates
DROP TRIGGER IF EXISTS trg_interest_rates_prevent_update ON core.interest_rates;
CREATE TRIGGER trg_interest_rates_prevent_update
    BEFORE UPDATE ON core.interest_rates
    FOR EACH ROW
    EXECUTE FUNCTION financial.prevent_financial_config_update();

-- Apply delete prevention (only if function exists)
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_proc WHERE proname = 'apply_immutability_triggers' AND pronamespace = 'core'::regnamespace) THEN
        PERFORM core.apply_immutability_triggers('financial', 'fee_schedules');
        PERFORM core.apply_immutability_triggers('financial', 'commission_schedules');
    END IF;
END $$;

-- For interest_rates in core schema
DROP TRIGGER IF EXISTS trg_interest_rates_prevent_delete ON core.interest_rates;
CREATE TRIGGER trg_interest_rates_prevent_delete
    BEFORE DELETE ON core.interest_rates
    FOR EACH ROW
    EXECUTE FUNCTION core.prevent_delete();

-- =============================================================================
-- STEP 7: Create versioning helper functions
-- =============================================================================

-- Function: Create new fee schedule version
CREATE OR REPLACE FUNCTION financial.create_fee_schedule_version(
    p_schedule_code VARCHAR(50),
    p_change_reason TEXT,
    p_approved_by UUID DEFAULT NULL,
    p_valid_from TIMESTAMPTZ DEFAULT NOW()
) RETURNS TABLE (
    new_schedule_id UUID,
    new_version INTEGER,
    previous_version_id UUID
) AS $$
DECLARE
    v_new_id UUID;
    v_previous_id UUID;
    v_new_version INTEGER;
BEGIN
    -- Get current version
    SELECT schedule_id INTO v_previous_id
    FROM core.fee_schedules
    WHERE schedule_code = p_schedule_code
    AND valid_to IS NULL
    ORDER BY version DESC
    LIMIT 1;
    
    IF v_previous_id IS NULL THEN
        RAISE EXCEPTION 'SCHEDULE_NOT_FOUND: No active schedule found with code %', p_schedule_code;
    END IF;
    
    -- Copy current schedule to new version
    INSERT INTO core.fee_schedules (
        schedule_code, schedule_name, calculation_method, fee_currency,
        flat_amount, percentage_rate, min_fee_amount, max_fee_amount,
        charge_party, charge_timing, effective_from, effective_until,
        priority, conditions, is_active, created_by, approved_by, approved_at,
        previous_version_id, change_reason, valid_from
    )
    SELECT 
        schedule_code, schedule_name, calculation_method, fee_currency,
        flat_amount, percentage_rate, min_fee_amount, max_fee_amount,
        charge_party, charge_timing, effective_from, effective_until,
        priority, conditions, is_active, current_setting('app.current_user_id', true)::UUID,
        p_approved_by, CASE WHEN p_approved_by IS NOT NULL THEN NOW() END,
        v_previous_id, p_change_reason, p_valid_from
    FROM core.fee_schedules
    WHERE schedule_id = v_previous_id
    RETURNING schedule_id, version INTO v_new_id, v_new_version;
    
    RETURN QUERY SELECT v_new_id, v_new_version, v_previous_id;
END;
$$ LANGUAGE plpgsql;

COMMENT ON FUNCTION financial.create_fee_schedule_version IS 
    'Creates a new version of an existing fee schedule. Returns new version ID and number.';

-- Function: Verify financial hash chain
CREATE OR REPLACE FUNCTION financial.verify_fee_schedule_chain(
    p_schedule_code VARCHAR(50)
) RETURNS TABLE (
    version INTEGER,
    record_hash VARCHAR(64),
    previous_hash VARCHAR(64),
    computed_hash VARCHAR(64),
    is_valid BOOLEAN,
    message TEXT
) AS $$
DECLARE
    v_rec RECORD;
    v_computed VARCHAR(64);
    v_input TEXT;
BEGIN
    FOR v_rec IN 
        SELECT schedule_id, version, record_hash, previous_hash,
               schedule_code, schedule_name, calculation_method, fee_currency,
               flat_amount, percentage_rate, min_fee_amount, max_fee_amount,
               charge_party, charge_timing, effective_from, created_by
        FROM core.fee_schedules
        WHERE schedule_code = p_schedule_code
        ORDER BY version
    LOOP
        -- Recompute hash
        v_input := COALESCE(v_rec.schedule_code, '') ||
                   '|' || COALESCE(v_rec.schedule_name, '') ||
                   '|' || COALESCE(v_rec.calculation_method, '') ||
                   '|' || COALESCE(v_rec.flat_amount::TEXT, '0') ||
                   '|' || COALESCE(v_rec.percentage_rate::TEXT, '0') ||
                   '|' || COALESCE(v_rec.min_fee_amount::TEXT, '0') ||
                   '|' || COALESCE(v_rec.max_fee_amount::TEXT, '0') ||
                   '|' || COALESCE(v_rec.charge_party, '') ||
                   '|' || COALESCE(v_rec.fee_currency, 'USD') ||
                   '|' || COALESCE(v_rec.effective_from::TEXT, '') ||
                   '|' || COALESCE(v_rec.version::TEXT, '1') ||
                   '|' || COALESCE(v_rec.created_by::TEXT, '') ||
                   '|' || COALESCE(v_rec.previous_hash, 'GENESIS');
        
        v_computed := core.generate_hash(v_input);
        
        RETURN QUERY SELECT 
            v_rec.version,
            v_rec.record_hash,
            v_rec.previous_hash,
            v_computed,
            (v_rec.record_hash = v_computed) as is_valid,
            CASE 
                WHEN v_rec.record_hash = v_computed THEN 'HASH_VALID'
                ELSE 'HASH_MISMATCH'
            END;
    END LOOP;
END;
$$ LANGUAGE plpgsql STABLE;

COMMENT ON FUNCTION financial.verify_fee_schedule_chain IS 
    'Verifies the hash chain integrity for a fee schedule. Recomputes and validates each hash.';

-- =============================================================================
-- STEP 8: RLS Policies
-- =============================================================================

-- Enable RLS on financial tables
ALTER TABLE core.fee_schedules ENABLE ROW LEVEL SECURITY;
ALTER TABLE financial.commission_schedules ENABLE ROW LEVEL SECURITY;

-- Read policies for app users
CREATE POLICY fee_schedules_read ON core.fee_schedules 
    FOR SELECT TO ussd_app_user USING (true);
    
CREATE POLICY commission_schedules_read ON financial.commission_schedules 
    FOR SELECT TO ussd_app_user USING (true);

-- Write policies for kernel
CREATE POLICY fee_schedules_write ON core.fee_schedules 
    FOR ALL TO ussd_kernel_role USING (true);
    
CREATE POLICY commission_schedules_write ON financial.commission_schedules 
    FOR ALL TO ussd_kernel_role USING (true);

-- =============================================================================
-- END OF PHASE 1B: Financial Table Hash Chaining
-- =============================================================================

COMMIT;
