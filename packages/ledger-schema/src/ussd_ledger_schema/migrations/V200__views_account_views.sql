-- =============================================================================
-- Migration: V201__views_account_views
-- Description: views: account_views
-- Dependencies: V200
-- Generated: 2026-04-02 16:56:49 UTC
-- FIXED: 2026-04-05 - Updated column names to match actual table schema
-- =============================================================================

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET check_function_bodies = false;

BEGIN;

-- ============================================================================
-- Account Views
-- FIXED: Using actual column names from account_registry table
-- ============================================================================

-- View: Current accounts only
CREATE OR REPLACE VIEW core.v_current_accounts AS
SELECT 
    account_id,
    primary_identifier AS account_number,
    account_type,
    display_name AS account_name,
    status,
    created_at,
    primary_application_id AS application_id,
    valid_from,
    valid_to
FROM core.account_registry
WHERE valid_to IS NULL;

COMMENT ON VIEW core.v_current_accounts IS 'Shows only current version of each account (valid_to IS NULL)';

-- View: Account hierarchy
CREATE OR REPLACE VIEW core.v_account_hierarchy AS
SELECT 
    ar.account_id,
    ar.primary_identifier AS account_number,
    ar.display_name AS account_name,
    ar.account_path AS path,
    nlevel(ar.account_path) AS depth,
    ar.status,
    ar.parent_account_id,
    par.display_name AS parent_account_name
FROM core.account_registry ar
LEFT JOIN core.account_registry par ON ar.parent_account_id = par.account_id
WHERE ar.valid_to IS NULL
ORDER BY ar.account_path;

COMMENT ON VIEW core.v_account_hierarchy IS 'Hierarchical view of accounts with depth';

-- View: Account summary with children
CREATE OR REPLACE VIEW core.v_account_summary AS
WITH RECURSIVE account_tree AS (
    SELECT 
        account_id,
        primary_identifier AS account_number,
        display_name AS account_name,
        account_path,
        account_id AS root_id
    FROM core.account_registry
    WHERE valid_to IS NULL
    UNION ALL
    SELECT 
        ar.account_id,
        ar.primary_identifier AS account_number,
        ar.display_name AS account_name,
        ar.account_path,
        at.root_id
    FROM core.account_registry ar
    JOIN account_tree at ON ar.account_path <@ at.account_path AND ar.account_id != at.account_id
    WHERE ar.valid_to IS NULL
)
SELECT 
    root_id AS account_id,
    (SELECT primary_identifier FROM core.account_registry WHERE account_id = root_id) AS account_number,
    (SELECT display_name FROM core.account_registry WHERE account_id = root_id) AS account_name,
    COUNT(*) AS total_sub_accounts
FROM account_tree
GROUP BY root_id;

COMMENT ON VIEW core.v_account_summary IS 'Account summary with sub-account counts';

COMMIT;
