-- FinGuard: Parameterized SQL Investigation & Anomaly Queries
-- These queries power the read-only LangGraph SQL tools and atomic case commits.
-- Parameters use $1, $2... (asyncpg style).

-- ============================================================================
-- 1. 24h Rolling Velocity vs. 30-Day Baseline (CTEs + Aggregations)
-- Tool: get_account_velocity(account_id: UUID, reference_time: TIMESTAMPTZ)
-- ============================================================================
WITH baseline_30d AS (
    SELECT
        account_id,
        COUNT(*)                                          AS tx_count_30d,
        COALESCE(SUM(amount_minor), 0)                    AS total_spend_30d,
        COALESCE(SUM(amount_minor) / 30.0, 0)             AS avg_daily_spend_30d,
        COALESCE(AVG(amount_minor), 0)                    AS avg_tx_amount_30d,
        COALESCE(STDDEV_POP(amount_minor), 0)             AS stddev_tx_amount_30d
    FROM transactions
    WHERE account_id = $1
      AND direction = 'DEBIT'
      AND status IN ('SETTLED', 'FLAGGED')
      AND created_at >= ($2::timestamptz - INTERVAL '30 days')
      AND created_at <  $2::timestamptz
    GROUP BY account_id
),
window_24h AS (
    SELECT
        account_id,
        COUNT(*)                        AS tx_count_24h,
        COALESCE(SUM(amount_minor), 0)  AS total_spend_24h,
        MAX(amount_minor)               AS max_tx_24h
    FROM transactions
    WHERE account_id = $1
      AND direction = 'DEBIT'
      AND created_at >= ($2::timestamptz - INTERVAL '24 hours')
      AND created_at <= $2::timestamptz
    GROUP BY account_id
)
SELECT
    a.account_id,
    a.currency,
    a.daily_limit_minor,
    COALESCE(w.tx_count_24h, 0)         AS tx_count_24h,
    COALESCE(w.total_spend_24h, 0)      AS total_spend_24h,
    COALESCE(w.max_tx_24h, 0)           AS max_tx_24h,
    COALESCE(b.tx_count_30d, 0)         AS tx_count_30d,
    ROUND(COALESCE(b.avg_daily_spend_30d, 0), 2) AS avg_daily_spend_30d,
    CASE
        WHEN COALESCE(b.avg_daily_spend_30d, 0) > 0
        THEN ROUND(COALESCE(w.total_spend_24h, 0) / b.avg_daily_spend_30d, 2)
        ELSE NULL
    END AS velocity_spike_ratio
FROM accounts a
LEFT JOIN window_24h w ON w.account_id = a.account_id
LEFT JOIN baseline_30d b ON b.account_id = a.account_id
WHERE a.account_id = $1;


-- ============================================================================
-- 2. Structuring / Smurfing Detection (Window Function with RANGE)
-- Detects multiple transactions just below a threshold (e.g. £9,000–£9,999)
-- clustering within a 48-hour sliding window.
-- Tool: detect_structuring(account_id: UUID, min_minor: BIGINT, max_minor: BIGINT)
-- ============================================================================
WITH near_threshold_tx AS (
    SELECT
        tx_id,
        account_id,
        amount_minor,
        created_at,
        COUNT(*) OVER (
            PARTITION BY account_id
            ORDER BY created_at
            RANGE BETWEEN INTERVAL '48 hours' PRECEDING AND CURRENT ROW
        ) AS cluster_tx_count_48h,
        SUM(amount_minor) OVER (
            PARTITION BY account_id
            ORDER BY created_at
            RANGE BETWEEN INTERVAL '48 hours' PRECEDING AND CURRENT ROW
        ) AS cluster_sum_48h
    FROM transactions
    WHERE account_id = $1
      AND amount_minor BETWEEN $2 AND $3 -- e.g. 850000 (£8,500) and 999900 (£9,999)
      AND created_at >= NOW() - INTERVAL '30 days'
)
SELECT
    tx_id,
    amount_minor,
    created_at,
    cluster_tx_count_48h,
    cluster_sum_48h
FROM near_threshold_tx
WHERE cluster_tx_count_48h >= 2
ORDER BY created_at DESC;


-- ============================================================================
-- 3. Cross-Border, High-Risk MCC & KYC Mismatch Check
-- Tool: get_risk_context(account_id: UUID, lookback_days: INT)
-- ============================================================================
SELECT
    t.tx_id,
    t.amount_minor,
    t.currency,
    t.ip_country,
    c.country_code AS customer_home_country,
    c.kyc_tier,
    m.name         AS merchant_name,
    m.mcc,
    m.country_code AS merchant_country,
    m.is_high_risk AS high_risk_merchant,
    t.status,
    t.created_at
FROM transactions t
JOIN accounts a   ON a.account_id = t.account_id
JOIN customers c  ON c.customer_id = a.customer_id
LEFT JOIN merchants m ON m.merchant_id = t.merchant_id
WHERE t.account_id = $1
  AND t.created_at >= NOW() - make_interval(days => $2)
  AND (
      m.is_high_risk = TRUE
      OR (t.ip_country IS NOT NULL AND t.ip_country <> c.country_code)
      OR t.status = 'FLAGGED'
  )
ORDER BY t.created_at DESC
LIMIT 50;


-- ============================================================================
-- 4. Counterparty Fan-In / Fan-Out Network (Mule Account Signal)
-- Tool: get_counterparty_summary(account_id: UUID, lookback_days: INT)
-- ============================================================================
SELECT
    direction,
    COUNT(DISTINCT counterparty_account_id) AS unique_counterparties,
    COUNT(*)                                AS total_p2p_tx,
    SUM(amount_minor)                       AS total_p2p_minor
FROM transactions
WHERE account_id = $1
  AND counterparty_account_id IS NOT NULL
  AND created_at >= NOW() - make_interval(days => $2)
GROUP BY direction;


-- ============================================================================
-- 5. Atomic Case Resolution + Immutable Audit Commit (ACID Transaction)
-- Executed after Human-in-the-Loop approval in LangGraph
-- ============================================================================
BEGIN;

WITH prev AS (
    SELECT case_id, decision, reviewed_by
    FROM compliance_cases
    WHERE case_id = $1
    FOR UPDATE
),
updated AS (
    UPDATE compliance_cases
    SET
        decision    = $2::case_decision, -- e.g. 'FREEZE_ACCOUNT'
        reviewed_by = $3,                -- e.g. 'officer:jane.doe'
        updated_at  = NOW()
    WHERE case_id = $1
    RETURNING case_id, decision, reviewed_by, updated_at
)
INSERT INTO audit_trail (case_id, actor, action, previous_state, new_state)
SELECT
    u.case_id,
    $3,
    'DECISION_COMMITTED',
    jsonb_build_object('decision', p.decision, 'reviewed_by', p.reviewed_by),
    jsonb_build_object('decision', u.decision, 'reviewed_by', u.reviewed_by)
FROM updated u
JOIN prev p ON p.case_id = u.case_id;

-- If decision is FREEZE_ACCOUNT, lock the account in the same atomic transaction
UPDATE accounts
SET status = 'FROZEN'
WHERE account_id = (
    SELECT ra.account_id
    FROM compliance_cases cc
    JOIN risk_alerts ra ON ra.alert_id = cc.alert_id
    WHERE cc.case_id = $1
)
AND $2::case_decision = 'FREEZE_ACCOUNT';

COMMIT;
