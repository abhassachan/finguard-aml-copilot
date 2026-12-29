"""Parameterized PostgreSQL repository for FinGuard investigation tools and ACID commits."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

import asyncpg

from app.config import settings

FINAL_DECISIONS = {"DISMISSED", "MONITOR", "FREEZE_ACCOUNT", "ESCALATE_SAR"}


class CaseAlreadyDecidedError(ValueError):
    """Raised when attempting to modify or commit an already-decided case."""


class PostgresRepository:
    def __init__(self, dsn: str | None = None) -> None:
        self._dsn = dsn or settings.database_url
        self._pool: asyncpg.Pool | None = None

    async def connect(self) -> None:
        if self._pool is None:
            self._pool = await asyncpg.create_pool(self._dsn, min_size=1, max_size=10)

    async def close(self) -> None:
        if self._pool is not None:
            await self._pool.close()
            self._pool = None

    @property
    def pool(self) -> asyncpg.Pool:
        if self._pool is None:
            raise RuntimeError("PostgresRepository is not connected. Call connect() first.")
        return self._pool

    async def list_cases(self) -> list[dict[str, Any]]:
        query = """
        SELECT
            cc.case_id::text,
            cc.alert_id::text,
            cc.langgraph_thread_id,
            cc.decision::text,
            cc.agent_confidence::float,
            cc.cited_policy_ids,
            cc.reviewed_by,
            ra.rule_code,
            ra.severity::text,
            ra.account_id::text
        FROM compliance_cases cc
        JOIN risk_alerts ra ON ra.alert_id = cc.alert_id
        ORDER BY cc.updated_at DESC;
        """
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(query)
        return [dict(r) for r in rows]

    async def get_alert_context(self, alert_id: UUID) -> dict[str, Any] | None:
        query = """
        SELECT
            ra.alert_id::text,
            ra.tx_id::text,
            ra.account_id::text,
            ra.rule_code,
            ra.severity::text,
            ra.trigger_metrics,
            ra.created_at AS alert_created_at,
            t.amount_minor,
            t.currency,
            t.ip_country,
            t.status::text AS tx_status,
            a.status::text AS account_status,
            a.daily_limit_minor,
            c.customer_id::text,
            c.full_name,
            c.country_code AS customer_country,
            c.kyc_tier::text,
            c.risk_score::float,
            cc.case_id::text,
            cc.langgraph_thread_id,
            cc.decision::text AS case_decision
        FROM risk_alerts ra
        JOIN transactions t ON t.tx_id = ra.tx_id
        JOIN accounts a ON a.account_id = ra.account_id
        JOIN customers c ON c.customer_id = a.customer_id
        JOIN compliance_cases cc ON cc.alert_id = ra.alert_id
        WHERE ra.alert_id = $1;
        """
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(query, alert_id)
        if not row:
            return None
        data = dict(row)
        data["alert_created_at"] = data["alert_created_at"].isoformat()
        return data

    async def get_account_velocity(
        self, account_id: UUID, reference_time: datetime | None = None
    ) -> dict[str, Any]:
        ref = reference_time or datetime.now(timezone.utc)
        query = """
        WITH baseline_30d AS (
            SELECT
                account_id,
                COUNT(*) AS tx_count_30d,
                COALESCE(SUM(amount_minor), 0) AS total_spend_30d,
                COALESCE(SUM(amount_minor) / 30.0, 0) AS avg_daily_spend_30d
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
                COUNT(*) AS tx_count_24h,
                COALESCE(SUM(amount_minor), 0) AS total_spend_24h,
                MAX(amount_minor) AS max_tx_24h
            FROM transactions
            WHERE account_id = $1
              AND direction = 'DEBIT'
              AND created_at >= ($2::timestamptz - INTERVAL '24 hours')
              AND created_at <= $2::timestamptz
            GROUP BY account_id
        )
        SELECT
            a.account_id::text,
            a.currency,
            a.daily_limit_minor,
            COALESCE(w.tx_count_24h, 0) AS tx_count_24h,
            COALESCE(w.total_spend_24h, 0) AS total_spend_24h,
            COALESCE(w.max_tx_24h, 0) AS max_tx_24h,
            COALESCE(b.tx_count_30d, 0) AS tx_count_30d,
            ROUND(COALESCE(b.avg_daily_spend_30d, 0), 2)::float AS avg_daily_spend_30d,
            CASE
                WHEN COALESCE(b.avg_daily_spend_30d, 0) > 0
                THEN ROUND(COALESCE(w.total_spend_24h, 0) / b.avg_daily_spend_30d, 2)::float
                ELSE NULL
            END AS velocity_spike_ratio
        FROM accounts a
        LEFT JOIN window_24h w ON w.account_id = a.account_id
        LEFT JOIN baseline_30d b ON b.account_id = a.account_id
        WHERE a.account_id = $1;
        """
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(query, account_id, ref)
        return dict(row) if row else {}

    async def detect_structuring(
        self, account_id: UUID, min_minor: int = 850000, max_minor: int = 999900
    ) -> list[dict[str, Any]]:
        query = """
        WITH near_threshold_tx AS (
            SELECT
                tx_id::text,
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
              AND amount_minor BETWEEN $2 AND $3
              AND created_at >= NOW() - INTERVAL '30 days'
        )
        SELECT tx_id, amount_minor, created_at, cluster_tx_count_48h, cluster_sum_48h
        FROM near_threshold_tx
        WHERE cluster_tx_count_48h >= 2
        ORDER BY created_at DESC;
        """
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(query, account_id, min_minor, max_minor)
        results = []
        for r in rows:
            item = dict(r)
            item["created_at"] = item["created_at"].isoformat()
            results.append(item)
        return results

    async def get_risk_context(
        self, account_id: UUID, lookback_days: int = 14
    ) -> list[dict[str, Any]]:
        query = """
        SELECT
            t.tx_id::text,
            t.amount_minor,
            t.currency,
            t.ip_country,
            c.country_code AS customer_home_country,
            c.kyc_tier::text,
            m.name AS merchant_name,
            m.mcc,
            m.country_code AS merchant_country,
            m.is_high_risk AS high_risk_merchant,
            t.status::text,
            t.created_at
        FROM transactions t
        JOIN accounts a ON a.account_id = t.account_id
        JOIN customers c ON c.customer_id = a.customer_id
        LEFT JOIN merchants m ON m.merchant_id = t.merchant_id
        WHERE t.account_id = $1
          AND t.created_at >= NOW() - make_interval(days => $2)
          AND (
              m.is_high_risk = TRUE
              OR (t.ip_country IS NOT NULL AND t.ip_country <> c.country_code)
              OR t.status = 'FLAGGED'
          )
        ORDER BY t.created_at DESC
        LIMIT 25;
        """
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(query, account_id, lookback_days)
        results = []
        for r in rows:
            item = dict(r)
            item["created_at"] = item["created_at"].isoformat()
            results.append(item)
        return results

    async def get_counterparty_summary(
        self, account_id: UUID, lookback_days: int = 7
    ) -> list[dict[str, Any]]:
        query = """
        SELECT
            direction::text,
            COUNT(DISTINCT counterparty_account_id) AS unique_counterparties,
            COUNT(*) AS total_p2p_tx,
            COALESCE(SUM(amount_minor), 0) AS total_p2p_minor
        FROM transactions
        WHERE account_id = $1
          AND counterparty_account_id IS NOT NULL
          AND created_at >= NOW() - make_interval(days => $2)
        GROUP BY direction;
        """
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(query, account_id, lookback_days)
        return [dict(r) for r in rows]

    async def save_agent_proposal(
        self,
        case_id: UUID,
        summary: str,
        confidence: float,
        cited_policy_ids: list[str],
    ) -> None:
        async with self.pool.acquire() as conn:
            async with conn.transaction():
                prev = await conn.fetchrow(
                    "SELECT decision::text FROM compliance_cases WHERE case_id = $1 FOR UPDATE;",
                    case_id,
                )
                if not prev:
                    raise ValueError(f"Case {case_id} not found")
                if prev["decision"] in FINAL_DECISIONS:
                    raise CaseAlreadyDecidedError(
                        f"Case {case_id} has already been decided ({prev['decision']})"
                    )

                await conn.execute(
                    """
                    UPDATE compliance_cases
                    SET
                        agent_summary = $2,
                        agent_confidence = $3,
                        cited_policy_ids = $4,
                        decision = 'PENDING_HUMAN_REVIEW',
                        updated_at = NOW()
                    WHERE case_id = $1;
                    """,
                    case_id,
                    summary,
                    confidence,
                    cited_policy_ids,
                )
                await conn.execute(
                    """
                    INSERT INTO audit_trail (case_id, actor, action, new_state)
                    VALUES ($1, 'agent:finguard-v1', 'VERDICT_PROPOSED', $2::jsonb);
                    """,
                    case_id,
                    json.dumps(
                        {
                            "confidence": confidence,
                            "cited_policy_ids": cited_policy_ids,
                            "decision": "PENDING_HUMAN_REVIEW",
                        }
                    ),
                )

    async def commit_case_decision(
        self, case_id: UUID, decision: str, reviewed_by: str
    ) -> dict[str, Any]:
        """Atomically commits compliance decision, writes audit_trail, and freezes account if needed."""
        async with self.pool.acquire() as conn:
            async with conn.transaction():
                prev = await conn.fetchrow(
                    "SELECT case_id, decision::text, reviewed_by FROM compliance_cases WHERE case_id = $1 FOR UPDATE;",
                    case_id,
                )
                if not prev:
                    raise ValueError(f"Case {case_id} not found")
                if prev["decision"] in FINAL_DECISIONS:
                    raise CaseAlreadyDecidedError(
                        f"Case {case_id} has already been decided ({prev['decision']})"
                    )

                updated = await conn.fetchrow(
                    """
                    UPDATE compliance_cases
                    SET decision = $2::case_decision, reviewed_by = $3, updated_at = NOW()
                    WHERE case_id = $1
                    RETURNING case_id::text, decision::text, reviewed_by, updated_at;
                    """,
                    case_id,
                    decision,
                    reviewed_by,
                )

                await conn.execute(
                    """
                    INSERT INTO audit_trail (case_id, actor, action, previous_state, new_state)
                    VALUES ($1, $2, 'DECISION_COMMITTED', $3::jsonb, $4::jsonb);
                    """,
                    case_id,
                    reviewed_by,
                    json.dumps({"decision": prev["decision"], "reviewed_by": prev["reviewed_by"]}),
                    json.dumps({"decision": decision, "reviewed_by": reviewed_by}),
                )

                if decision == "FREEZE_ACCOUNT":
                    await conn.execute(
                        """
                        UPDATE accounts
                        SET status = 'FROZEN'
                        WHERE account_id = (
                            SELECT ra.account_id
                            FROM compliance_cases cc
                            JOIN risk_alerts ra ON ra.alert_id = cc.alert_id
                            WHERE cc.case_id = $1
                        );
                        """,
                        case_id,
                    )

        result = dict(updated)
        result["updated_at"] = result["updated_at"].isoformat()
        return result
