"""Initial FinGuard PostgreSQL ledger, alerting, and compliance schema.

Revision ID: 0001_initial
Revises:
Create Date: 2026-11-30
"""

from __future__ import annotations

from pathlib import Path
from typing import Sequence, Union

from alembic import op

revision: str = "0001_initial"
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

SCHEMA_PATH = Path(__file__).resolve().parents[2] / "db" / "schema.sql"


def upgrade() -> None:
    op.execute(SCHEMA_PATH.read_text(encoding="utf-8"))


def downgrade() -> None:
    op.execute(
        """
        DROP TABLE IF EXISTS audit_trail CASCADE;
        DROP TABLE IF EXISTS compliance_cases CASCADE;
        DROP TABLE IF EXISTS risk_alerts CASCADE;
        DROP TABLE IF EXISTS transactions CASCADE;
        DROP TABLE IF EXISTS merchants CASCADE;
        DROP TABLE IF EXISTS accounts CASCADE;
        DROP TABLE IF EXISTS customers CASCADE;
        DROP TYPE IF EXISTS case_decision;
        DROP TYPE IF EXISTS alert_severity;
        DROP TYPE IF EXISTS tx_status;
        DROP TYPE IF EXISTS tx_direction;
        DROP TYPE IF EXISTS account_status;
        DROP TYPE IF EXISTS kyc_tier;
        """
    )
