"""Seed realistic FinTech customers, accounts, merchants, 30-day transactions, and alerts."""

import asyncio
import json
import uuid
from datetime import datetime, timedelta, timezone

import asyncpg

from app.config import settings


async def seed() -> None:
    conn = await asyncpg.connect(settings.database_url)
    try:
        async with conn.transaction():
            # Clear existing data in dependency order
            await conn.execute(
                "TRUNCATE audit_trail, compliance_cases, risk_alerts, transactions, merchants, accounts, customers RESTART IDENTITY CASCADE"
            )

            now = datetime.now(timezone.utc)

            # 1. Customers
            c1 = uuid.UUID("11111111-1111-1111-1111-111111111111")  # Structuring suspect
            c2 = uuid.UUID("22222222-2222-2222-2222-222222222222")  # ATO / Velocity + IP mismatch
            c3 = uuid.UUID("33333333-3333-3333-3333-333333333333")  # Tier-1 High-Risk MCC

            await conn.executemany(
                """
                INSERT INTO customers (customer_id, full_name, email, country_code, kyc_tier, risk_score)
                VALUES ($1, $2, $3, $4, $5, $6)
                """,
                [
                    (c1, "Marcus Vance", "marcus.vance@example.com", "GB", "TIER_2", 62.50),
                    (c2, "Elena Rostova", "elena.rostova@example.com", "GB", "TIER_2", 45.00),
                    (c3, "Liam O'Connor", "liam.oconnor@example.com", "GB", "TIER_1", 28.00),
                ],
            )

            # 2. Accounts
            a1 = uuid.UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1")
            a2 = uuid.UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa2")
            a3 = uuid.UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa3")

            await conn.executemany(
                """
                INSERT INTO accounts (account_id, customer_id, iban, currency, balance_minor, daily_limit_minor, status)
                VALUES ($1, $2, $3, $4, $5, $6, $7)
                """,
                [
                    (a1, c1, "GB29NWBK60161331926819", "GBP", 4500000, 2500000, "ACTIVE"),
                    (a2, c2, "GB82WEST12345698765432", "GBP", 1800000, 1500000, "ACTIVE"),
                    (a3, c3, "GB15BARC20035344556677", "GBP", 600000, 500000, "ACTIVE"),
                ],
            )

            # 3. Merchants
            m_grocery = uuid.UUID("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb1")
            m_crypto = uuid.UUID("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb2")
            m_gambling = uuid.UUID("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb3")

            await conn.executemany(
                """
                INSERT INTO merchants (merchant_id, name, mcc, country_code, is_high_risk)
                VALUES ($1, $2, $3, $4, $5)
                """,
                [
                    (m_grocery, "Waitrose UK", "5411", "GB", False),
                    (m_crypto, "BitVault Exchange", "6051", "MT", True),
                    (m_gambling, "ApexBet Online", "7995", "GI", True),
                ],
            )

            # 4. Baseline 30-day transactions (~£150/day per account)
            tx_rows = []
            for acct in (a1, a2, a3):
                for day in range(2, 29):
                    tx_rows.append(
                        (
                            uuid.uuid4(),
                            acct,
                            None,
                            m_grocery,
                            15000,  # £150.00
                            "GBP",
                            "DEBIT",
                            "SETTLED",
                            "GB",
                            json.dumps({"channel": "card_present"}),
                            now - timedelta(days=day),
                        )
                    )

            # Scenario 1: Structuring (two £9,500 transfers within 18 hours)
            tx_s1_a = uuid.UUID("cccccccc-cccc-cccc-cccc-ccccccccccc1")
            tx_s1_b = uuid.UUID("cccccccc-cccc-cccc-cccc-ccccccccccc2")
            tx_rows.extend(
                [
                    (
                        tx_s1_a, a1, None, m_crypto, 950000, "GBP", "DEBIT", "SETTLED", "GB",
                        json.dumps({"channel": "faster_payments"}), now - timedelta(hours=18),
                    ),
                    (
                        tx_s1_b, a1, None, m_crypto, 945000, "GBP", "DEBIT", "FLAGGED", "GB",
                        json.dumps({"channel": "faster_payments"}), now - timedelta(hours=2),
                    ),
                ]
            )

            # Scenario 2: Velocity Spike + Cross-Border IP Mismatch (ATO signal)
            tx_s2 = uuid.UUID("dddddddd-dddd-dddd-dddd-ddddddddddd1")
            tx_rows.append(
                (
                    tx_s2, a2, None, m_crypto, 420000, "GBP", "DEBIT", "FLAGGED", "NG",
                    json.dumps({"channel": "web_transfer", "new_device": True}), now - timedelta(hours=1),
                )
            )

            # Scenario 3: Tier-1 KYC High-Risk Gambling MCC > £2,000
            tx_s3 = uuid.UUID("eeeeeeee-eeee-eeee-eeee-eeeeeeeeeee1")
            tx_rows.append(
                (
                    tx_s3, a3, None, m_gambling, 240000, "GBP", "DEBIT", "FLAGGED", "GB",
                    json.dumps({"channel": "card_not_present"}), now - timedelta(minutes=30),
                )
            )

            await conn.executemany(
                """
                INSERT INTO transactions (
                    tx_id, account_id, counterparty_account_id, merchant_id,
                    amount_minor, currency, direction, status, ip_country, metadata, created_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::jsonb, $11)
                """,
                tx_rows,
            )

            # 5. Risk Alerts + Compliance Cases
            alert_1 = uuid.UUID("99999999-9999-9999-9999-999999999991")
            alert_2 = uuid.UUID("99999999-9999-9999-9999-999999999992")
            alert_3 = uuid.UUID("99999999-9999-9999-9999-999999999993")

            await conn.executemany(
                """
                INSERT INTO risk_alerts (alert_id, tx_id, account_id, rule_code, severity, trigger_metrics)
                VALUES ($1, $2, $3, $4, $5, $6::jsonb)
                """,
                [
                    (alert_1, tx_s1_b, a1, "STRUCTURING_48H", "CRITICAL", json.dumps({"amount_minor": 945000})),
                    (alert_2, tx_s2, a2, "VELOCITY_AND_IP_MISMATCH", "HIGH", json.dumps({"ip_country": "NG"})),
                    (alert_3, tx_s3, a3, "TIER1_HIGH_RISK_MCC", "HIGH", json.dumps({"mcc": "7995"})),
                ],
            )

            await conn.executemany(
                """
                INSERT INTO compliance_cases (case_id, alert_id, langgraph_thread_id, decision)
                VALUES ($1, $2, $3, 'OPEN')
                """,
                [
                    (uuid.UUID("77777777-7777-7777-7777-777777777771"), alert_1, "thread-alert-1"),
                    (uuid.UUID("77777777-7777-7777-7777-777777777772"), alert_2, "thread-alert-2"),
                    (uuid.UUID("77777777-7777-7777-7777-777777777773"), alert_3, "thread-alert-3"),
                ],
            )
            print("Seeded 3 customers, 3 accounts, 3 merchants, 85 transactions, and 3 compliance cases.")
    finally:
        await conn.close()


if __name__ == "__main__":
    asyncio.run(seed())
