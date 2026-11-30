# Anti-Money Laundering (AML) & Structuring Detection Policy
**Document ID:** POL-AML-2025  
**Jurisdiction:** UK (FCA / MLR 2017)  
**Effective Date:** 2025-01-01  

## Clause AML-1.1: Velocity Spike Thresholds
Accounts exhibiting a 24-hour outbound debit volume exceeding **3.0x** their trailing 30-day daily average (`velocity_spike_ratio > 3.0`) AND exceeding **£2,500** (`250000` minor units) must be flagged for automated triage.
- If `velocity_spike_ratio` is between `3.0` and `5.0` with no secondary risk factors, recommend **MONITOR**.
- If `velocity_spike_ratio >= 5.0` or combined with cross-border IP mismatch, recommend **FREEZE_ACCOUNT** pending customer verification.

## Clause AML-2.1: Structuring and Smurfing (48-Hour Window)
Structuring (smurfing) occurs when a customer executes multiple transactions intentionally sized just below the **£10,000** (`1000000` minor units) enhanced reporting threshold to evade regulatory scrutiny.
- **Trigger Condition:** Two or more debit transactions between **£8,500 and £9,999** (`850000`–`999900` minor units) within any **48-hour** rolling window (`cluster_tx_count_48h >= 2`).
- **Required Action:** Mandatory escalation to **ESCALATE_SAR** (Suspicious Activity Report) under Proceeds of Crime Act (POCA) Section 330, plus **FREEZE_ACCOUNT** if cumulative 48h sum exceeds £18,000.

## Clause AML-3.4: Mule Account Fan-In / Fan-Out Signals
Rapid receipt of funds from **5 or more distinct counterparties** (`unique_counterparties >= 5`) followed by immediate outbound dispersion within 72 hours is a primary indicator of money-mule activity.
- **Required Action:** Escalate to **FREEZE_ACCOUNT** and **ESCALATE_SAR** for Enhanced Due Diligence (EDD).
