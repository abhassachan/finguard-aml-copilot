# Merchant Category Code (MCC) & KYC Tier Alignment Policy
**Document ID:** POL-MCC-2025  
**Jurisdiction:** UK (FCA)  
**Effective Date:** 2025-01-01  

## Clause MCC-1.0: High-Risk Merchant Categories
High-risk MCCs include Gambling/Betting (`MCC 7995`), Quasi-Cash/Crypto Exchanges (`MCC 6051`), and Money Orders/Wire Transfers (`MCC 4829`).

## Clause MCC-2.2: KYC Tier Restrictions for High-Risk MCCs
- **TIER_1** customers (basic identity verification) are **prohibited** from cumulative high-risk MCC spend exceeding **£500** (`50000` minor units) in any 7-day period. Violations require **MONITOR** on first breach and **FREEZE_ACCOUNT** if single transaction exceeds £2,000.
- **TIER_2** customers may transact up to **£5,000** (`500000` minor units) per 7 days on high-risk MCCs.
- **TIER_3** (Enhanced Due Diligence completed) customers are permitted up to their account `daily_limit_minor`.

## Clause MCC-3.1: Regulatory Citation Mandate
All automated compliance recommendations involving merchant risk MUST cite the exact MCC code, customer `kyc_tier`, and observed 7-day cumulative spend before a compliance officer can commit a decision.
