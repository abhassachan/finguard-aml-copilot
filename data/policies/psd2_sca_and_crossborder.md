# PSD2 Strong Customer Authentication & Cross-Border Risk Policy
**Document ID:** POL-PSD2-2025  
**Jurisdiction:** UK / EEA  
**Effective Date:** 2025-01-01  

## Clause PSD2-ART-97: Cross-Border IP & Geo-Velocity Mismatch
Under PSD2 RTS on Strong Customer Authentication (SCA), transactions originating from an IP country (`ip_country`) different from the customer's registered `country_code` require heightened scrutiny.
- Single low-value transactions (`< £500`) from an EEA/UK travel corridor with valid SCA may be **DISMISSED** if no velocity anomaly exists.
- High-value transactions (`>= £2,000` / `200000` minor units) with an IP mismatch to a non-EEA/high-risk jurisdiction AND an elevated 24h velocity (`velocity_spike_ratio >= 2.5`) must be treated as potential Account Takeover (ATO) and set to **FREEZE_ACCOUNT**.

## Clause PSD2-EX-12: Corporate & Tier-3 Travel Exemption
Customers holding **TIER_3** KYC verification with pre-registered travel corridors may execute cross-border transactions up to their `daily_limit_minor` without automatic freeze, provided `velocity_spike_ratio < 4.0`. Recommend **MONITOR** instead of immediate freeze.
