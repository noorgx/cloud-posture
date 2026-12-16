# 0001. One finding format (OCSF) in one lake

Date: 2026-12-16. Status: accepted.

## Context
AWS Security Hub speaks ASFF, Defender for Cloud its own assessment schema, ScubaGear and Maester their own JSON. Scores across clouds need one shape.

## Options
1. Keep each tool's console: no cross-cloud score, three places to look.
2. Buy a CSPM: fastest, but per-resource pricing and the mapping logic is a black box.
3. **Normalize to OCSF 1.3 Compliance Finding (class 2003)** in S3, partitioned by provider and date, queried with Athena.

## Decision
Option 3. The Rust normalizer keeps unknown controls (empty requirement list) instead of dropping them. Locally DuckDB runs the same SQL over the same files.

## Consequences
- Adding a source is one mapping function and mapping entries.
- Requirement mapping (CIS, ISO 27001:2022, SOC 2) lives in one reviewed file.
