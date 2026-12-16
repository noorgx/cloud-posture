# 0002. Own scanner for AWS checks we remediate; ingest the vendors' tools for the rest

Date: 2026-12-16. Status: accepted.

## Context
Prowler, Security Hub and Defender already cover hundreds of checks. Remediation must act on exactly the same facts the score uses.

## Decision
A small Rust scanner covers the 10 checks we auto-fix or report on (CIS AWS 3.0: 1.8, 1.10, 1.14, 1.15, 2.1.1, 2.1.4, 2.2.1, 3.1, 5.2, 5.3) and emits a finding per resource, pass or fail. Security Hub, Defender, ScubaGear and Maester outputs are ingested through the normalizer for breadth.

## Consequences
- The scanner and the remediation handlers read the same APIs, so a fix is visible on the next scan.
- Breadth comes from the vendor tools; no need to re-implement them.
