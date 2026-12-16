# 0005. Local runs on Moto, not LocalStack; samples for Azure and Microsoft 365

Date: 2026-12-16. Status: accepted.

## Context
The showcase must run without cloud accounts. LocalStack now exits without an auth token (license activation). Azure and Microsoft 365 have no usable emulators.

## Decision
- AWS: Moto (Apache 2.0) in server mode. The remediation handlers are the Lambda code; locally a scheduler container calls them every 30 s instead of EventBridge.
- Azure and M365: sample outputs in the published formats of Defender for Cloud (Resource Graph), ScubaGear and Maester, clearly marked as samples, run through the real normalizer.
- Moto dates access keys "now", so the demo sets the key-age limit to 0 days; production uses 90.

## Consequences
- The AWS loop (detect, fix, rescan, drift) is real code against a real API surface; live Azure and M365 need accounts.
