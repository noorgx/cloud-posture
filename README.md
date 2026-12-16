# Multi-cloud security posture and auto-remediation

Showcase project, a small Vanta for AWS, Azure and Microsoft 365. **AWS runs live** against Moto, an open source AWS emulator: scan, auto-fix, rescan and a drift test, all real API calls. **Azure and Microsoft 365** results come from sample outputs of Defender for Cloud, ScubaGear and Maester, in their published formats and marked as samples. Live tenants need accounts.

![Posture](docs/screenshots/01-posture.png)

- **Findings in one format**: OCSF 1.3 Compliance Finding (class 2003), written to an S3 lake partitioned by cloud and date and queried with Athena (DuckDB locally)
- **Rust CLI `posture`**:
  - `scan-aws`: 10 CIS AWS 3.0 checks, one finding per resource, pass or fail
  - `normalize`: Security Hub ASFF, Defender for Cloud, ScubaGear, Maester
  - `evidence`: an evidence pack with a SHA-256 manifest
  - `verify`: re-hashes a pack to prove nothing changed
- **Scores** for CIS, ISO 27001:2022 and SOC 2. A requirement passes only if every finding mapped to it passes, across all sources.
- **Auto-remediation**: Lambda handlers fix public S3 buckets, open admin and database ports, stale keys, missing encryption and the password policy. Users without MFA are quarantined, documented exceptions are honored, and dry run is supported.
- **Guardrails** keep fixes in place: AWS SCPs, an organization trail, a CIS conformance pack, EventBridge triggers; Azure Policy deny rules; a Logic App for Defender alerts. All in Terraform.

## Results (AWS lab account, live)

| | Before | After auto-remediation |
|---|---|---|
| Findings (10 checks, every resource) | 39 | 39 |
| Failing | **19** | **5** |
| CIS AWS requirements passing | **0 of 10** | **6 of 10** |
| ISO 27001:2022 / SOC 2 requirements passing | 0% / 0% | 30% / 33% |

- **Remediation run**: 17 actions in 0.46 s (1.5 s with container start): 14 fixed, 2 users quarantined, 1 skipped as a documented exception.
- **Drift**: SSH reopened to the world was closed again after **30.2 s**, with a 30 s schedule locally. On AWS the CloudTrail event triggers the Lambda within seconds, and a 15-minute sweep catches misses.
- **Evidence**: the "after" pack re-verifies (findings and summary hashes match), and an edited file is detected (unit test).
- **The 5 still failing are on purpose**:
  - the website bucket is public by documented exception (CHG-1042)
  - 2 users are quarantined until they enroll MFA
  - one admin policy sits directly on a user, and moving permissions needs a human
  - CloudTrail is created by the landing zone, not by a fix
- **Tests**: 6 Rust tests (policy parsing, ASFF and Maester mapping, unknown controls kept, requirement roll-up, pack verify and tamper), clippy clean. Terraform validates for both clouds.

Across all sources the dashboard shows CIS 38% (9 of 24 requirements), ISO 17%, SOC 2 20%. That includes the Security Hub sample account and the Azure and M365 samples, which keep their own open issues.

## What testing found

- **The first fix created a new finding**: quarantining users without MFA with an inline policy broke CIS 1.15 (no policies on users). Quarantine now goes through a `posture-quarantine-no-mfa` group.
- **"Latest run" picked one file per cloud**, so Security Hub findings hid behind the AWS scan and Maester behind ScubaGear. "Latest" is now per cloud and source.
- **A requirement reported by two sources counted twice**; the score is now one verdict per requirement and cloud.
- **LocalStack now exits without an auth token** (license activation); the lab uses Moto (ADR 0005).
- **Moto dates access keys "now"**, so the demo runs the key-age check with a 0-day limit; production uses 90 days.

## Screens

| | |
|---|---|
| ![Remediation log](docs/screenshots/02-remediation-log.png) | ![Report](docs/screenshots/03-compliance-report.png) |

Sample compliance report: [docs/sample-compliance-report.html](docs/sample-compliance-report.html).

## Architecture

![Containers](docs/diagrams/2-containers.png)

| | |
|---|---|
| ![Context](docs/diagrams/1-context.png) | ![Deployment](docs/diagrams/3-deployment.png) |
| ![Data flow](docs/diagrams/4-data-flow.png) | ![Sequence](docs/diagrams/5-sequence.png) |
| ![Use cases](docs/diagrams/6-use-cases.png) | ![Modules](docs/diagrams/7-modules.png) |
| ![Data model](docs/diagrams/8-data-model.png) | ![State machines](docs/diagrams/9-state-machines.png) |

Decisions in `docs/adr/`: OCSF lake, own scanner plus vendor tools, remediation safety, guardrails, local emulation.

## Run it

Needs Docker.

```bash
docker compose --profile jobs build
bash scripts/demo.sh                     # seed messy account, scan, normalize, evidence, fix, rescan, drift
docker compose --profile ui up -d dashboard   # http://localhost:8502
python scripts/report.py out/evidence-after docs/sample-compliance-report.html
```

Against real AWS: the same `posture scan-aws` with normal AWS credentials and no `AWS_ENDPOINT_URL`; the handlers deploy with `guardrails/aws`.

## Cost (one AWS organization, Azure management group, list prices)

| Item | Per month |
|---|---|
| Security Hub + Config (CIS pack, about 300 resources, 10 accounts) | about USD 120 |
| GuardDuty (10 accounts, moderate traffic) | about USD 150 |
| Lambda, EventBridge, S3 lake, Athena queries | about USD 15 |
| Fargate scheduled scans and normalizer (hourly) | about USD 10 |
| Defender for Cloud (Servers P1, 20 VMs) | about USD 100 |
| Logic Apps (consumption) | under USD 5 |
| **Total** | **about USD 400** |

## Limits

- Not run against real AWS, Azure or Microsoft 365: needs accounts (todos). Azure and M365 inputs are samples in the tools' formats.
- The scanner covers 10 checks; breadth comes from Security Hub, Defender, ScubaGear and Maester through the normalizer.
- SCPs cannot see security group CIDRs; open ports are caught by detection plus auto-fix.
- CI is committed but has not run (GitHub Actions billing).
