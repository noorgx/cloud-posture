# 0004. Guardrails so fixed issues stay fixed

Date: 2026-12-16. Status: accepted.

## Decision
- AWS: an SCP denies turning off S3 account-level Block Public Access (except a platform role), stopping CloudTrail, GuardDuty, Config or Security Hub, using root, leaving the organization, and disabling EBS default encryption. An organization trail and a CIS conformance pack detect the rest.
- Azure: custom policies deny public blob access and NSG rules opening 22/3389 to the internet, assigned at the landing-zone management group. A Logic App with a managed identity closes public storage when Defender reports it.

## Consequences
- SCPs cannot see security group CIDRs; open ports are caught by detection plus auto-fix, not prevention.
