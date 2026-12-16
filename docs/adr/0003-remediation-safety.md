# 0003. Auto-remediation that is safe to leave on

Date: 2026-12-16. Status: accepted.

## Decision
- Auto-fix only changes that are reversible and low-risk: block public S3 access, default encryption, revoke world ingress on admin and database ports, deactivate (not delete) stale keys, quarantine users without MFA with AWS's deny-all-except-MFA-setup policy, password policy, EBS default encryption.
- Never auto-fix: moving permissions out of user policies, creating CloudTrail (the landing zone owns it).
- Exceptions are a tag (`posture:exempt=<reason, change id>`); the handler skips and logs, the finding stays failing so the exception remains visible.
- `DRY_RUN=true` reports what would change. Every action lands in the lake.
- Triggered by CloudTrail events through EventBridge within seconds, plus a 15-minute sweep.

## Consequences
- Quarantine instead of deleting a login: users can still enroll MFA.
