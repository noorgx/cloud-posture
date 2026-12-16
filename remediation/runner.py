"""Local stand-in for EventBridge Scheduler: runs every handler on an interval against Moto and
writes each run's actions to the lake (s3://posture-lake/remediation/dt=YYYY-MM-DD/run-<ts>.jsonl).
On AWS the same handlers run as one Lambda behind EventBridge rules (see guardrails/aws)."""

import json
import os
import sys
import time
from datetime import UTC, datetime

import boto3

import handlers

INTERVAL = int(os.environ.get("INTERVAL_SECONDS", "30"))
LAKE = os.environ.get("LAKE_BUCKET", "posture-lake")


def run_once():
    t0 = time.perf_counter()
    result = handlers.lambda_handler({}, None)
    actions = result["actions"]
    if actions:
        now = datetime.now(UTC)
        key = f"remediation/dt={now.date()}/run-{int(now.timestamp())}.jsonl"
        boto3.client("s3", region_name=handlers.REGION).put_object(
            Bucket=LAKE, Key=key, Body="".join(json.dumps(a) + "\n" for a in actions).encode())
    print(json.dumps({"actions": len(actions), "seconds": round(time.perf_counter() - t0, 2),
                      "by_result": {r: sum(a["result"] == r for a in actions) for r in {a["result"] for a in actions}}}), flush=True)
    return actions


if __name__ == "__main__":
    if "--once" in sys.argv:
        run_once()
    else:
        while True:
            run_once()
            time.sleep(INTERVAL)
