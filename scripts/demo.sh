#!/usr/bin/env bash
# End to end: messy account -> scan -> normalize other clouds -> evidence -> auto-fix -> rescan -> drift test.
# MAX_KEY_AGE_DAYS=0 makes the seeded keys count as old (Moto dates keys "now"); production uses 90.
set -euo pipefail
cd "$(dirname "$0")/.."
export MAX_KEY_AGE_DAYS=${MAX_KEY_AGE_DAYS:-0}
C="docker compose --profile jobs"
run() { $C run --rm "$@"; }
t() { date +%s%N; }

docker compose up -d --force-recreate moto >/dev/null && sleep 5
run seed
run --entrypoint python remediation -c "import boto3; boto3.client('s3').create_bucket(Bucket='posture-lake', CreateBucketConfiguration={'LocationConstraint': 'eu-west-1'})"
mkdir -p out
# The documented exception: the website bucket is public on purpose (served through CloudFront).
run --entrypoint python remediation -c "import boto3; boto3.client('s3').put_bucket_tagging(Bucket='acme-public-assets', Tagging={'TagSet': [{'Key': 'posture:exempt', 'Value': 'public website assets, CHG-1042'}]})"

run posture scan-aws --max-key-age-days "$MAX_KEY_AGE_DAYS" --out out/aws-before.jsonl --s3 posture-lake/ocsf
for s in asff:securityhub-asff defender:defender-assessments scubagear:scubagear-results maester:maester-results; do
  run posture normalize --source "${s%%:*}" --input "samples/${s#*:}.sample.json" --out "out/${s%%:*}.jsonl" --s3 posture-lake/ocsf
done
run posture evidence --findings out/aws-before.jsonl out/asff.jsonl out/defender.jsonl out/scubagear.jsonl out/maester.jsonl --out-dir out --label before >/dev/null

t0=$(t); run remediation python runner.py --once; t1=$(t)
run posture scan-aws --max-key-age-days "$MAX_KEY_AGE_DAYS" --out out/aws-after.jsonl --s3 posture-lake/ocsf
run posture evidence --findings out/aws-after.jsonl out/asff.jsonl out/defender.jsonl out/scubagear.jsonl out/maester.jsonl --out-dir out --label after >/dev/null
run posture verify out/evidence-after
echo "remediation run (container start included): $(( (t1 - t0) / 1000000 )) ms"

# Drift: someone re-opens SSH to the world while the scheduler runs every 30 s.
$C up -d remediation >/dev/null
run --entrypoint python remediation -c "
import boto3, time
ec2 = boto3.client('ec2')
sg = [g for g in ec2.describe_security_groups()['SecurityGroups'] if g['GroupName'] == 'bastion-ssh'][0]['GroupId']
ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[{'IpProtocol': 'tcp', 'FromPort': 22, 'ToPort': 22, 'IpRanges': [{'CidrIp': '0.0.0.0/0'}]}])
t0 = time.time()
while True:
    perms = ec2.describe_security_groups(GroupIds=[sg])['SecurityGroups'][0]['IpPermissions']
    if not any(r.get('CidrIp') == '0.0.0.0/0' for p in perms for r in p.get('IpRanges', [])):
        print(f'drift fixed after {time.time() - t0:.1f} s'); break
    time.sleep(1)
"
$C stop remediation >/dev/null
