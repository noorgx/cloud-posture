"""Auto-remediation handlers. Each is an AWS Lambda handler (event, context) and runs unchanged
against Moto locally. Resources tagged posture:exempt=<reason> are skipped and logged, never fixed.

Not auto-fixed on purpose: policies attached to users (moving permissions needs a human) and a
missing CloudTrail (the landing zone creates the organization trail)."""

import json
import os
from datetime import UTC, datetime, timedelta

import boto3
from botocore.exceptions import ClientError

REGION = os.environ.get("AWS_REGION", "eu-west-1")
ADMIN_PORTS = {22, 3389}
DB_PORTS = {1433, 3306, 5432, 6379, 27017}
MAX_KEY_AGE_DAYS = int(os.environ.get("MAX_KEY_AGE_DAYS", "90"))
DRY_RUN = os.environ.get("DRY_RUN", "false") == "true"

# AWS's documented policy for users who must enroll MFA: everything denied except managing their own MFA.
DENY_WITHOUT_MFA = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "DenyAllExceptListedIfNoMFA", "Effect": "Deny",
        "NotAction": ["iam:CreateVirtualMFADevice", "iam:EnableMFADevice", "iam:GetUser", "iam:ListMFADevices",
                      "iam:ListVirtualMFADevices", "iam:ResyncMFADevice", "sts:GetSessionToken", "iam:ChangePassword"],
        "Resource": "*", "Condition": {"BoolIfExists": {"aws:MultiFactorAuthPresent": "false"}},
    }],
}


QUARANTINE_GROUP = "posture-quarantine-no-mfa"


def ensure_quarantine_group(iam):
    try:
        iam.get_group(GroupName=QUARANTINE_GROUP)
    except ClientError:
        iam.create_group(GroupName=QUARANTINE_GROUP)
        iam.put_group_policy(GroupName=QUARANTINE_GROUP, PolicyName="deny-without-mfa", PolicyDocument=json.dumps(DENY_WITHOUT_MFA))


def client(name):
    return boto3.client(name, region_name=REGION)


def action(control, resource, result, detail=""):
    return {"time": datetime.now(UTC).isoformat(), "control": control, "resource": resource,
            "result": result, "detail": detail, "dry_run": DRY_RUN}


def exempt_reason(tags):
    for t in tags or []:
        if t.get("Key") == "posture:exempt":
            return t.get("Value") or "exempt"
    return None


def s3_public_access(event=None, context=None):
    s3, out = client("s3"), []
    for b in s3.list_buckets()["Buckets"]:
        name, arn = b["Name"], f"arn:aws:s3:::{b['Name']}"
        try:
            tags = s3.get_bucket_tagging(Bucket=name)["TagSet"]
        except ClientError:
            tags = []
        if reason := exempt_reason(tags):
            out.append(action("aws.s3.public_access", arn, "skipped_exempt", reason))
            continue
        try:
            bpa = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
            ok = all(bpa.get(k) for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"))
        except ClientError:
            ok = False
        if ok:
            continue
        if not DRY_RUN:
            s3.put_public_access_block(Bucket=name, PublicAccessBlockConfiguration={
                "BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
            s3.put_bucket_acl(Bucket=name, ACL="private")
            try:
                policy = json.loads(s3.get_bucket_policy(Bucket=name)["Policy"])
                if any(st.get("Effect") == "Allow" and st.get("Principal") in ("*", {"AWS": "*"}) for st in policy.get("Statement", [])):
                    s3.delete_bucket_policy(Bucket=name)
            except ClientError:
                pass
        out.append(action("aws.s3.public_access", arn, "fixed", "Block Public Access on, ACL private, public policy removed"))
    return out


def s3_default_encryption(event=None, context=None):
    s3, out = client("s3"), []
    for b in s3.list_buckets()["Buckets"]:
        name = b["Name"]
        try:
            s3.get_bucket_encryption(Bucket=name)
            continue
        except ClientError:
            pass
        if not DRY_RUN:
            s3.put_bucket_encryption(Bucket=name, ServerSideEncryptionConfiguration={
                "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"}, "BucketKeyEnabled": True}]})
        out.append(action("aws.s3.default_encryption", f"arn:aws:s3:::{name}", "fixed", "SSE-KMS by default"))
    return out


def security_groups(event=None, context=None):
    ec2, out = client("ec2"), []
    for sg in ec2.describe_security_groups()["SecurityGroups"]:
        if reason := exempt_reason(sg.get("Tags")):
            out.append(action("aws.ec2.sg_admin_ports", sg["GroupId"], "skipped_exempt", reason))
            continue
        bad = []
        for p in sg.get("IpPermissions", []):
            ports = set(range(p.get("FromPort", 0), p.get("ToPort", 65535) + 1)) if p.get("IpProtocol") != "-1" else ADMIN_PORTS | DB_PORTS
            world = [r for r in p.get("IpRanges", []) if r.get("CidrIp") == "0.0.0.0/0"]
            if world and ports & (ADMIN_PORTS | DB_PORTS):
                bad.append({**{k: v for k, v in p.items() if k in ("IpProtocol", "FromPort", "ToPort")}, "IpRanges": world})
        if not bad:
            continue
        if not DRY_RUN:
            ec2.revoke_security_group_ingress(GroupId=sg["GroupId"], IpPermissions=bad)
            ec2.create_tags(Resources=[sg["GroupId"]], Tags=[{"Key": "posture:remediated", "Value": datetime.now(UTC).isoformat()}])
        ports = sorted({p.get("FromPort") for p in bad})
        control = "aws.ec2.sg_admin_ports" if set(ports) & ADMIN_PORTS else "aws.ec2.sg_db_ports"
        out.append(action(control, sg["GroupId"], "fixed", f"revoked 0.0.0.0/0 on ports {ports}"))
    return out


def iam_users(event=None, context=None):
    iam, out = client("iam"), []
    now = datetime.now(UTC)
    for u in iam.list_users()["Users"]:
        name = u["UserName"]
        tags = iam.list_user_tags(UserName=name).get("Tags", [])
        if reason := exempt_reason(tags):
            out.append(action("aws.iam.console_mfa", u["Arn"], "skipped_exempt", reason))
            continue
        try:
            iam.get_login_profile(UserName=name)
            console = True
        except ClientError:
            console = False
        if console and not iam.list_mfa_devices(UserName=name)["MFADevices"]:
            # Quarantine through a group, not an inline user policy: an inline policy would itself break
            # CIS 1.15 (found by the first end-to-end run). Leaving the group undoes it.
            groups = [g["GroupName"] for g in iam.list_groups_for_user(UserName=name)["Groups"]]
            if QUARANTINE_GROUP not in groups:
                if not DRY_RUN:
                    ensure_quarantine_group(iam)
                    iam.add_user_to_group(GroupName=QUARANTINE_GROUP, UserName=name)
                out.append(action("aws.iam.console_mfa", u["Arn"], "quarantined", f"added to {QUARANTINE_GROUP}: deny all except MFA setup"))
        for k in iam.list_access_keys(UserName=name)["AccessKeyMetadata"]:
            if k["Status"] == "Active" and now - k["CreateDate"] >= timedelta(days=MAX_KEY_AGE_DAYS):
                if not DRY_RUN:
                    iam.update_access_key(UserName=name, AccessKeyId=k["AccessKeyId"], Status="Inactive")
                out.append(action("aws.iam.access_key_age", f"{u['Arn']}/access-key/{k['AccessKeyId']}", "fixed",
                                  f"deactivated (older than {MAX_KEY_AGE_DAYS} days)"))
    return out


def account_settings(event=None, context=None):
    iam, ec2, out = client("iam"), client("ec2"), []
    try:
        length = iam.get_account_password_policy()["PasswordPolicy"].get("MinimumPasswordLength", 0)
    except ClientError:
        length = 0
    if length < 14:
        if not DRY_RUN:
            iam.update_account_password_policy(MinimumPasswordLength=14, RequireSymbols=True, RequireNumbers=True,
                                               RequireUppercaseCharacters=True, RequireLowercaseCharacters=True,
                                               PasswordReusePrevention=24, MaxPasswordAge=365)
        out.append(action("aws.iam.password_policy", "account-password-policy", "fixed", f"minimum length {length} -> 14"))
    if not ec2.get_ebs_encryption_by_default()["EbsEncryptionByDefault"]:
        if not DRY_RUN:
            ec2.enable_ebs_encryption_by_default()
        out.append(action("aws.ec2.ebs_default_encryption", "ebs-default", "fixed", "enabled"))
    return out


HANDLERS = [s3_public_access, s3_default_encryption, security_groups, iam_users, account_settings]


def lambda_handler(event, context):
    """Single entry point for EventBridge: a CloudTrail event names the handler, a schedule runs all."""
    wanted = event.get("handler") if isinstance(event, dict) else None
    out = []
    for h in HANDLERS:
        if wanted in (None, h.__name__):
            out.extend(h(event, context))
    return {"actions": out}
