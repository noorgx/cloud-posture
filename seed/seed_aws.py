"""Creates a deliberately messy AWS account (in Moto locally; never run against a real account).
Each item fails a CIS AWS Foundations check the scanner looks for."""

import json
import os

import boto3

E = os.environ.get("AWS_ENDPOINT_URL", "http://moto:5000")
kw = {"endpoint_url": E, "region_name": "eu-west-1", "aws_access_key_id": "testing", "aws_secret_access_key": "testing"}
s3, ec2, iam = boto3.client("s3", **kw), boto3.client("ec2", **kw), boto3.client("iam", **kw)
LOC = {"LocationConstraint": "eu-west-1"}

# S3: 2 public (policy and ACL), 1 unencrypted, 3 fine.
for name in ["acme-public-assets", "acme-marketing-exports", "acme-tmp-uploads", "acme-finance-reports", "acme-logs", "acme-backups"]:
    s3.create_bucket(Bucket=name, CreateBucketConfiguration=LOC)
for name in ["acme-finance-reports", "acme-logs", "acme-backups"]:
    s3.put_public_access_block(Bucket=name, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
    s3.put_bucket_encryption(Bucket=name, ServerSideEncryptionConfiguration={
        "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"}}]})
s3.put_bucket_policy(Bucket="acme-public-assets", Policy=json.dumps({"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::acme-public-assets/*"}]}))
s3.put_bucket_acl(Bucket="acme-marketing-exports", ACL="public-read")

# Network: SSH, RDP and Postgres open to the world.
vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
for name, port in [("bastion-ssh", 22), ("win-jump", 3389), ("db-direct", 5432), ("web", 443)]:
    sg = ec2.create_security_group(GroupName=name, Description=name, VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": port, "ToPort": port, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])

# IAM: console users without MFA, users with access keys, a policy attached to a user, weak password policy.
for u in ["alice", "bob", "carol"]:
    iam.create_user(UserName=u)
    iam.create_login_profile(UserName=u, Password="Lab-only-Passw0rd!", PasswordResetRequired=False)
iam.create_virtual_mfa_device(VirtualMFADeviceName="carol-mfa")
iam.enable_mfa_device(UserName="carol", SerialNumber="arn:aws:iam::123456789012:mfa/carol-mfa",
                      AuthenticationCode1="123456", AuthenticationCode2="654321")
for u in ["ci-deployer", "legacy-backup"]:
    iam.create_user(UserName=u)
    iam.create_access_key(UserName=u)
iam.attach_user_policy(UserName="legacy-backup", PolicyArn="arn:aws:iam::aws:policy/AdministratorAccess")
iam.update_account_password_policy(MinimumPasswordLength=8, RequireSymbols=False)
print("seeded: 6 buckets, 4 security groups, 5 users")
