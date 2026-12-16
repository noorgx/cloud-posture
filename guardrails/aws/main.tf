terraform {
  required_version = ">= 1.9"
  required_providers {
    aws     = { source = "hashicorp/aws", version = "~> 6.0" }
    archive = { source = "hashicorp/archive", version = "~> 2.7" }
  }
}

provider "aws" { region = var.region }

variable "region" {
  type    = string
  default = "eu-west-1"
}

variable "target_ou_ids" {
  type        = list(string)
  description = "Organizational units the guardrail SCP is attached to."
}

variable "lake_bucket" {
  type    = string
  default = "posture-lake"
}

# --- Preventive: SCP so fixed issues stay fixed -----------------------------------------------
data "aws_iam_policy_document" "guardrails" {
  statement {
    sid       = "ProtectS3PublicAccessBlock"
    effect    = "Deny"
    actions   = ["s3:PutAccountPublicAccessBlock", "s3:DeleteAccountPublicAccessBlock"]
    resources = ["*"]
    condition {
      test     = "StringNotLike"
      variable = "aws:PrincipalArn"
      values   = ["arn:aws:iam::*:role/platform-admin"]
    }
  }
  statement {
    sid    = "ProtectSecurityServices"
    effect = "Deny"
    actions = ["cloudtrail:StopLogging", "cloudtrail:DeleteTrail", "guardduty:DeleteDetector", "guardduty:DisassociateFromMasterAccount",
    "config:StopConfigurationRecorder", "config:DeleteConfigurationRecorder", "securityhub:DisableSecurityHub"]
    resources = ["*"]
  }
  statement {
    sid       = "DenyRootUser"
    effect    = "Deny"
    actions   = ["*"]
    resources = ["*"]
    condition {
      test     = "StringLike"
      variable = "aws:PrincipalArn"
      values   = ["arn:aws:iam::*:root"]
    }
  }
  statement {
    sid       = "DenyLeavingOrganization"
    effect    = "Deny"
    actions   = ["organizations:LeaveOrganization"]
    resources = ["*"]
  }
  statement {
    sid       = "RequireEncryptedEbs"
    effect    = "Deny"
    actions   = ["ec2:DisableEbsEncryptionByDefault"]
    resources = ["*"]
  }
}

resource "aws_organizations_policy" "guardrails" {
  name    = "posture-guardrails"
  type    = "SERVICE_CONTROL_POLICY"
  content = data.aws_iam_policy_document.guardrails.json
}

resource "aws_organizations_policy_attachment" "ous" {
  for_each  = toset(var.target_ou_ids)
  policy_id = aws_organizations_policy.guardrails.id
  target_id = each.value
}

# --- Detective: organization trail and the CIS conformance pack ------------------------------
resource "aws_cloudtrail" "org" {
  name                          = "org-trail"
  s3_bucket_name                = var.lake_bucket
  s3_key_prefix                 = "cloudtrail"
  is_multi_region_trail         = true
  is_organization_trail         = true
  enable_log_file_validation    = true
  include_global_service_events = true
}

resource "aws_config_conformance_pack" "cis" {
  name          = "cis-aws-foundations-v3"
  template_body = file("${path.module}/cis-conformance-pack.yaml")
}

# --- Corrective: the remediation Lambda (remediation/handlers.py) behind EventBridge ----------
data "archive_file" "remediation" {
  type        = "zip"
  source_file = "${path.module}/../../remediation/handlers.py"
  output_path = "${path.module}/build/remediation.zip"
}

resource "aws_iam_role" "remediation" {
  name = "posture-remediation"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "lambda.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy" "remediation" {
  role = aws_iam_role.remediation.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Resource = "*", Action = [
        "s3:ListAllMyBuckets", "s3:GetBucketTagging", "s3:GetBucketPublicAccessBlock", "s3:PutBucketPublicAccessBlock",
        "s3:PutBucketAcl", "s3:GetBucketPolicy", "s3:DeleteBucketPolicy", "s3:GetEncryptionConfiguration", "s3:PutEncryptionConfiguration",
        "ec2:DescribeSecurityGroups", "ec2:RevokeSecurityGroupIngress", "ec2:CreateTags", "ec2:GetEbsEncryptionByDefault", "ec2:EnableEbsEncryptionByDefault",
        "iam:ListUsers", "iam:ListUserTags", "iam:GetLoginProfile", "iam:ListMFADevices", "iam:ListGroupsForUser", "iam:AddUserToGroup",
        "iam:GetGroup", "iam:CreateGroup", "iam:PutGroupPolicy",
      "iam:ListAccessKeys", "iam:UpdateAccessKey", "iam:GetAccountPasswordPolicy", "iam:UpdateAccountPasswordPolicy"] },
      { Effect = "Allow", Resource = "arn:aws:logs:*:*:*", Action = ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"] },
    ]
  })
}

resource "aws_lambda_function" "remediation" {
  function_name    = "posture-remediation"
  role             = aws_iam_role.remediation.arn
  runtime          = "python3.13"
  handler          = "handlers.lambda_handler"
  filename         = data.archive_file.remediation.output_path
  source_code_hash = data.archive_file.remediation.output_base64sha256
  timeout          = 120
  architectures    = ["arm64"]
  environment { variables = { MAX_KEY_AGE_DAYS = "90" } }
}

locals {
  # CloudTrail calls that can create each issue -> the handler that fixes it.
  triggers = {
    s3  = { handler = "s3_public_access", source = "aws.s3", events = ["PutBucketPolicy", "PutBucketAcl", "DeletePublicAccessBlock", "PutPublicAccessBlock"] }
    sg  = { handler = "security_groups", source = "aws.ec2", events = ["AuthorizeSecurityGroupIngress"] }
    iam = { handler = "iam_users", source = "aws.iam", events = ["CreateLoginProfile", "CreateAccessKey", "DeactivateMFADevice"] }
  }
}

resource "aws_cloudwatch_event_rule" "trigger" {
  for_each = local.triggers
  name     = "posture-${each.key}"
  event_pattern = jsonencode({
    source      = [each.value.source]
    detail-type = ["AWS API Call via CloudTrail"]
    detail      = { eventName = each.value.events }
  })
}

resource "aws_cloudwatch_event_target" "trigger" {
  for_each = local.triggers
  rule     = aws_cloudwatch_event_rule.trigger[each.key].name
  arn      = aws_lambda_function.remediation.arn
  input    = jsonencode({ handler = each.value.handler })
}

resource "aws_cloudwatch_event_rule" "sweep" {
  name                = "posture-sweep"
  schedule_expression = "rate(15 minutes)" # safety net for anything the event rules miss
}

resource "aws_cloudwatch_event_target" "sweep" {
  rule = aws_cloudwatch_event_rule.sweep.name
  arn  = aws_lambda_function.remediation.arn
}

resource "aws_lambda_permission" "events" {
  for_each      = merge({ for k, v in aws_cloudwatch_event_rule.trigger : k => v.arn }, { sweep = aws_cloudwatch_event_rule.sweep.arn })
  statement_id  = "events-${each.key}"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.remediation.function_name
  principal     = "events.amazonaws.com"
  source_arn    = each.value
}
