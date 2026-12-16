//! AWS scanner: 11 CIS AWS Foundations v3.0 checks. Every resource yields a finding, pass or fail,
//! because scores need the passes too. Works against any endpoint (Moto locally, AWS in production).

use anyhow::Result;
use serde_json::Value;

use crate::ocsf::{Control, Resource, Status, finding, now_ms};

const S3_PUBLIC: Control = Control {
    id: "aws.s3.public_access",
    title: "S3 bucket blocks public access",
    cis: "AWS 2.1.4",
    iso: &["A.8.3", "A.5.15"],
    soc2: &["CC6.1"],
    severity: 4,
    remediation: "Enable all four S3 Block Public Access settings and remove public grants and policies.",
};
const S3_ENCRYPTION: Control = Control {
    id: "aws.s3.default_encryption",
    title: "S3 bucket encrypts objects by default",
    cis: "AWS 2.1.1",
    iso: &["A.8.24"],
    soc2: &["CC6.1", "CC6.7"],
    severity: 3,
    remediation: "Set default encryption (SSE-KMS) on the bucket.",
};
const SG_ADMIN: Control = Control {
    id: "aws.ec2.sg_admin_ports",
    title: "No security group allows 0.0.0.0/0 to SSH or RDP",
    cis: "AWS 5.2",
    iso: &["A.8.20", "A.8.22"],
    soc2: &["CC6.6"],
    severity: 4,
    remediation: "Remove 0.0.0.0/0 ingress on 22/3389; use Session Manager or a VPN.",
};
const SG_DB: Control = Control {
    id: "aws.ec2.sg_db_ports",
    title: "No security group allows 0.0.0.0/0 to database ports",
    cis: "AWS 5.3",
    iso: &["A.8.20", "A.8.22"],
    soc2: &["CC6.6"],
    severity: 4,
    remediation: "Remove 0.0.0.0/0 ingress on database ports; allow only application security groups.",
};
const IAM_MFA: Control = Control {
    id: "aws.iam.console_mfa",
    title: "IAM users with console access have MFA",
    cis: "AWS 1.10",
    iso: &["A.5.17", "A.8.5"],
    soc2: &["CC6.1", "CC6.2"],
    severity: 4,
    remediation: "Enroll an MFA device; until then deny everything except MFA setup.",
};
const IAM_KEY_AGE: Control = Control {
    id: "aws.iam.access_key_age",
    title: "Access keys are rotated within 90 days",
    cis: "AWS 1.14",
    iso: &["A.5.17"],
    soc2: &["CC6.1"],
    severity: 3,
    remediation: "Rotate the key; deactivate keys older than the limit.",
};
const IAM_DIRECT_POLICY: Control = Control {
    id: "aws.iam.no_user_policies",
    title: "Permissions come from groups or roles, not user policies",
    cis: "AWS 1.15",
    iso: &["A.5.15", "A.5.18"],
    soc2: &["CC6.3"],
    severity: 2,
    remediation: "Move the policy to a group or role and detach it from the user.",
};
const PASSWORD_POLICY: Control = Control {
    id: "aws.iam.password_policy",
    title: "Password policy requires 14+ characters",
    cis: "AWS 1.8",
    iso: &["A.5.17"],
    soc2: &["CC6.1"],
    severity: 2,
    remediation: "Set MinimumPasswordLength to 14 or more.",
};
const CLOUDTRAIL: Control = Control {
    id: "aws.cloudtrail.multi_region",
    title: "A multi-region CloudTrail trail is logging",
    cis: "AWS 3.1",
    iso: &["A.8.15", "A.8.16"],
    soc2: &["CC7.2"],
    severity: 4,
    remediation: "Create an organization or multi-region trail with log file validation.",
};
const EBS_ENCRYPTION: Control = Control {
    id: "aws.ec2.ebs_default_encryption",
    title: "EBS encryption by default is on",
    cis: "AWS 2.2.1",
    iso: &["A.8.24"],
    soc2: &["CC6.1"],
    severity: 3,
    remediation: "Enable EBS encryption by default in every region.",
};

pub const CONTROLS: &[&Control] = &[
    &S3_PUBLIC,
    &S3_ENCRYPTION,
    &SG_ADMIN,
    &SG_DB,
    &IAM_MFA,
    &IAM_KEY_AGE,
    &IAM_DIRECT_POLICY,
    &PASSWORD_POLICY,
    &CLOUDTRAIL,
    &EBS_ENCRYPTION,
];

pub async fn scan(max_key_age_days: i64) -> Result<Vec<Value>> {
    let conf = aws_config::load_from_env().await;
    let region = conf
        .region()
        .map(|r| r.to_string())
        .unwrap_or_else(|| "eu-west-1".into());
    let account = aws_sdk_sts::Client::new(&conf)
        .get_caller_identity()
        .send()
        .await?
        .account()
        .unwrap_or("unknown")
        .to_string();
    let s3 = aws_sdk_s3::Client::from_conf(
        aws_sdk_s3::config::Builder::from(&conf)
            .force_path_style(true)
            .build(),
    );
    let ec2 = aws_sdk_ec2::Client::new(&conf);
    let iam = aws_sdk_iam::Client::new(&conf);
    let trail = aws_sdk_cloudtrail::Client::new(&conf);
    let now = now_ms();
    let mut out = Vec::new();
    let mut emit = |c: &Control, uid: &str, kind: &str, rg: &str, st: Status, detail: String| {
        let r = Resource {
            uid,
            kind,
            region: rg,
        };
        out.push(finding(
            c,
            &r,
            st,
            &detail,
            "AWS",
            &account,
            "cloud-posture scanner",
            now,
        ));
    };

    // S3
    for b in s3.list_buckets().send().await?.buckets() {
        let name = b.name().unwrap_or_default();
        let arn = format!("arn:aws:s3:::{name}");
        let bpa_on = match s3.get_public_access_block().bucket(name).send().await {
            Ok(r) => r.public_access_block_configuration().is_some_and(|c| {
                c.block_public_acls() == Some(true)
                    && c.ignore_public_acls() == Some(true)
                    && c.block_public_policy() == Some(true)
                    && c.restrict_public_buckets() == Some(true)
            }),
            Err(_) => false,
        };
        let public_policy = match s3.get_bucket_policy().bucket(name).send().await {
            Ok(p) => policy_is_public(p.policy().unwrap_or_default()),
            Err(_) => false,
        };
        let public_acl = match s3.get_bucket_acl().bucket(name).send().await {
            Ok(a) => a.grants().iter().any(|g| {
                g.grantee()
                    .and_then(|e| e.uri())
                    .is_some_and(|u| u.ends_with("/AllUsers"))
            }),
            Err(_) => false,
        };
        let (st, detail) = if bpa_on && !public_policy && !public_acl {
            (
                Status::Pass,
                "Block Public Access on; no public grants or policy".to_string(),
            )
        } else {
            (
                Status::Fail,
                format!(
                    "block_public_access={bpa_on} public_policy={public_policy} public_acl={public_acl}"
                ),
            )
        };
        emit(&S3_PUBLIC, &arn, "AWS::S3::Bucket", &region, st, detail);
        let enc = s3
            .get_bucket_encryption()
            .bucket(name)
            .send()
            .await
            .ok()
            .and_then(|e| {
                e.server_side_encryption_configuration()
                    .and_then(|c| c.rules().first())
                    .and_then(|r| r.apply_server_side_encryption_by_default())
                    .map(|d| d.sse_algorithm().as_str().to_string())
            });
        match enc {
            Some(alg) => emit(
                &S3_ENCRYPTION,
                &arn,
                "AWS::S3::Bucket",
                &region,
                Status::Pass,
                format!("default encryption {alg}"),
            ),
            None => emit(
                &S3_ENCRYPTION,
                &arn,
                "AWS::S3::Bucket",
                &region,
                Status::Fail,
                "no default encryption".into(),
            ),
        }
    }

    // Security groups
    for sg in ec2
        .describe_security_groups()
        .send()
        .await?
        .security_groups()
    {
        let id = sg.group_id().unwrap_or_default();
        let arn = format!("arn:aws:ec2:{region}:{account}:security-group/{id}");
        let open = |ports: &[i32]| {
            sg.ip_permissions().iter().any(|p| {
                let world = p
                    .ip_ranges()
                    .iter()
                    .any(|r| r.cidr_ip() == Some("0.0.0.0/0"))
                    || p.ipv6_ranges()
                        .iter()
                        .any(|r| r.cidr_ipv6() == Some("::/0"));
                let all = p.ip_protocol() == Some("-1");
                let (from, to) = (p.from_port().unwrap_or(0), p.to_port().unwrap_or(65535));
                world && (all || ports.iter().any(|x| (from..=to).contains(x)))
            })
        };
        let admin = open(&[22, 3389]);
        emit(
            &SG_ADMIN,
            &arn,
            "AWS::EC2::SecurityGroup",
            &region,
            if admin { Status::Fail } else { Status::Pass },
            if admin {
                "0.0.0.0/0 reaches 22 or 3389".into()
            } else {
                "no world access to admin ports".into()
            },
        );
        let db = open(&[1433, 3306, 5432, 6379, 27017]);
        emit(
            &SG_DB,
            &arn,
            "AWS::EC2::SecurityGroup",
            &region,
            if db { Status::Fail } else { Status::Pass },
            if db {
                "0.0.0.0/0 reaches a database port".into()
            } else {
                "no world access to database ports".into()
            },
        );
    }
    let ebs = ec2
        .get_ebs_encryption_by_default()
        .send()
        .await?
        .ebs_encryption_by_default()
        .unwrap_or(false);
    emit(
        &EBS_ENCRYPTION,
        &format!("arn:aws:ec2:{region}:{account}:ebs-default"),
        "AWS::EC2::Account",
        &region,
        if ebs { Status::Pass } else { Status::Fail },
        format!("ebs_encryption_by_default={ebs}"),
    );

    // IAM
    let now_s = time::OffsetDateTime::now_utc().unix_timestamp();
    for u in iam.list_users().send().await?.users() {
        let name = u.user_name();
        let arn = u.arn();
        let console = iam.get_login_profile().user_name(name).send().await.is_ok();
        if console {
            let mfa = !iam
                .list_mfa_devices()
                .user_name(name)
                .send()
                .await?
                .mfa_devices()
                .is_empty();
            emit(
                &IAM_MFA,
                arn,
                "AWS::IAM::User",
                "global",
                if mfa { Status::Pass } else { Status::Fail },
                format!("console access, mfa={mfa}"),
            );
        }
        for k in iam
            .list_access_keys()
            .user_name(name)
            .send()
            .await?
            .access_key_metadata()
        {
            let age_days = k
                .create_date()
                .map(|d| (now_s - d.secs()) / 86_400)
                .unwrap_or(0);
            let active = k.status().is_some_and(|s| s.as_str() == "Active");
            let old = active && age_days >= max_key_age_days;
            let key_uid = format!("{arn}/access-key/{}", k.access_key_id().unwrap_or_default());
            emit(
                &IAM_KEY_AGE,
                &key_uid,
                "AWS::IAM::AccessKey",
                "global",
                if old { Status::Fail } else { Status::Pass },
                format!("active={active} age_days={age_days} limit={max_key_age_days}"),
            );
        }
        let direct = iam
            .list_attached_user_policies()
            .user_name(name)
            .send()
            .await?
            .attached_policies()
            .len()
            + iam
                .list_user_policies()
                .user_name(name)
                .send()
                .await?
                .policy_names()
                .len();
        emit(
            &IAM_DIRECT_POLICY,
            arn,
            "AWS::IAM::User",
            "global",
            if direct == 0 {
                Status::Pass
            } else {
                Status::Fail
            },
            format!("{direct} policies attached directly"),
        );
    }
    let min_len = iam
        .get_account_password_policy()
        .send()
        .await
        .ok()
        .and_then(|p| {
            p.password_policy()
                .and_then(|pp| pp.minimum_password_length())
        })
        .unwrap_or(0);
    emit(
        &PASSWORD_POLICY,
        &format!("arn:aws:iam::{account}:account-password-policy"),
        "AWS::IAM::AccountPasswordPolicy",
        "global",
        if min_len >= 14 {
            Status::Pass
        } else {
            Status::Fail
        },
        format!("minimum length {min_len}"),
    );

    // CloudTrail
    let trails = trail.describe_trails().send().await?;
    let multi = trails
        .trail_list()
        .iter()
        .any(|t| t.is_multi_region_trail() == Some(true));
    emit(
        &CLOUDTRAIL,
        &format!("arn:aws:cloudtrail:{region}:{account}:account"),
        "AWS::CloudTrail::Trail",
        &region,
        if multi { Status::Pass } else { Status::Fail },
        format!("multi-region trail present={multi}"),
    );
    Ok(out)
}

/// True if any Allow statement grants to everyone ("*" or {"AWS": "*"}) without a narrowing condition.
pub fn policy_is_public(policy: &str) -> bool {
    let Ok(doc) = serde_json::from_str::<Value>(policy) else {
        return false;
    };
    let stmts = match &doc["Statement"] {
        Value::Array(a) => a.clone(),
        v @ Value::Object(_) => vec![v.clone()],
        _ => vec![],
    };
    stmts.iter().any(|s| {
        let allow = s["Effect"] == "Allow";
        let p = &s["Principal"];
        let everyone = p == "*"
            || p["AWS"] == "*"
            || p["AWS"]
                .as_array()
                .is_some_and(|a| a.iter().any(|x| x == "*"));
        allow && everyone && s.get("Condition").is_none()
    })
}

#[cfg(test)]
mod tests {
    use super::policy_is_public;

    #[test]
    fn public_policies() {
        assert!(policy_is_public(
            r#"{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject"}]}"#
        ));
        assert!(policy_is_public(
            r#"{"Statement":{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"s3:*"}}"#
        ));
    }

    #[test]
    fn non_public_policies() {
        assert!(!policy_is_public(
            r#"{"Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:*"}]}"#
        ));
        assert!(!policy_is_public(
            r#"{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Condition":{"StringEquals":{"aws:SourceVpce":"vpce-1"}}}]}"#
        ));
        assert!(!policy_is_public(
            r#"{"Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::1:root"},"Action":"s3:*"}]}"#
        ));
    }
}
