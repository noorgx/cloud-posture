//! OCSF 1.3 Compliance Finding (class_uid 2003) records, the one shape every source is mapped to.

use serde_json::{Value, json};

pub const VERSION: &str = "1.3.0";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Status {
    Pass,
    Fail,
}

pub struct Control<'a> {
    pub id: &'a str, // our check id, e.g. aws.s3.public_access
    pub title: &'a str,
    pub cis: &'a str,        // CIS benchmark control (cloud specific)
    pub iso: &'a [&'a str],  // ISO 27001:2022 Annex A
    pub soc2: &'a [&'a str], // SOC 2 trust services criteria
    pub severity: u8,        // OCSF severity_id: 1 info .. 5 critical
    pub remediation: &'a str,
}

pub struct Resource<'a> {
    pub uid: &'a str,
    pub kind: &'a str,
    pub region: &'a str,
}

/// One finding. `product` names the tool that produced the raw result (our scanner, Security Hub,
/// Defender, ScubaGear...), `provider` the cloud (AWS, Azure, M365).
#[allow(clippy::too_many_arguments)]
pub fn finding(
    c: &Control,
    r: &Resource,
    status: Status,
    detail: &str,
    provider: &str,
    account: &str,
    product: &str,
    now_ms: i64,
) -> Value {
    let fail = status == Status::Fail;
    json!({
        "class_uid": 2003, "category_uid": 2, "activity_id": 1, "type_uid": 200301,
        "time": now_ms,
        "severity_id": if fail { c.severity } else { 1 },
        "status_id": if fail { 1 } else { 4 },          // 1 New, 4 Resolved
        "status": if fail { "New" } else { "Resolved" },
        "finding_info": {
            "uid": format!("{}:{}", c.id, r.uid),
            "title": c.title,
            "desc": detail,
        },
        "compliance": {
            "control": c.id,
            "status_id": if fail { 3 } else { 1 },      // 1 Pass, 3 Fail
            "status": if fail { "Fail" } else { "Pass" },
            "standards": ["CIS", "ISO 27001:2022", "SOC 2"],
            "requirements": requirements(c),
        },
        "resources": [{ "uid": r.uid, "type": r.kind, "region": r.region }],
        "cloud": { "provider": provider, "account": { "uid": account }, "region": r.region },
        "remediation": { "desc": c.remediation },
        "metadata": { "version": VERSION, "product": { "name": product, "vendor_name": "cloud-posture" } }
    })
}

pub fn requirements(c: &Control) -> Vec<String> {
    let mut v = vec![format!("CIS {}", c.cis)];
    v.extend(c.iso.iter().map(|s| format!("ISO {s}")));
    v.extend(c.soc2.iter().map(|s| format!("SOC2 {s}")));
    v
}

pub fn now_ms() -> i64 {
    (time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000) as i64
}
