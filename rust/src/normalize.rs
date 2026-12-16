//! Maps other tools' native output to OCSF: Security Hub (ASFF), Defender for Cloud assessments
//! (Azure Resource Graph), ScubaGear (ScubaResults.json) and Maester (Pester JSON).
//! Unknown control ids still become findings, with an empty requirement list, so nothing is dropped.

use anyhow::{Result, bail};
use serde_json::{Value, json};

use crate::ocsf::{VERSION, now_ms};

pub struct Mapping(Value);

impl Mapping {
    pub fn load(path: &str) -> Result<Self> {
        Ok(Self(serde_json::from_str(&std::fs::read_to_string(path)?)?))
    }
    fn requirements(&self, id: &str) -> Vec<String> {
        let m = &self.0[id];
        let mut v = Vec::new();
        if let Some(c) = m["cis"].as_str() {
            v.push(format!("CIS {c}"));
        }
        for (key, label) in [("iso", "ISO"), ("soc2", "SOC2")] {
            v.extend(
                m[key]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|x| x.as_str())
                    .map(|x| format!("{label} {x}")),
            );
        }
        v
    }
}

#[allow(clippy::too_many_arguments)]
fn record(
    map: &Mapping,
    control: &str,
    title: &str,
    pass: bool,
    severity: u8,
    resource: &str,
    kind: &str,
    provider: &str,
    account: &str,
    region: &str,
    product: &str,
    desc: &str,
    remediation: &str,
    time: i64,
) -> Value {
    json!({
        "class_uid": 2003, "category_uid": 2, "activity_id": 1, "type_uid": 200301, "time": time,
        "severity_id": if pass { 1 } else { severity }, "status_id": if pass { 4 } else { 1 },
        "status": if pass { "Resolved" } else { "New" },
        "finding_info": { "uid": format!("{control}:{resource}"), "title": title, "desc": desc },
        "compliance": { "control": control, "status_id": if pass { 1 } else { 3 }, "status": if pass { "Pass" } else { "Fail" },
                        "standards": ["CIS", "ISO 27001:2022", "SOC 2"], "requirements": map.requirements(control) },
        "resources": [{ "uid": resource, "type": kind, "region": region }],
        "cloud": { "provider": provider, "account": { "uid": account }, "region": region },
        "remediation": { "desc": remediation },
        "metadata": { "version": VERSION, "product": { "name": product, "vendor_name": "cloud-posture" } }
    })
}

fn severity(label: &str) -> u8 {
    match label.to_ascii_lowercase().as_str() {
        "critical" => 5,
        "high" => 4,
        "medium" => 3,
        "low" => 2,
        _ => 1,
    }
}

/// Security Hub ASFF: {"Findings": [...]}
pub fn asff(doc: &Value, map: &Mapping) -> Vec<Value> {
    doc["Findings"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|f| {
            let status = f["Compliance"]["Status"].as_str()?;
            if status == "NOT_AVAILABLE" {
                return None;
            }
            let control = f["Compliance"]["SecurityControlId"]
                .as_str()
                .unwrap_or("unknown");
            let r = &f["Resources"][0];
            Some(record(
                map,
                control,
                f["Title"].as_str().unwrap_or(""),
                status == "PASSED",
                severity(f["Severity"]["Label"].as_str().unwrap_or("")),
                r["Id"].as_str().unwrap_or(""),
                r["Type"].as_str().unwrap_or(""),
                "AWS",
                f["AwsAccountId"].as_str().unwrap_or(""),
                r["Region"].as_str().unwrap_or(""),
                "AWS Security Hub",
                f["Description"].as_str().unwrap_or(""),
                f["Remediation"]["Recommendation"]["Text"]
                    .as_str()
                    .unwrap_or(""),
                now_ms(),
            ))
        })
        .collect()
}

/// Defender for Cloud assessments (Resource Graph: securityresources, type microsoft.security/assessments).
pub fn defender(doc: &Value, map: &Mapping) -> Vec<Value> {
    doc["data"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|a| {
            let p = &a["properties"];
            let code = p["status"]["code"].as_str()?;
            if code == "NotApplicable" {
                return None;
            }
            let resource = p["resourceDetails"]["Id"].as_str().unwrap_or("");
            let sub = resource.split('/').nth(2).unwrap_or("");
            let control = a["controlKey"]
                .as_str()
                .unwrap_or(p["displayName"].as_str().unwrap_or("unknown"));
            Some(record(
                map,
                control,
                p["displayName"].as_str().unwrap_or(""),
                code == "Healthy",
                severity(p["metadata"]["severity"].as_str().unwrap_or("")),
                resource,
                resource
                    .split("/providers/")
                    .nth(1)
                    .and_then(|s| s.rsplit_once('/').map(|x| x.0))
                    .unwrap_or("azure resource"),
                "Azure",
                sub,
                a["location"].as_str().unwrap_or("global"),
                "Microsoft Defender for Cloud",
                p["status"]["description"].as_str().unwrap_or(""),
                p["metadata"]["remediationDescription"]
                    .as_str()
                    .unwrap_or(""),
                now_ms(),
            ))
        })
        .collect()
}

/// ScubaGear ScubaResults.json: {"MetaData": {...}, "Results": {"AAD": [{ "Control ID", "Result", ... }]}}
pub fn scubagear(doc: &Value, map: &Mapping) -> Vec<Value> {
    let tenant = doc["MetaData"]["TenantId"].as_str().unwrap_or("");
    let mut out = Vec::new();
    for (product, groups) in doc["Results"].as_object().into_iter().flatten() {
        for group in groups.as_array().into_iter().flatten() {
            for c in group["Controls"].as_array().into_iter().flatten() {
                let result = c["Result"].as_str().unwrap_or("");
                if !matches!(result, "Pass" | "Fail" | "Warning") {
                    continue;
                }
                let id = c["Control ID"].as_str().unwrap_or("unknown");
                let sev = if c["Criticality"].as_str() == Some("Shall") {
                    4
                } else {
                    2
                };
                out.push(record(
                    map,
                    id,
                    c["Requirement"].as_str().unwrap_or(""),
                    result == "Pass",
                    sev,
                    &format!("m365://{tenant}/{product}"),
                    &format!("M365::{product}"),
                    "M365",
                    tenant,
                    "global",
                    "CISA ScubaGear",
                    c["Details"].as_str().unwrap_or(""),
                    "See the ScubaGear baseline for this control.",
                    now_ms(),
                ));
            }
        }
    }
    out
}

/// Maester Pester results: {"TenantId": ..., "Tests": [{ "Name": "MT.1001: ...", "Result": "Passed" | "Failed" | "Skipped" }]}
pub fn maester(doc: &Value, map: &Mapping) -> Vec<Value> {
    let tenant = doc["TenantId"].as_str().unwrap_or("");
    doc["Tests"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|t| {
            let result = t["Result"].as_str()?;
            if result == "Skipped" || result == "NotRun" {
                return None;
            }
            let name = t["Name"].as_str().unwrap_or("");
            let id = name.split(':').next().unwrap_or("unknown").trim();
            Some(record(
                map,
                id,
                name.split_once(':').map(|x| x.1.trim()).unwrap_or(name),
                result == "Passed",
                3,
                &format!("m365://{tenant}/entra"),
                "M365::Entra",
                "M365",
                tenant,
                "global",
                "Maester",
                t["ResultDetail"]["TestResult"].as_str().unwrap_or(""),
                "See the Maester test documentation.",
                now_ms(),
            ))
        })
        .collect()
}

pub fn run(source: &str, doc: &Value, map: &Mapping) -> Result<Vec<Value>> {
    Ok(match source {
        "asff" => asff(doc, map),
        "defender" => defender(doc, map),
        "scubagear" => scubagear(doc, map),
        "maester" => maester(doc, map),
        other => bail!("unknown source {other}: asff | defender | scubagear | maester"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map() -> Mapping {
        Mapping(
            serde_json::json!({"IAM.5": {"cis": "AWS 1.10", "iso": ["A.8.5"], "soc2": ["CC6.1"]}}),
        )
    }

    #[test]
    fn asff_maps_status_and_requirements() {
        let doc = serde_json::json!({"Findings": [
            {"Title": "MFA", "AwsAccountId": "111", "Severity": {"Label": "HIGH"},
             "Compliance": {"Status": "FAILED", "SecurityControlId": "IAM.5"},
             "Resources": [{"Id": "arn:aws:iam::111:user/x", "Type": "AwsIamUser", "Region": "eu-west-1"}]},
            {"Compliance": {"Status": "NOT_AVAILABLE"}, "Resources": [{}]}]});
        let out = asff(&doc, &map());
        assert_eq!(out.len(), 1);
        assert_eq!(out[0]["compliance"]["status"], "Fail");
        assert_eq!(out[0]["severity_id"], 4);
        assert_eq!(out[0]["compliance"]["requirements"][0], "CIS AWS 1.10");
        assert_eq!(out[0]["class_uid"], 2003);
    }

    #[test]
    fn unknown_controls_are_kept() {
        let doc = serde_json::json!({"TenantId": "t", "Tests": [{"Name": "MT.9999: new test", "Result": "Failed"}, {"Name": "MT.1: x", "Result": "Skipped"}]});
        let out = maester(&doc, &map());
        assert_eq!(out.len(), 1);
        assert_eq!(out[0]["compliance"]["control"], "MT.9999");
        assert!(
            out[0]["compliance"]["requirements"]
                .as_array()
                .unwrap()
                .is_empty()
        );
    }
}
