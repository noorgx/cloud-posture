//! Evidence pack: findings snapshot + per-requirement summary + a manifest of SHA-256 hashes,
//! zipped. Re-hashing the files proves the pack was not changed after collection.

use std::{collections::BTreeMap, fs, io::Write, path::Path};

use anyhow::Result;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub fn summarize(findings: &[Value]) -> Value {
    // requirement -> (pass, fail)
    let mut req: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    for f in findings {
        let pass = f["compliance"]["status"] == "Pass";
        for r in f["compliance"]["requirements"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|x| x.as_str())
        {
            let e = req.entry(r.to_string()).or_default();
            if pass { e.0 += 1 } else { e.1 += 1 }
        }
    }
    let mut frameworks: BTreeMap<&str, (u64, u64)> = BTreeMap::new();
    for (r, (p, f)) in &req {
        let fw = if r.starts_with("CIS") {
            "CIS"
        } else if r.starts_with("ISO") {
            "ISO 27001:2022"
        } else {
            "SOC 2"
        };
        let e = frameworks.entry(fw).or_default();
        // A requirement passes only when every finding mapped to it passes.
        if *f == 0 {
            e.0 += 1
        } else {
            e.1 += 1
        }
        let _ = p;
    }
    json!({
        "frameworks": frameworks.iter().map(|(k, (p, f))| (k.to_string(), json!({
            "requirements_passing": p, "requirements_failing": f,
            "score_pct": if p + f == 0 { 0.0 } else { (*p as f64) * 100.0 / ((p + f) as f64) }
        }))).collect::<BTreeMap<_, _>>(),
        "requirements": req.iter().map(|(k, (p, f))| (k.clone(), json!({"pass": p, "fail": f}))).collect::<BTreeMap<_, _>>(),
        "findings": findings.len(),
        "failing_findings": findings.iter().filter(|f| f["compliance"]["status"] == "Fail").count(),
    })
}

pub fn collect(findings: &[Value], out_dir: &Path, label: &str) -> Result<Value> {
    let stamp =
        time::OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339)?;
    let dir = out_dir.join(format!("evidence-{label}"));
    fs::create_dir_all(&dir)?;
    let mut files = BTreeMap::new();
    let lines: String = findings.iter().map(|f| f.to_string() + "\n").collect();
    for (name, body) in [
        ("findings.jsonl", lines.into_bytes()),
        (
            "summary.json",
            serde_json::to_vec_pretty(&summarize(findings))?,
        ),
    ] {
        fs::write(dir.join(name), &body)?;
        files.insert(name.to_string(), hex::encode(Sha256::digest(&body)));
    }
    let manifest = json!({ "collected_at": stamp, "collector": concat!("posture ", env!("CARGO_PKG_VERSION")),
                           "label": label, "sha256": files });
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
    fs::write(dir.join("manifest.json"), &manifest_bytes)?;
    let zip_path = out_dir.join(format!("evidence-{label}.zip"));
    let mut zip = zip::ZipWriter::new(fs::File::create(&zip_path)?);
    let opts = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    for name in ["findings.jsonl", "summary.json", "manifest.json"] {
        zip.start_file(name, opts)?;
        zip.write_all(&fs::read(dir.join(name))?)?;
    }
    zip.finish()?;
    Ok(json!({"pack": zip_path.display().to_string(), "manifest": manifest}))
}

/// Recomputes every hash in a pack directory's manifest.
pub fn verify(dir: &Path) -> Result<Vec<(String, bool)>> {
    let manifest: Value = serde_json::from_slice(&fs::read(dir.join("manifest.json"))?)?;
    let mut out = Vec::new();
    for (name, want) in manifest["sha256"].as_object().into_iter().flatten() {
        let got = hex::encode(Sha256::digest(fs::read(dir.join(name))?));
        out.push((name.clone(), Some(got.as_str()) == want.as_str()));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requirement_fails_if_any_finding_fails() {
        let f =
            |st: &str, reqs: &[&str]| json!({"compliance": {"status": st, "requirements": reqs}});
        let s = summarize(&[
            f("Pass", &["CIS AWS 1.10", "ISO A.8.5"]),
            f("Fail", &["CIS AWS 1.10"]),
            f("Pass", &["SOC2 CC6.1"]),
        ]);
        assert_eq!(s["frameworks"]["CIS"]["requirements_failing"], 1);
        assert_eq!(s["frameworks"]["ISO 27001:2022"]["score_pct"], 100.0);
        assert_eq!(s["failing_findings"], 1);
    }

    #[test]
    fn pack_verifies_and_detects_edits() {
        let dir = std::env::temp_dir().join(format!("posture-test-{}", std::process::id()));
        let findings =
            vec![json!({"compliance": {"status": "Fail", "requirements": ["CIS AWS 2.1.4"]}})];
        collect(&findings, &dir, "t").unwrap();
        let pack = dir.join("evidence-t");
        assert!(verify(&pack).unwrap().iter().all(|(_, ok)| *ok));
        fs::write(pack.join("summary.json"), b"{}").unwrap();
        assert!(
            verify(&pack)
                .unwrap()
                .iter()
                .any(|(n, ok)| n == "summary.json" && !ok)
        );
        fs::remove_dir_all(dir).ok();
    }
}
