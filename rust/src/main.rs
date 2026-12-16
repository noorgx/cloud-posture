//! posture: scan AWS, normalize other tools' findings to OCSF, collect and verify evidence packs.

mod aws;
mod evidence;
mod normalize;
mod ocsf;

use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};
use serde_json::Value;

#[derive(Parser)]
#[command(
    version,
    about = "Cloud security posture: findings in OCSF, scores, evidence"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the AWS checks (uses the standard AWS environment; AWS_ENDPOINT_URL for Moto).
    ScanAws {
        #[arg(long, default_value_t = 90)]
        max_key_age_days: i64,
        #[arg(long)]
        out: PathBuf,
        /// Also write to the lake, e.g. posture-lake/ocsf
        #[arg(long)]
        s3: Option<String>,
    },
    /// Map a tool's native output to OCSF.
    Normalize {
        #[arg(long, value_parser = ["asff", "defender", "scubagear", "maester"])]
        source: String,
        #[arg(long)]
        input: PathBuf,
        #[arg(long, default_value = "mappings/controls.json")]
        mapping: String,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        s3: Option<String>,
    },
    /// Build an evidence pack (findings, per-requirement summary, SHA-256 manifest, zip).
    Evidence {
        #[arg(long, num_args = 1..)]
        findings: Vec<PathBuf>,
        #[arg(long)]
        out_dir: PathBuf,
        #[arg(long)]
        label: String,
    },
    /// Re-hash an evidence pack directory against its manifest.
    Verify { dir: PathBuf },
}

fn read_jsonl(path: &PathBuf) -> Result<Vec<Value>> {
    Ok(std::fs::read_to_string(path)?
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?)
}

fn write_jsonl(path: &PathBuf, rows: &[Value]) -> Result<String> {
    let body: String = rows.iter().map(|r| r.to_string() + "\n").collect();
    std::fs::write(path, &body)?;
    Ok(body)
}

/// Lake layout (Athena/DuckDB partitions): <prefix>/provider=<p>/dt=<date>/<file>.jsonl
async fn upload(target: &str, provider: &str, file: &str, body: String) -> Result<String> {
    let conf = aws_config::load_from_env().await;
    let s3 = aws_sdk_s3::Client::from_conf(
        aws_sdk_s3::config::Builder::from(&conf)
            .force_path_style(true)
            .build(),
    );
    let (bucket, prefix) = target.split_once('/').unwrap_or((target, ""));
    let date = time::OffsetDateTime::now_utc().date();
    let key = format!("{prefix}/provider={provider}/dt={date}/{file}");
    s3.put_object()
        .bucket(bucket)
        .key(&key)
        .body(body.into_bytes().into())
        .content_type("application/x-ndjson")
        .send()
        .await?;
    Ok(format!("s3://{bucket}/{key}"))
}

fn counts(rows: &[Value]) -> (usize, usize) {
    (
        rows.len(),
        rows.iter()
            .filter(|r| r["compliance"]["status"] == "Fail")
            .count(),
    )
}

#[tokio::main]
async fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::ScanAws {
            max_key_age_days,
            out,
            s3,
        } => {
            let rows = aws::scan(max_key_age_days).await?;
            let body = write_jsonl(&out, &rows)?;
            let (n, fail) = counts(&rows);
            println!(
                "aws: {n} findings, {fail} failing, {} controls -> {}",
                aws::CONTROLS.len(),
                out.display()
            );
            if let Some(t) = s3 {
                let stamp = time::OffsetDateTime::now_utc().unix_timestamp();
                println!(
                    "lake: {}",
                    upload(&t, "aws", &format!("scan-{stamp}.jsonl"), body).await?
                );
            }
        }
        Cmd::Normalize {
            source,
            input,
            mapping,
            out,
            s3,
        } => {
            let doc: Value = serde_json::from_str(&std::fs::read_to_string(&input)?)?;
            let rows = normalize::run(&source, &doc, &normalize::Mapping::load(&mapping)?)?;
            let body = write_jsonl(&out, &rows)?;
            let (n, fail) = counts(&rows);
            println!(
                "{source}: {n} findings, {fail} failing -> {}",
                out.display()
            );
            if let Some(t) = s3 {
                let provider = rows
                    .first()
                    .and_then(|r| r["cloud"]["provider"].as_str())
                    .unwrap_or("unknown")
                    .to_lowercase();
                println!(
                    "lake: {}",
                    upload(&t, &provider, &format!("{source}.jsonl"), body).await?
                );
            }
        }
        Cmd::Evidence {
            findings,
            out_dir,
            label,
        } => {
            let mut rows = Vec::new();
            for f in &findings {
                rows.extend(read_jsonl(f)?);
            }
            let r = evidence::collect(&rows, &out_dir, &label)?;
            println!("{}", serde_json::to_string_pretty(&r)?);
        }
        Cmd::Verify { dir } => {
            let results = evidence::verify(&dir)?;
            for (name, ok) in &results {
                println!("{} {name}", if *ok { "OK " } else { "BAD" });
            }
            if results.iter().any(|(_, ok)| !ok) {
                std::process::exit(1);
            }
        }
    }
    Ok(())
}
