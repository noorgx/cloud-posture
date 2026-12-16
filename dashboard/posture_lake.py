"""The query layer over the OCSF lake. Athena in production; DuckDB locally on the same JSON files
(downloaded from S3, or read from a folder). A requirement passes only if every finding mapped to it passes."""

import os
import tempfile

import boto3
import duckdb

BUCKET = os.environ.get("LAKE_BUCKET", "posture-lake")


def sync(local_dir: str) -> str:
    """Copy the lake's ocsf/ and remediation/ prefixes to a folder (Moto or AWS, per AWS_ENDPOINT_URL)."""
    s3 = boto3.client("s3")
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=BUCKET):
        for obj in page.get("Contents", []):
            path = os.path.join(local_dir, obj["Key"])
            os.makedirs(os.path.dirname(path), exist_ok=True)
            s3.download_file(BUCKET, obj["Key"], path)
    return local_dir


def connect(local_dir: str | None = None) -> duckdb.DuckDBPyConnection:
    root = local_dir or sync(tempfile.mkdtemp(prefix="lake-"))
    con = duckdb.connect()
    con.execute(f"""
        CREATE VIEW findings AS
        SELECT *, regexp_extract(filename, 'provider=([a-z0-9]+)', 1) AS lake_provider,
               regexp_extract(filename, '([^/\\\\]+)\\.jsonl$', 1) AS run
        FROM read_json_auto('{root}/ocsf/**/*.jsonl', filename = true, union_by_name = true, format = 'newline_delimited')""")
    rem = os.path.join(root, "remediation")
    if os.path.isdir(rem):
        con.execute(f"CREATE VIEW remediation AS SELECT * FROM read_json_auto('{rem}/**/*.jsonl', format = 'newline_delimited')")
    con.execute("""
        CREATE VIEW requirement_results AS
        SELECT run, cloud.provider AS provider, metadata.product.name AS source, req AS requirement,
               CASE WHEN req LIKE 'CIS%' THEN 'CIS' WHEN req LIKE 'ISO%' THEN 'ISO 27001:2022' ELSE 'SOC 2' END AS framework,
               bool_and(compliance.status = 'Pass') AS passing, count(*) AS findings,
               count(*) FILTER (WHERE compliance.status = 'Fail') AS failing
        FROM findings, unnest(compliance.requirements) AS t(req)
        GROUP BY ALL""")
    return con


# Latest run per cloud and source tool: the current state (each tool reports on its own cadence).
LATEST = """
WITH latest AS (SELECT provider, source, max(run) AS run FROM requirement_results GROUP BY provider, source)
SELECT r.* FROM requirement_results r JOIN latest USING (provider, source, run)"""


def scores(con, scope: str = LATEST):
    # One verdict per requirement and cloud across every source: it passes only if all sources pass.
    return con.execute(f"""
        WITH req AS (SELECT framework, provider, requirement, bool_and(passing) AS passing FROM ({scope}) GROUP BY ALL)
        SELECT framework, provider, count(*) AS requirements, count(*) FILTER (WHERE passing) AS passing,
               round(100.0 * count(*) FILTER (WHERE passing) / count(*), 1) AS score_pct
        FROM req GROUP BY ALL ORDER BY framework, provider""").df()


def score_by_run(con, provider: str = "AWS"):
    return con.execute("""
        SELECT run, framework, round(100.0 * count(*) FILTER (WHERE passing) / count(*), 1) AS score_pct,
               sum(failing) AS failing_findings
        FROM requirement_results WHERE provider = ? AND source = 'cloud-posture scanner'
        GROUP BY ALL ORDER BY run, framework""", [provider]).df()


def failing(con):
    return con.execute("""
        WITH latest AS (SELECT cloud.provider AS p, metadata.product.name AS s, max(run) AS run FROM findings GROUP BY 1, 2)
        SELECT cloud.provider AS provider, metadata.product.name AS source, compliance.control AS control,
               finding_info.title AS title, resources[1].uid AS resource, severity_id
        FROM findings f JOIN latest l ON f.cloud.provider = l.p AND f.metadata.product.name = l.s AND f.run = l.run
        WHERE compliance.status = 'Fail' ORDER BY severity_id DESC, provider, control""").df()
