"""Builds the sample compliance report (HTML) from an evidence pack: framework scores, every
requirement with its findings, the documented exceptions and the pack's SHA-256 manifest.
Usage: python scripts/report.py out/evidence-after docs/sample-compliance-report.html"""

import html
import json
import sys
from pathlib import Path

pack, out = Path(sys.argv[1]), Path(sys.argv[2])
summary = json.loads((pack / "summary.json").read_text())
manifest = json.loads((pack / "manifest.json").read_text())
findings = [json.loads(line) for line in (pack / "findings.jsonl").read_text().splitlines() if line.strip()]
failing = [f for f in findings if f["compliance"]["status"] == "Fail"]
e = html.escape

rows = "".join(
    f"<tr><td>{e(fw)}</td><td class=r>{v['requirements_passing']}</td><td class=r>{v['requirements_failing']}</td>"
    f"<td class=r><b>{v['score_pct']:.0f}%</b></td></tr>" for fw, v in summary["frameworks"].items())
reqs = "".join(
    f"<tr class={'fail' if v['fail'] else 'pass'}><td>{e(r)}</td><td class=r>{v['pass']}</td><td class=r>{v['fail']}</td>"
    f"<td>{'Fail' if v['fail'] else 'Pass'}</td></tr>" for r, v in summary["requirements"].items())
fails = "".join(
    f"<tr><td>{e(f['cloud']['provider'])}</td><td>{e(f['compliance']['control'])}</td><td>{e(f['finding_info']['title'])}</td>"
    f"<td class=mono>{e(f['resources'][0]['uid'])}</td><td>{e(f['remediation']['desc'])}</td></tr>" for f in failing)
hashes = "".join(f"<tr><td>{e(n)}</td><td class=mono>{e(h)}</td></tr>" for n, h in manifest["sha256"].items())

out.write_text(f"""<!doctype html><html lang=en><head><meta charset=utf-8><title>Compliance report (sample)</title><style>
body{{font:14px/1.5 system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;color:#111827;max-width:1000px;margin:32px auto;padding:0 24px}}
h1{{font-size:22px;margin:0}} h2{{font-size:16px;margin:28px 0 8px}} .muted{{color:#6b7280}}
table{{width:100%;border-collapse:collapse;margin:6px 0}} th,td{{text-align:left;padding:6px 8px;border-bottom:1px solid #e5e7eb;vertical-align:top}}
th{{font-size:12px;color:#6b7280;font-weight:500}} .r{{text-align:right;font-variant-numeric:tabular-nums}} .mono{{font-family:ui-monospace,monospace;font-size:12px;word-break:break-all}}
tr.fail td:last-child{{color:#b91c1c}} tr.pass td:last-child{{color:#047857}}
.banner{{border:1px solid #fcd34d;background:#fffbeb;color:#92400e;padding:8px 12px;border-radius:6px;margin:12px 0}}
</style></head><body>
<h1>Cloud compliance report</h1>
<div class=muted>Collected {e(manifest['collected_at'])} by {e(manifest['collector'])}; {summary['findings']} findings, {summary['failing_findings']} failing</div>
<div class=banner>Sample report. AWS results come from a lab account emulated with Moto after auto-remediation; Azure and Microsoft 365 results come from sample tool outputs. Not a real company's posture.</div>
<h2>Scores (a requirement passes only if every mapped finding passes)</h2>
<table><tr><th>Framework</th><th class=r>Passing</th><th class=r>Failing</th><th class=r>Score</th></tr>{rows}</table>
<h2>Open findings and remediation</h2>
<table><tr><th>Cloud</th><th>Control</th><th>Finding</th><th>Resource</th><th>How to fix</th></tr>{fails}</table>
<h2>Documented exceptions</h2>
<p>acme-public-assets: public on purpose (website assets behind CloudFront), change CHG-1042, tagged posture:exempt. Auto-remediation skips it; it stays listed as failing so the exception remains visible.</p>
<h2>Requirements</h2>
<table><tr><th>Requirement</th><th class=r>Passing findings</th><th class=r>Failing findings</th><th>Result</th></tr>{reqs}</table>
<h2>Evidence integrity (SHA-256)</h2>
<table><tr><th>File</th><th>Hash</th></tr>{hashes}</table>
<p class=muted>Verify with: posture verify &lt;pack directory&gt;</p>
</body></html>""")
print(out, len(failing), "open findings")
