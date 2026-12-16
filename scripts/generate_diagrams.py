"""Writes docs/diagrams/architecture.drawio (9 pages). Run: python scripts/generate_diagrams.py
Export: draw.io -x -f png -p <page, from 1> -o docs/diagrams/<n>.png docs/diagrams/architecture.drawio
"""

import pathlib
from xml.sax.saxutils import escape

OUT = pathlib.Path(__file__).resolve().parent.parent / "docs" / "diagrams" / "architecture.drawio"

# One color meaning on every page
OURS = "#1971C2"  # built in this repo
EXT = "#E8590C"  # outside systems and people's tools
DATA = "#2B8A3E"  # data stores, queues, caches
INFRA = "#495057"  # hosting, CI, network
RED = "#C92A2A"  # failure path
GREY = "#868E96"
FILL = {OURS: "#E7F5FF", EXT: "#FFF4E6", DATA: "#EBFBEE", INFRA: "#F1F3F5", RED: "#FFF5F5"}

# AWS architecture icon colors (official categories)
AWS_COMPUTE = "#ED7100"
AWS_DB = "#C925D1"
AWS_STORAGE = "#7AA116"
AWS_NET = "#8C4FFF"
AWS_SEC = "#DD344C"
AWS_MGMT = "#E7157B"
AWS_APP = "#E7157B"


class Page:
    def __init__(self, key, name, w=1500, h=900):
        self.key, self.name, self.w, self.h = key, name, w, h
        self.cells, self.n = [], 1

    def id(self):
        self.n += 1
        return f"{self.key}{self.n}"

    def add(self, style, value="", x=0, y=0, w=120, h=60, parent="1", edge=False, src=None, tgt=None, points=None):
        cid = self.id()
        a = f'id="{cid}" value="{escape(value, {chr(34): "&quot;"})}" style="{style}" parent="{parent}"'
        if edge:
            a += ' edge="1"' + (f' source="{src}"' if src else "") + (f' target="{tgt}"' if tgt else "")
            pts = ""
            if points:
                pts = '<Array as="points">' + "".join(f'<mxPoint x="{px}" y="{py}"/>' for px, py in points) + "</Array>"
            geo = f'<mxGeometry relative="1" as="geometry">{pts}</mxGeometry>'
        else:
            a += ' vertex="1"'
            geo = f'<mxGeometry x="{x}" y="{y}" width="{w}" height="{h}" as="geometry"/>'
        self.cells.append(f"<mxCell {a}>{geo}</mxCell>")
        return cid

    def title(self, text, sub=""):
        self.add("text;html=1;fontSize=20;fontStyle=1;align=left;verticalAlign=middle;", text, 40, 16, 1000, 32)
        if sub:
            self.add(
                "text;html=1;fontSize=12;fontColor=#495057;align=left;verticalAlign=middle;", sub, 40, 46, 1300, 22
            )

    def box(self, label, x, y, w, h, color, bold=False, size=12):
        return self.add(
            f"rounded=1;arcSize=8;html=1;whiteSpace=wrap;fillColor={FILL.get(color, '#FFFFFF')};strokeColor={color};"
            f"strokeWidth=1.5;fontSize={size};{'fontStyle=1;' if bold else ''}",
            label,
            x,
            y,
            w,
            h,
        )

    def db(self, label, x, y, w=120, h=74, color=DATA):
        return self.add(
            f"shape=cylinder3;boundedLbl=1;backgroundOutline=1;size=10;html=1;whiteSpace=wrap;fillColor={FILL[color]};"
            f"strokeColor={color};strokeWidth=1.5;fontSize=11;",
            label,
            x,
            y,
            w,
            h,
        )

    def queue(self, label, x, y, w=150, h=48):
        return self.add(
            f"shape=mxgraph.basic.layered_rect;dx=8;html=1;whiteSpace=wrap;fillColor={FILL[DATA]};strokeColor={DATA};"
            "strokeWidth=1.5;fontSize=11;",
            label,
            x,
            y,
            w,
            h,
        )

    def redis(self, label, x, y, size=54):
        # Official Redis logo shape from the draw.io "mscae" / "cisco" set is not stable; use the AWS ElastiCache icon.
        return self.aws("elasticache_for_redis", label, x, y, AWS_DB, size)

    def group(self, label, x, y, w, h, color, dashed=True):
        return self.add(
            f"rounded=1;arcSize=3;html=1;fillColor=none;{'dashed=1;' if dashed else ''}strokeColor={color};strokeWidth=2;"
            f"verticalAlign=top;align=left;spacingLeft=10;spacingTop=4;fontStyle=1;fontColor={color};fontSize=12;",
            label,
            x,
            y,
            w,
            h,
        )

    def aws_group(self, kind, label, x, y, w, h, stroke, dashed=False):
        icons = {
            "cloud": "group_aws_cloud_alt",
            "region": "group_region",
            "vpc": "group_vpc2",
            "public": "group_security_group",
            "private": "group_security_group",
            "az": None,
        }
        icon = icons.get(kind)
        style = (
            f"points=[];outlineConnect=0;html=1;whiteSpace=wrap;fontSize=12;fontStyle=1;container=1;collapsible=0;"
            f"recursiveResize=0;shape=mxgraph.aws4.group;grIcon=mxgraph.aws4.{icon};strokeColor={stroke};fillColor=none;"
            f"verticalAlign=top;align=left;spacingLeft=30;fontColor={stroke};{'dashed=1;' if dashed else 'dashed=0;'}"
            if icon
            else f"rounded=0;html=1;fillColor=none;dashed=1;strokeColor={stroke};verticalAlign=top;align=center;fontColor={stroke};fontSize=12;fontStyle=1;"
        )
        return self.add(style, label, x, y, w, h)

    def aws(self, res, label, x, y, color, size=54):
        return self.add(
            f"sketch=0;outlineConnect=0;fontColor=#232F3E;gradientColor=none;fillColor={color};strokeColor=#ffffff;dashed=0;"
            f"verticalLabelPosition=bottom;verticalAlign=top;align=center;html=1;fontSize=11;fontStyle=0;aspect=fixed;"
            f"shape=mxgraph.aws4.resourceIcon;resIcon=mxgraph.aws4.{res};labelBackgroundColor=#FFFFFF;",
            label,
            x,
            y,
            size,
            size,
        )

    def person(self, label, x, y):
        return self.add(
            "shape=umlActor;verticalLabelPosition=bottom;verticalAlign=top;html=1;outlineConnect=0;fontSize=12;"
            "strokeColor=#343A40;fillColor=#FFFFFF;",
            label,
            x,
            y,
            30,
            56,
        )

    def arrow(self, s, t, label="", color=GREY, dashed=False, points=None, both=False):
        return self.add(
            f"edgeStyle=orthogonalEdgeStyle;rounded=1;html=1;endArrow=block;endFill=1;strokeColor={color};strokeWidth=1.5;"
            f"fontSize=10;labelBackgroundColor=#FFFFFF;{'dashed=1;' if dashed else ''}{'startArrow=block;startFill=1;' if both else ''}",
            label,
            edge=True,
            src=s,
            tgt=t,
            points=points,
        )

    def line(self, s, t, label=""):
        return self.add(
            f"endArrow=none;html=1;strokeColor={GREY};fontSize=10;labelBackgroundColor=#FFFFFF;",
            label,
            edge=True,
            src=s,
            tgt=t,
        )

    def text(self, label, x, y, w=300, h=24, size=11, bold=False, color="#212529", align="left"):
        return self.add(
            f"text;html=1;whiteSpace=wrap;align={align};verticalAlign=middle;fontSize={size};fontColor={color};"
            f"{'fontStyle=1;' if bold else ''}",
            label,
            x,
            y,
            w,
            h,
        )

    def legend(self, x, y):
        self.text("Legend", x, y, 120, 20, 12, True)
        for i, (c, t) in enumerate(
            [
                (OURS, "Built in this repo"),
                (EXT, "Outside system / user tool"),
                (DATA, "Data store / queue / cache"),
                (INFRA, "Hosting / CI / network"),
                (RED, "Failure path"),
            ]
        ):
            self.add(
                f"rounded=1;html=1;fillColor={FILL[c]};strokeColor={c};strokeWidth=1.5;", "", x, y + 26 + i * 22, 16, 14
            )
            self.text(t, x + 24, y + 21 + i * 22, 190, 22, 11)

    def table(self, title, fields, x, y, color=DATA, w=240):
        h = 26 + 16 * len(fields)
        cid = self.add(
            f"swimlane;fontStyle=1;startSize=26;fillColor={FILL.get(color, '#fff')};strokeColor={color};html=1;fontSize=12;",
            title,
            x,
            y,
            w,
            h,
        )
        self.add(
            "text;html=1;align=left;verticalAlign=top;spacingLeft=6;fontSize=10;whiteSpace=wrap;",
            "<br>".join(fields),
            0,
            26,
            w,
            h - 26,
            parent=cid,
        )
        return cid

    def az(self, path, label, x, y, size=50):
        return self.add(
            f"image;aspect=fixed;html=1;points=[];align=center;fontSize=11;image=img/lib/azure2/{path}.svg;"
            "verticalLabelPosition=bottom;verticalAlign=top;labelBackgroundColor=#FFFFFF;",
            label,
            x,
            y,
            size,
            size,
        )

    def phone(self, label, x, y, color=OURS):
        return self.add(
            f"shape=mxgraph.android.phone2;strokeWidth=2;html=1;fillColor={FILL[color]};strokeColor={color};"
            "verticalLabelPosition=bottom;verticalAlign=top;fontSize=11;whiteSpace=wrap;",
            label,
            x,
            y,
            50,
            90,
        )

    def state(self, label, x, y, color=OURS, w=150, h=50):
        return self.add(
            f"rounded=1;arcSize=30;html=1;whiteSpace=wrap;fillColor={FILL[color]};strokeColor={color};fontSize=11;",
            label,
            x,
            y,
            w,
            h,
        )

    def dot(self, x, y):
        return self.add("ellipse;html=1;fillColor=#212529;strokeColor=none;", "", x, y, 20, 20)

    def xml(self):
        edges = [c for c in self.cells if 'edge="1"' in c]
        others = [c for c in self.cells if 'edge="1"' not in c]
        body = '<mxCell id="0"/><mxCell id="1" parent="0"/>' + "".join(edges + others)
        return (
            f'<diagram id="{self.key}" name="{escape(self.name)}"><mxGraphModel dx="{self.w}" dy="{self.h}" grid="1" gridSize="10" '
            f'guides="1" tooltips="1" connect="1" arrows="1" fold="1" page="1" pageScale="1" pageWidth="{self.w}" '
            f'pageHeight="{self.h}" math="0" shadow="0"><root>{body}</root></mxGraphModel></diagram>'
        )


pages = []


def msg(p, xs, a, b, label, y, color="#212529"):
    p.add(
        f"endArrow=block;endFill=1;html=1;strokeColor={color};fontSize=10;labelBackgroundColor=#FFFFFF;verticalAlign=bottom;fontColor={color};",
        label,
        edge=True,
    )
    p.cells[-1] = p.cells[-1].replace(
        '<mxGeometry relative="1" as="geometry"></mxGeometry>',
        f'<mxGeometry relative="1" as="geometry"><mxPoint x="{xs[a]}" y="{y}" as="sourcePoint"/><mxPoint x="{xs[b]}" y="{y}" as="targetPoint"/></mxGeometry>'
        if a != b
        # A call to itself: a short loop to the right of the lifeline.
        else f'<mxGeometry relative="1" as="geometry"><mxPoint x="{xs[a]}" y="{y - 8}" as="sourcePoint"/><mxPoint x="{xs[a]}" y="{y + 8}" as="targetPoint"/>'
        f'<Array as="points"><mxPoint x="{xs[a] + 40}" y="{y - 8}"/><mxPoint x="{xs[a] + 40}" y="{y + 8}"/></Array></mxGeometry>',
    )


def lifelines(p, cols, top=90, gap=270, x0=60, height=780):
    xs = []
    for i, (n, c) in enumerate(cols):
        x = x0 + i * gap
        xs.append(x + 90)
        p.box(f"<b>{n}</b>", x, top, 180, 40, c)
        p.add(
            f"line;strokeWidth=1;direction=south;html=1;dashed=1;strokeColor={GREY};", "", x + 89, top + 40, 2, height
        )
    return xs



# ---------- 1. Context ----------
p = Page("ctx", "1 System context", 1400, 660)
p.title("System context", "One posture view over AWS, Azure and Microsoft 365, with auto-fixes and audit evidence")
aws = p.box("AWS accounts<br>(Security Hub, Config, APIs)", 60, 120, 230, 60, EXT)
az = p.box("Azure subscriptions<br>(Defender for Cloud, Policy)", 60, 270, 230, 60, EXT)
m365 = p.box("Microsoft 365 tenant<br>(ScubaGear, Maester)", 60, 420, 230, 60, EXT)
sys_ = p.box("<b>Cloud posture platform</b><br>OCSF lake, scores, auto-fix,<br>evidence packs", 540, 250, 280, 110, OURS, size=13)
sec = p.person("Security team", 1100, 140)
aud = p.person("Auditor", 1100, 400)
p.arrow(aws, sys_, "findings, config")
p.arrow(az, sys_, "assessments")
p.arrow(m365, sys_, "baseline results")
p.arrow(sys_, aws, "fixes (Lambda)", dashed=True, points=[(680, 150)])
p.arrow(sys_, sec, "scores, failing, actions")
p.arrow(sys_, aud, "evidence pack + report")
pages.append(p)

# ---------- 2. Containers ----------
p = Page("cont", "2 Containers", 1600, 820)
p.title("Containers", "Rust for the scanner, normalizer and evidence CLI; Python for the remediation handlers")
src = p.box("AWS APIs<br>(Moto locally)", 40, 140, 190, 60, EXT)
tools = p.box("Tool outputs<br>ASFF, Defender, ScubaGear, Maester", 40, 330, 210, 70, EXT)
scan = p.box("<b>posture scan-aws</b> (Rust)<br>10 CIS checks, pass + fail", 340, 130, 220, 80, OURS)
norm = p.box("<b>posture normalize</b> (Rust)<br>4 sources -> OCSF 2003", 340, 330, 220, 80, OURS)
lake = p.db("S3 lake<br>ocsf/provider=/dt=<br>remediation/", 680, 220, 160, 110)
q = p.box("<b>Query layer</b><br>Athena (DuckDB locally)<br>requirement results", 940, 230, 210, 80, OURS)
dash = p.box("<b>Dashboard</b><br>scores, timeline,<br>failing, actions", 1250, 230, 200, 80, OURS)
rem = p.box("<b>Remediation</b> (Python)<br>Lambda handlers,<br>exempt tags, dry run", 340, 560, 220, 80, OURS)
ev = p.box("<b>posture evidence</b> (Rust)<br>findings, summary,<br>SHA-256 manifest, zip", 940, 470, 210, 80, OURS)
mapf = p.box("mappings/controls.json<br>CIS, ISO 27001, SOC 2", 680, 470, 180, 60, DATA)
p.arrow(src, scan, "")
p.arrow(tools, norm, "")
p.arrow(scan, lake, "JSONL", color=DATA)
p.arrow(norm, lake, "JSONL", color=DATA)
p.arrow(mapf, norm, "", color=DATA, points=[(770, 440), (450, 440)])
p.arrow(lake, q, "", color=DATA)
p.arrow(q, dash, "")
p.arrow(rem, src, "fix", color=RED, points=[(135, 600)])
p.arrow(rem, lake, "actions", color=DATA, points=[(760, 600)])
p.arrow(lake, ev, "", color=DATA, points=[(760, 420), (1045, 420)])
pages.append(p)

# ---------- 3. Deployment ----------
p = Page("dep", "3 Deployment", 1500, 780)
p.title("Deployment", "guardrails/aws and guardrails/azure (Terraform): preventive, detective, corrective")
p.aws_group("cloud", "AWS Organization", 40, 100, 760, 640, AWS_NET)
p.aws("organizations", "SCP guardrails<br>(attached to OUs)", 90, 160, AWS_MGMT)
p.aws("cloudtrail", "organization trail", 260, 160, AWS_MGMT)
p.aws("config", "CIS conformance pack", 430, 160, AWS_MGMT)
p.aws("security_hub", "Security Hub (ASFF)", 600, 160, AWS_SEC)
p.aws("eventbridge", "EventBridge rules<br>+ 15 min sweep", 90, 360, AWS_APP)
p.aws("lambda_function", "posture-remediation<br>(handlers.py)", 300, 360, AWS_COMPUTE)
p.aws("s3", "S3 lake (OCSF)", 510, 360, AWS_STORAGE)
p.aws("athena", "Athena", 680, 360, AWS_APP)
p.aws("fargate", "scanner / normalizer<br>(scheduled task)", 300, 560, AWS_COMPUTE)
p.group("Azure: landing-zone management group", 860, 100, 600, 380, "#0078D4")
p.az("management_governance/Policy", "Azure Policy<br>deny public blob, mgmt ports", 900, 170)
p.box("Microsoft Defender<br>for Cloud", 1120, 175, 170, 54, EXT)
p.az("integration/Logic_Apps", "Logic App (managed identity)<br>close public storage", 1020, 330)
p.box("Microsoft 365 tenant<br>ScubaGear + Maester (scheduled)", 900, 560, 260, 60, EXT)
pages.append(p)

# ---------- 4. Data flow ----------
p = Page("df", "4 Data flow", 1600, 560)
p.title("Data flow", "Every result, pass or fail, becomes an OCSF finding with framework requirements")
steps = [("APIs and tool outputs", EXT), ("scan / normalize", OURS), ("OCSF 2003 JSONL<br>+ requirements", DATA), ("S3 lake<br>provider/dt partitions", DATA),
         ("requirement passes only if<br>every finding passes", OURS), ("scores per framework<br>and cloud", OURS), ("evidence pack<br>SHA-256 manifest", OURS)]
prev = None
for i, (t, c) in enumerate(steps):
    b = p.box(t, 30 + i * 220, 170, 190, 70, c)
    if prev:
        p.arrow(prev, b, "")
    prev = b
fix = p.box("remediation handlers<br>-> fix -> next scan passes", 470, 340, 230, 60, RED)
p.text("failing findings feed the fixes; the next scan shows the change", 760, 355, 420)
pages.append(p)

# ---------- 5. Sequence ----------
p = Page("seq", "5 Sequence", 1800, 860)
p.title("Sequence: detect, fix, prove (with failure paths)")
xs = lifelines(p, [("Engineer", EXT), ("AWS API", EXT), ("eventbridge", EXT), ("Lambda handler", OURS), ("Scanner", OURS), ("S3 lake", DATA), ("Auditor", EXT)], gap=245, height=720)
y = 160
for a, b, label in [(0, 1, "AuthorizeSecurityGroupIngress 0.0.0.0/0:22"), (1, 2, "CloudTrail event"), (2, 3, "invoke {handler: security_groups}"),
                    (3, 1, "RevokeSecurityGroupIngress"), (3, 5, "action: fixed"), (4, 1, "scheduled scan"), (4, 5, "findings (now Pass)"),
                    (6, 5, "evidence pack: findings, summary, manifest"), (6, 6, "re-hash files = manifest")]:
    msg(p, xs, a, b, label, y)
    y += 44
y += 10
p.text("<b>Failure paths</b>", 60, y, 300, 24, color=RED)
for a, b, label in [(3, 5, "tagged posture:exempt -> skipped, logged, finding stays Fail"), (2, 3, "missed event -> 15 min sweep fixes it"),
                    (6, 6, "edited file -> hash mismatch -> pack rejected")]:
    y += 38
    msg(p, xs, a, b, label, y, RED)
pages.append(p)

# ---------- 6. Use cases ----------
p = Page("uc", "6 Use cases", 1300, 620)
p.title("Use cases")
sec = p.person("Security engineer", 80, 170)
aud = p.person("Auditor", 1150, 300)
ops = p.person("Platform owner", 80, 430)
p.group("Cloud posture platform", 300, 90, 700, 500, OURS)
uc = {}
for i, (k, label) in enumerate([("score", "See scores per framework"), ("fail", "Review failing findings"), ("fix", "Auto-fix common issues"),
                                ("exempt", "Record an exception"), ("evidence", "Collect evidence pack"), ("verify", "Verify evidence integrity"),
                                ("guard", "Keep fixes in place (guardrails)")]):
    uc[k] = p.add("ellipse;whiteSpace=wrap;html=1;fillColor=#E7F5FF;strokeColor=#1971C2;fontSize=12;", label,
                  420 + (i % 2) * 260, 130 + (i // 2) * 115, 220, 56)
for k in ("score", "fail", "fix", "exempt"):
    p.line(sec, uc[k])
for k in ("evidence", "verify"):
    p.line(aud, uc[k])
p.line(ops, uc["guard"])
pages.append(p)

# ---------- 7. Modules ----------
p = Page("mod", "7 Modules", 1400, 560)
p.title("Modules")
m = {}
for k, label, x, y, c in [("main", "rust/src/main.rs<br>CLI", 560, 110, OURS), ("aws", "aws.rs<br>10 checks", 260, 270, OURS), ("norm", "normalize.rs<br>4 sources", 560, 270, OURS),
                          ("ev", "evidence.rs<br>pack, verify", 860, 270, OURS), ("ocsf", "ocsf.rs<br>finding shape", 410, 430, OURS), ("map", "mappings/controls.json", 710, 430, DATA),
                          ("h", "remediation/handlers.py", 1100, 110, OURS), ("lake", "lake/posture_lake.py<br>SQL", 1100, 270, OURS)]:
    m[k] = p.box(label, x, y, 200, 60, c)
for a_, b_ in [("main", "aws"), ("main", "norm"), ("main", "ev"), ("aws", "ocsf"), ("norm", "ocsf"), ("norm", "map")]:
    p.arrow(m[a_], m[b_], "")
pages.append(p)

# ---------- 8. Data model ----------
p = Page("erd", "8 Data model", 1500, 600)
p.title("Data model (OCSF 1.3 Compliance Finding, class 2003)")
p.table("finding", ["class_uid 2003, type_uid 200301", "time, severity_id, status_id", "finding_info {uid, title, desc}", "compliance {control, status, requirements[]}", "resources[] {uid, type, region}", "cloud {provider, account.uid, region}", "metadata {version, product.name}"], 60, 100, w=330)
p.table("remediation action", ["time", "control", "resource", "result (fixed, quarantined, skipped_exempt)", "detail, dry_run"], 470, 100, color=RED, w=300)
p.table("evidence pack", ["findings.jsonl", "summary.json (per requirement)", "manifest.json {collected_at, sha256{}}"], 850, 100, w=300)
p.table("controls.json", ["source control id", "cis", "iso[]", "soc2[]"], 470, 360, color=DATA)
pages.append(p)

# ---------- 9. State machines ----------
p = Page("st", "9 State machines", 1400, 560)
p.title("State machines", "A misconfiguration, and an evidence pack")
s0 = p.dot(40, 165)
cr = p.state("created (drift)", 90, 150)
de = p.state("detected (Fail)", 300, 150, RED)
fx = p.state("fixed", 520, 100, DATA)
ex = p.state("exempt (skipped, still Fail)", 520, 220)
ps = p.state("Pass on next scan", 760, 100, DATA)
p.arrow(s0, cr, "")
p.arrow(cr, de, "event or sweep")
p.arrow(de, fx, "handler")
p.arrow(de, ex, "posture:exempt tag")
p.arrow(fx, ps, "rescan")
p.arrow(ps, cr, "drift again; guardrail may deny", dashed=True, points=[(835, 60), (165, 60)])
t0 = p.dot(40, 425)
co = p.state("collected", 90, 410)
ve = p.state("verified", 320, 360, DATA)
rj = p.state("rejected (hash mismatch)", 320, 470, RED)
p.arrow(t0, co, "")
p.arrow(co, ve, "hashes match")
p.arrow(co, rj, "file edited")
pages.append(p)

OUT.parent.mkdir(parents=True, exist_ok=True)
OUT.write_text('<mxfile host="generate_diagrams.py">' + "".join(pg.xml() for pg in pages) + "</mxfile>\n", encoding="utf-8")
print(f"{OUT}: {len(pages)} pages")
