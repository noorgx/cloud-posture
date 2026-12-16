"""Posture dashboard: scores per framework and cloud, the before/after timeline, failing findings,
remediation actions. Reads the OCSF lake through the same query layer Athena would serve."""

import os
import sys

import plotly.express as px
import streamlit as st

sys.path.insert(0, os.path.dirname(__file__))
import posture_lake as lake  # noqa: E402

st.set_page_config(page_title="Cloud posture", layout="wide")
PROVIDER_COLORS = {"AWS": "#E69F00", "Azure": "#0072B2", "M365": "#009E73"}


@st.cache_resource(ttl=20)
def con():
    return lake.connect(os.environ.get("LAKE_DIR"))


c = con()
st.title("Cloud security posture")
st.caption("Showcase. AWS runs live against Moto (an open source AWS emulator); Azure and Microsoft 365 come from "
           "sample tool outputs (Defender for Cloud, ScubaGear, Maester) in their published formats.")

scores = lake.scores(c)
cols = st.columns(3)
for col, fw in zip(cols, ["CIS", "ISO 27001:2022", "SOC 2"]):
    s = scores[scores.framework == fw]
    total, passing = int(s.requirements.sum()), int(s.passing.sum())
    col.metric(f"{fw}: {passing} of {total} requirements passing", f"{100 * passing / total:.0f}%" if total else "-")

left, right = st.columns([3, 2])
with left:
    fig = px.bar(scores, x="score_pct", y="framework", color="provider", barmode="group", orientation="h",
                 color_discrete_map=PROVIDER_COLORS, title="Score by framework and cloud (latest run)", range_x=[0, 100])
    fig.update_layout(height=320, xaxis_title="% of mapped requirements passing", yaxis_title="", legend_title_text="",
                      plot_bgcolor="white", margin={"l": 10, "r": 10, "t": 40, "b": 10})
    st.plotly_chart(fig, width="stretch")
with right:
    runs = lake.score_by_run(c, "AWS")
    if not runs.empty:
        runs["scan"] = runs.run.rank(method="dense").astype(int).map(lambda i: f"scan {i}")
        fig = px.line(runs, x="scan", y="score_pct", color="framework", markers=True, title="AWS before and after remediation",
                      color_discrete_sequence=["#0072B2", "#E69F00", "#009E73"])
        fig.update_layout(height=320, yaxis_range=[0, 100], yaxis_title="% passing", xaxis_title="", legend_title_text="",
                          plot_bgcolor="white", margin={"l": 10, "r": 10, "t": 40, "b": 10})
        st.plotly_chart(fig, width="stretch")

st.subheader("Failing now")
st.dataframe(lake.failing(c), hide_index=True, width="stretch", height=320)

try:
    rem = c.execute("SELECT time, control, resource, result, detail FROM remediation ORDER BY time DESC LIMIT 50").df()
    st.subheader("Auto-remediation log")
    st.dataframe(rem, hide_index=True, width="stretch", height=280)
except Exception:  # noqa: BLE001  (no remediation runs yet)
    st.info("No remediation runs yet.")
