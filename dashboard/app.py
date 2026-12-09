import json
from pathlib import Path

import pandas as pd
import streamlit as st

UNIFIED = Path(__file__).resolve().parent.parent / "logs" / "unified.jsonl"

st.set_page_config(page_title="OT/ICS Monitor", layout="wide")
st.title("OT/ICS Modbus Monitor")


@st.cache_data(ttl=3)
def load():
    rows = []
    if UNIFIED.exists():
        for line in UNIFIED.read_text(encoding="utf-8").splitlines():
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    df = pd.DataFrame(rows)
    if df.empty:
        return df
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df["technique"] = df["mitre"].apply(
        lambda m: ", ".join(f"{t['id']} {t['name']}" for t in m) or "untagged"
    )
    return df


df = load()
if df.empty:
    st.info("No events yet. Run: python correlator\\correlator.py --follow")
    st.stop()

# Sidebar filters
st.sidebar.header("Filters")
sources = st.sidebar.multiselect("Source", sorted(df["source"].unique()),
                                 default=sorted(df["source"].unique()))
sevs = st.sidebar.multiselect("Severity", ["high", "medium", "low"],
                              default=["high", "medium", "low"])
view = df[df["source"].isin(sources) & df["severity"].isin(sevs)]

# Headline numbers
c1, c2, c3, c4 = st.columns(4)
c1.metric("Total events", len(view))
c2.metric("High severity", int((view["severity"] == "high").sum()))
c3.metric("Distinct sources (IPs)", view["src_ip"].nunique())
c4.metric("Techniques seen", view["technique"].nunique())

left, right = st.columns(2)
with left:
    st.subheader("Events by MITRE ATT&CK for ICS technique")
    st.bar_chart(view["technique"].value_counts())
with right:
    st.subheader("Events by source IP")
    st.bar_chart(view["src_ip"].value_counts())

st.subheader("Timeline")
timeline = (view.set_index("timestamp").groupby("source")
            .resample("1min").size().unstack(0).fillna(0))
st.line_chart(timeline)

st.subheader("Event log")
cols = ["timestamp", "source", "severity", "rule", "src_ip", "dst_ip",
        "technique", "message"]
st.dataframe(view.sort_values("timestamp", ascending=False)[cols],
             use_container_width=True, hide_index=True)

st.caption("Auto-refresh: use the menu (top right) > Rerun, or enable "
           "'Run on save'. Data from logs/unified.jsonl.")