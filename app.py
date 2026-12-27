import os
import json
import hashlib
import tempfile

import streamlit as st
from dotenv import load_dotenv

from dashboard import (
    theme,
    compare,
    overview,
    pcap_analyzer,
    network_investigation,
    alerts_page,
    threat_intelligence,
    ai_investigator,
    reports,
    history
)

from core import packets, detect, services, store, ioc


# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

load_dotenv()

try:
    os.environ.update({
        k: str(v)
        for k, v in st.secrets.items()
        if k.isupper()
    })
except Exception:
    pass

st.set_page_config(
    page_title="NetSentry",
    page_icon="🛡️",
    layout="wide"
)

theme.apply()

S = st.session_state

NAV = {
    "Overview": "📊",
    "PCAP Analyzer": "📂",
    "Network": "🌐",
    "Packets": "📦",
    "Alerts": "🚨",
    "Intelligence": "🛰️",
    "AI Investigator": "🤖",
    "Reports": "📄",
    "Compare": "⚖️",
    "History": "🗂️",
    "Settings": "⚙️"
}


# --------------------------------------------------
# SIDEBAR
# --------------------------------------------------

st.sidebar.markdown(
    '<div class="brand">🛡️ NetSentry</div>',
    unsafe_allow_html=True
)

st.sidebar.caption("Network Threat Detection Platform")

page = st.sidebar.radio(
    "Workspace",
    list(NAV),
    format_func=lambda k: f"{NAV[k]}  {k}"
)

if "th" not in S:
    S.th = store.load_thresholds(detect.DEFAULTS)


# --------------------------------------------------
# PCAP FILE LOADING
# --------------------------------------------------

def load(data):
    with tempfile.NamedTemporaryFile(delete=False) as f:
        f.write(data)
        path = f.name

    try:
        return packets.parse(path)
    finally:
        os.unlink(path)


# --------------------------------------------------
# SETTINGS
# --------------------------------------------------

if page == "Settings":

    st.title("⚙️ Settings")

    st.subheader("Detection Thresholds")

    with st.form("thresholds"):

        cols = st.columns(2)

        new = {
            k: cols[i % 2].number_input(
                k.replace("_", " "),
                value=v,
                min_value=type(v)(0)
            )
            for i, (k, v) in enumerate(S.th.items())
        }

        if st.form_submit_button("Save Thresholds"):
            S.th = new
            store.save_thresholds(new)
            st.success("Thresholds saved successfully.")

    if st.button("Restore Defaults"):
        S.th = dict(detect.DEFAULTS)
        store.save_thresholds(S.th)
        st.rerun()

    st.subheader("API Service Status")

    for k in (
        "VIRUSTOTAL_API_KEY",
        "ABUSEIPDB_API_KEY",
        "LLM_API_KEY"
    ):
        st.write(
            k,
            "🟢 Configured" if os.getenv(k) else "🔴 Not configured"
        )

    st.stop()


# --------------------------------------------------
# HISTORY
# --------------------------------------------------

if page == "History":

    st.title("🗂️ Investigation History")
    history.render({})
    st.stop()


# --------------------------------------------------
# MAIN DASHBOARD UPLOADER
# --------------------------------------------------

# --------------------------------------------------
# PCAP ANALYZER UPLOADER
# --------------------------------------------------

if "capture_data" not in S:
    S.capture_data = None

if "capture_name" not in S:
    S.capture_name = ""

if page == "PCAP Analyzer":

    st.title("📂 PCAP Analyzer")
    st.caption("Upload and analyze network packet capture files.")

    uploaded = st.file_uploader(
        "Upload PCAP / PCAPNG File",
        type=["pcap", "pcapng"],
        key="pcap_analyzer_uploader"
    )

    if uploaded is not None:

        new_data = uploaded.getvalue()

        new_hash = hashlib.sha256(new_data).hexdigest()

        old_hash = (
            hashlib.sha256(S.capture_data).hexdigest()
            if S.capture_data is not None
            else None
        )

        if new_hash != old_hash:
            S.capture_data = new_data
            S.capture_name = uploaded.name

    if S.capture_data:
        st.success(f"Selected Capture: {S.capture_name}")
    else:
        st.info("Upload a PCAP or PCAPNG file to start analysis.")

    st.markdown("---")


# --------------------------------------------------
# SAMPLE CAPTURE
# --------------------------------------------------

sample = st.sidebar.checkbox("Use sample capture")

if sample and os.path.exists("samples/demo.pcap"):

    with open("samples/demo.pcap", "rb") as f:
        S.capture_data = f.read()

    S.capture_name = "demo.pcap"


data = S.capture_data
name = S.capture_name


# --------------------------------------------------
# OVERVIEW WITHOUT PCAP
# --------------------------------------------------

# --------------------------------------------------
# OVERVIEW WITHOUT PCAP
# --------------------------------------------------

if not data:

    if page == "Overview":
        overview.render(None)

    elif page == "PCAP Analyzer":
        st.info("Upload a PCAP file above to begin analysis.")

    else:
        st.title(page)
        st.warning(
            "No PCAP capture loaded. Go to PCAP Analyzer and upload a capture first."
        )

    st.stop()


# --------------------------------------------------
# PCAP ANALYSIS
# --------------------------------------------------

capture_hash = hashlib.sha256(data).hexdigest()

key = capture_hash + json.dumps(S.th, sort_keys=True)

if S.get("key") != key:

    with st.spinner("Parsing and analysing network traffic..."):

        df, warn = load(data)

        alerts = detect.detect(df, S.th)

    S.update(
        key=key,
        df=df,
        warn=warn,
        alerts=alerts,
        intel={},
        ioc_data=ioc.extract(df),
        ioc_results=[],
        ai=""
    )

    if len(df):

        v = detect.verdict(df, alerts)

        store.save(
            name,
            len(df),
            v[1],
            v[0],
            alerts,
            store.stats(df),
            capture_hash
        )


# --------------------------------------------------
# ANALYSIS CONTEXT
# --------------------------------------------------

df = S.df

alerts = store.restore(
    capture_hash,
    S.alerts
)

for w in S.warn:
    st.warning(w)

if df.empty:

    st.error(
        "No readable packets. The file is empty, damaged or unsupported."
    )

    st.stop()


# --------------------------------------------------
# THREAT SCORING
# --------------------------------------------------

bad = [
    i
    for i, r in S.intel.items()
    if r.get("malicious")
]

ioc_score, ioc_evidence = ioc.score(
    S.get("ioc_results", []),
    alerts
)

base_verdict, base_score, base_reason = detect.verdict(
    df,
    alerts,
    bad
)

score = max(base_score, ioc_score)

verdict, reason = ioc.verdict(
    score,
    len(df),
    S.get("ioc_results", []),
    alerts
)

if (
    not S.get("ioc_results")
    and base_verdict in (
        "MALICIOUS",
        "SUSPICIOUS",
        "INCONCLUSIVE"
    )
):
    verdict = base_verdict
    reason = base_reason


# --------------------------------------------------
# INVESTIGATION DATA
# --------------------------------------------------

ips = df.dropna(
    subset=["src", "dst"]
)

iocs = sorted(
    set(S.get("ioc_data", {}).get("ips", []))
    |
    set(S.get("ioc_data", {}).get("domains", []))
    |
    set(S.get("ioc_data", {}).get("urls", []))
)

ioc_data = S.get(
    "ioc_data",
    {
        "ips": [],
        "domains": [],
        "urls": [],
        "user_agents": []
    }
)

ioc_results = S.get("ioc_results", [])


# --------------------------------------------------
# GLOBAL DASHBOARD CONTEXT
# --------------------------------------------------

context = {
    "df": df,
    "alerts": alerts,
    "ips": ips,
    "score": score,
    "bad": bad,
    "verdict": verdict,
    "reason": reason,
    "capture": capture_hash,
    "name": name,
    "ioc_data": ioc_data,
    "ioc_results": ioc_results,
    "ioc_evidence": ioc_evidence,
    "intel": S.intel,
    "ai": S.get("ai", ""),
    "th": S.th
}

# Existing dashboard modules use globals().
context.update(globals())


# --------------------------------------------------
# THREAT BANNER
# --------------------------------------------------

theme.banner(
    verdict,
    score,
    reason
)


# --------------------------------------------------
# PAGE ROUTING
# --------------------------------------------------

PAGES = {
    "Overview": overview,
    "PCAP Analyzer": pcap_analyzer,
    "Packets": pcap_analyzer,
    "Network": network_investigation,
    "Alerts": alerts_page,
    "Intelligence": threat_intelligence,
    "AI Investigator": ai_investigator,
    "Reports": reports,
    "Compare": compare
}

st.header(page)

PAGES[page].render(context)

