import pandas as pd
import plotly.express as px
import streamlit as st

from dashboard.theme import cards
from core import detect
from dashboard.charts import top, graph


def render(c=None):

    st.markdown("## 🛡️ NetSentry")
    st.caption("Automated PCAP Threat Detection & Network Investigation Platform")

    if c is None:
        st.markdown("---")

        st.markdown("""
        ### Project Overview

        NetSentry is a network security investigation platform
        designed to analyse PCAP and PCAPNG network traffic captures.

        It helps security analysts inspect network packets, identify
        suspicious communication, extract Indicators of Compromise
        (IOCs), investigate threat intelligence and generate
        security investigation reports.
        """)

        st.markdown("### Core Capabilities")

        items = [
            ("📂 PCAP Analysis", "Upload and investigate PCAP/PCAPNG traffic."),
            ("📦 Packet Inspection", "Inspect source, destination, protocol and ports."),
            ("🔍 IOC Extraction", "Extract IP addresses, domains and URLs."),
            ("🚨 Threat Detection", "Identify suspicious network activities."),
            ("🛰️ Threat Intelligence", "Check indicators using external intelligence APIs."),
            ("📊 Risk Scoring", "Calculate investigation risk scores."),
            ("🤖 AI Investigation", "AI-assisted investigation when LLM API is configured."),
            ("📄 Reports", "Generate investigation reports."),
            ("🗂️ History", "Review previous investigations."),
            ("⚖️ Compare", "Compare network capture investigations.")
        ]

        cols = st.columns(2)

        for i, (title, description) in enumerate(items):
            with cols[i % 2]:
                st.markdown(
                    f"""
                    <div style="
                        padding:16px;
                        margin:7px 0;
                        border:1px solid #64748b55;
                        border-radius:10px;
                        min-height:105px;">
                        <h4>{title}</h4>
                        <p>{description}</p>
                    </div>
                    """,
                    unsafe_allow_html=True
                )

        st.markdown("### Investigation Workflow")

        st.markdown("""
        1. Upload a PCAP/PCAPNG capture.
        2. Parse network packets.
        3. Extract network indicators.
        4. Detect suspicious traffic patterns.
        5. Perform threat intelligence lookups.
        6. Calculate risk score and final verdict.
        7. Investigate findings and generate reports.
        """)

        st.markdown("### Technology Stack")

        st.markdown("""
        - Python
        - Streamlit
        - Scapy
        - Pandas
        - Plotly
        - SQLite
        - Threat Intelligence APIs
        - LLM API integration
        """)

        st.info("Upload a network capture above to begin an investigation.")
        return

    df = c["df"]
    alerts = c["alerts"]
    ips = c["ips"]
    score = c["score"]
    bad = c["bad"]

    st.markdown("### Investigation Overview")

    vals = {
        "Total Packets": len(df),
        "Source IPs": df.src.nunique(),
        "Destination IPs": df.dst.nunique(),
        "Protocols": df.proto.nunique(),
        "Suspicious Packets": len(alerts),
        "Malicious IPs": len(bad),
        "Critical Alerts": sum(a["severity"] == "Critical" for a in alerts),
        "Threat Score": f"{score}/100"
    }

    cards(vals)

    a, b = st.columns(2)

    a.plotly_chart(
        px.pie(df, names="proto", hole=.6, title="Protocol Distribution"),
        width="stretch"
    )

    tl = pd.to_datetime(df.time, unit="s").dt.floor("s").value_counts().sort_index()

    b.plotly_chart(
        px.area(x=tl.index, y=tl.values, title="Network Traffic Timeline"),
        width="stretch"
    )

    with a:
        top(ips, "src", "Top Source IPs")

    with b:
        top(ips, "dst", "Top Destination IPs")

    a.plotly_chart(
        px.bar(
            df[df.dport.isin(list(detect.RISKY) + detect.AUTH)].dport.astype(str).value_counts(),
            title="Sensitive Port Activity"
        ),
        width="stretch"
    )

    b.plotly_chart(
        px.bar(
            df[df.proto.isin(["TCP", "UDP"])].proto.value_counts(),
            title="TCP vs UDP"
        ),
        width="stretch"
    )

    if alerts:
        a.plotly_chart(
            px.pie(pd.DataFrame(alerts), names="severity", title="Alert Severity"),
            width="stretch"
        )

    graph(ips)
