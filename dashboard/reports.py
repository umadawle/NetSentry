import pandas as pd
import streamlit as st

from core import store

S = st.session_state


def render(c):

    df = c["df"]
    alerts = c["alerts"]
    name = c["name"]
    verdict = c["verdict"]
    score = c["score"]
    reason = c["reason"]
    iocs = c["iocs"]

    st.title("📄 Security Reports")
    st.caption("Download PCAP analysis reports and IOC information.")

    # PDF Report
    st.markdown("### 📥 PDF Security Report")

    try:
        pdf_data = store.pdf(
            name, df, alerts, verdict, score, reason, S.ai, iocs
        )

        if pdf_data:
            st.download_button(
                label="Download PDF Report",
                data=pdf_data,
                file_name="netsentry_report.pdf",
                mime="application/pdf",
                width="stretch"
            )
        else:
            st.warning("PDF report could not be generated.")

    except Exception as e:
        st.error(
            f"PDF generation failed: {type(e).__name__}"
        )

    # IOC CSV Export
    st.markdown("### 🌐 IOC Export")

    if not isinstance(iocs, (list, tuple, set)):
        iocs = []

    safe_iocs = []

    for ip in iocs:
        value = str(ip)

        if value.lstrip().startswith(
            ("=", "+", "-", "@", "\t", "\r")
        ):
            value = "'" + value

        safe_iocs.append(value)

    ioc_df = pd.DataFrame({
        "ip": safe_iocs
    })

    st.download_button(
        label="Download IOCs (CSV)",
        data=ioc_df.to_csv(index=False),
        file_name="netsentry_iocs.csv",
        mime="text/csv",
        width="stretch"
    )
