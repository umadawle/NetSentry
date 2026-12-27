import pandas as pd
import streamlit as st
from core import detect, services
S = st.session_state


def render(c):
    extracted = c.get("ioc_data", {"ips": [], "domains": [], "urls": [], "user_agents": []})
    st.subheader("Automatically extracted indicators")
    a, b, d, e = st.columns(4)
    a.metric("IP addresses", len(extracted.get("ips", [])))
    b.metric("Domains", len(extracted.get("domains", [])))
    d.metric("URLs", len(extracted.get("urls", [])))
    e.metric("User agents", len(extracted.get("user_agents", [])))
    with st.expander("Extracted IP addresses", expanded=False): st.dataframe(pd.DataFrame({"IP": extracted.get("ips", [])}), hide_index=True)
    with st.expander("Extracted domains", expanded=False): st.dataframe(pd.DataFrame({"Domain": extracted.get("domains", [])}), hide_index=True)
    with st.expander("Extracted URLs", expanded=False): st.dataframe(pd.DataFrame({"URL": extracted.get("urls", [])}), hide_index=True)
    with st.expander("HTTP User-Agent strings", expanded=False): st.dataframe(pd.DataFrame({"User-Agent": extracted.get("user_agents", [])}), hide_index=True)

    st.divider()
    st.subheader("Multi-source reputation enrichment")
    st.caption("Private/reserved IPs are not sent to external services. URLs are checked against existing URLScan records; captured URLs are not submitted for public scanning.")
    max_items = st.number_input("Maximum indicators per type to query", min_value=1, max_value=100, value=20)
    if st.button("Run IOC enrichment", type="primary"):
        queue = []
        queue += [("ip", x) for x in extracted.get("ips", []) if detect.is_public(x)][:max_items]
        queue += [("domain", x) for x in extracted.get("domains", [])][:max_items]
        queue += [("url", x) for x in extracted.get("urls", [])][:max_items]
        results = []
        progress = st.progress(0)
        for idx, (kind, value) in enumerate(queue, 1):
            results.append(services.lookup_ioc(kind, value))
            progress.progress(idx / max(len(queue), 1))
        S.ioc_results = results
        st.success(f"Checked {len(results)} indicators. Open the dashboard banner for the updated overall verdict.")
        st.rerun()

    results = S.get("ioc_results", [])
    if results:
        st.dataframe(pd.DataFrame(results).fillna("").astype(str), hide_index=True, use_container_width=True)
        st.download_button("Export IOC enrichment JSON", pd.Series(results).to_json(orient="values", indent=2), "netsentry_ioc_results.json")
    else:
        st.info("Upload a capture, then run IOC enrichment to query configured reputation sources.")
