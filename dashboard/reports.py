import os, json, math
import pandas as pd, plotly.express as px, plotly.graph_objects as go, folium
import streamlit as st, streamlit.components.v1 as components
from core import detect, services, store
S=st.session_state
from dashboard.charts import top, graph

def render(c):
    df=c["df"]
    alerts=c["alerts"]
    name=c["name"]
    verdict=c["verdict"]
    score=c["score"]
    reason=c["reason"]
    iocs=c["iocs"]
    st.download_button("Download PDF report",store.pdf(name,df,alerts,verdict,score,reason,S.ai,iocs),"netsentry_report.pdf")
    safe_iocs = [
        "'" + ip if isinstance(ip, str) and ip.lstrip().startswith(("=", "+", "-", "@")) else ip
        for ip in iocs
    ]
    st.download_button("Download IOCs (CSV)",pd.DataFrame({"ip":safe_iocs}).to_csv(index=False),"iocs.csv")
