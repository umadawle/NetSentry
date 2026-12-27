import os, json, math
import pandas as pd, plotly.express as px, plotly.graph_objects as go, folium
import streamlit as st, streamlit.components.v1 as components
from core import detect, services, store
S=st.session_state
from dashboard.charts import top, graph

def render(c):
    df=c["df"]
    alerts=c["alerts"]
    verdict=c["verdict"]
    prov=st.selectbox("Provider",["Ollama","External API"]); model=st.text_input("Model",os.getenv("AI_MODEL","llama3.1"))
    if prov=="External API": st.caption("Sends alert evidence, IP addresses and statistics to your provider.")
    if st.button("Investigate"):
        with st.spinner("Investigating"):
            S.ai=services.investigate(json.dumps(dict(protocols=df.proto.value_counts().to_dict(),alerts=alerts[:30],intel=S.intel,verdict=verdict)),prov,model)
    st.markdown(S.ai)
