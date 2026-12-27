import json
import pandas as pd, plotly.express as px, streamlit as st, folium, streamlit.components.v1 as components
from core import detect, services, store
from dashboard.theme import cards, banner, paint, SEV
from dashboard.charts import graph
S=st.session_state

def render(c):
    db=store.db(); runs=pd.read_sql("select * from runs order by id desc",db); db.close()
    if runs.empty: return st.info("No analyses yet. Upload a capture to create one.")
    a,b=st.columns(2)
    q=a.text_input("Search file name"); vs=b.multiselect("Verdict",sorted(runs.verdict.unique()))
    if q: runs=runs[runs.file.str.contains(q,case=False,regex=False)]
    if vs: runs=runs[runs.verdict.isin(vs)]
    if runs.empty: return st.info("No analyses match.")
    st.dataframe(runs[["id","at","file","packets","score","verdict"]],width="stretch",hide_index=True)
    i=st.selectbox("Open analysis",runs.id.tolist(),format_func=lambda i:f"#{i} {runs[runs.id==i].file.iloc[0]}")
    r=runs[runs.id==i].iloc[0]
    banner(r.verdict,int(r.score),f"{r.file}, analysed {r['at']} (verdict as first recorded)")
    info=json.loads(r.stats or "{}"); al=store.restore(r.capture or "",json.loads(r.alerts))
    if info:
        x,y=st.columns(2)
        x.plotly_chart(px.pie(names=list(info["protocols"]),values=list(info["protocols"].values()),hole=.6,title="Protocols"),width="stretch")
        y.plotly_chart(px.bar(x=list(info["sources"].values()),y=list(info["sources"]),orientation="h",title="Top sources"),width="stretch")
        st.plotly_chart(px.area(x=pd.to_datetime([int(k) for k in info["timeline"]],unit="s"),y=list(info["timeline"].values()),title="Timeline"),width="stretch")
    if al: st.dataframe(paint(pd.DataFrame(al).drop(columns="time")),width="stretch",hide_index=True)
    st.download_button("Export this analysis (JSON)",json.dumps(dict(file=r.file,verdict=r.verdict,alerts=al)),f"analysis_{i}.json")
