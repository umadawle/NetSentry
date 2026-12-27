import json
import pandas as pd, plotly.express as px, streamlit as st, folium, streamlit.components.v1 as components
from core import detect, services, store
from dashboard.theme import cards, banner, paint, SEV
from dashboard.charts import graph
S=st.session_state

def render(c):
    alerts,capture,df=c["alerts"],c["capture"],c["df"]
    if not alerts: return st.success("No alerts at the current thresholds.")
    t=pd.DataFrame(alerts); t["time"]=pd.to_datetime(t.time,unit="s")
    cards({k:int((t.severity==k).sum()) for k in SEV})
    a,b,d=st.columns(3)
    sev=a.multiselect("Severity",list(SEV)); status=b.multiselect("Status",sorted(t.status.unique())); q=d.text_input("Search alerts")
    if sev: t=t[t.severity.isin(sev)]
    if status: t=t[t.status.isin(status)]
    if q: t=t[t.astype(str).apply(lambda col:col.str.contains(q,case=False,regex=False)).any(axis=1)]
    t=t.sort_values("severity",key=lambda s:s.map(list(SEV).index))
    st.dataframe(paint(t[["id","severity","detection","src","dst","confidence","status","time"]]),width="stretch",hide_index=True)
    st.download_button("Export alerts JSON",json.dumps(alerts),"alerts.json")
    if t.empty: return st.info("No alerts match these filters.")
    i=st.selectbox("Investigate incident",t.id.tolist(),key="incident")
    x=next(al for al in alerts if al["id"]==i)
    st.markdown(f"**{x['detection']}** from `{x['src']}` to `{x['dst']}`")
    st.write(x["description"]); st.write("Evidence:",x["evidence"]); st.write("Recommended action:",x["action"])
    with st.expander("Related packets"):
        st.dataframe(df[((df.src==x["src"])&(df.dst==x["dst"]))|((df.src==x["dst"])&(df.dst==x["src"]))].head(500),hide_index=True)
    opts=["Open","Investigating","Resolved","False positive"]
    n=st.selectbox("New status",opts,index=opts.index(x["status"]),key="status"+i)
    note=st.text_input("Analyst notes",x.get("notes",""),key="note"+i)
    if st.button("Update status"):
        store.set_status(capture,x,n,note); st.rerun()
