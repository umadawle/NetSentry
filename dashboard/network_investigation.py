import json
import pandas as pd, plotly.express as px, streamlit as st, folium, streamlit.components.v1 as components
from core import detect, services, store
from dashboard.theme import cards, banner, paint, SEV
from dashboard.charts import graph
S=st.session_state

def render(c):
    ips,alerts=c["ips"],c["alerts"]
    a,b,d=st.columns(3)
    hosts=a.multiselect("Hosts",sorted(set(ips.src)|set(ips.dst)))
    protos=b.multiselect("Protocols",sorted(ips.proto.unique()))
    ext=d.toggle("External traffic only")
    v=ips
    if hosts: v=v[v.src.isin(hosts)|v.dst.isin(hosts)]
    if protos: v=v[v.proto.isin(protos)]
    if ext: v=v[[detect.is_public(x) or detect.is_public(y) for x,y in zip(v.src,v.dst)]]
    if v.empty: return st.info("No traffic matches these filters.")
    cards({"Packets":len(v),"Megabytes":round(v["size"].sum()/1e6,2),"Conversations":len(v.groupby(["src","dst"]))})
    t=v.assign(at=pd.to_datetime(v.time,unit="s").dt.floor("s")).groupby(["at","proto"])["size"].sum().reset_index()
    f=px.line(t,x="at",y="size",color="proto",markers=True,title="Bytes per second"); f.update_xaxes(rangeslider_visible=True)
    st.plotly_chart(f,width="stretch")
    pairs=v.groupby(["src","dst"])["size"].agg(["count","sum"]).sort_values("sum",ascending=False).reset_index()
    st.plotly_chart(px.bar(pairs.head(12).assign(path=lambda p:p.src+" to "+p.dst),x="sum",y="path",orientation="h",title="Largest conversations (bytes)"),width="stretch")
    graph(v)
    st.dataframe(pairs,width="stretch",hide_index=True)
    st.subheader("Geographic threat map")
    public=sorted(x for x in set(v.src)|set(v.dst) if detect.is_public(x))
    st.caption("Locating sends up to 15 public addresses to ipwho.is and any configured reputation service.")
    if st.button("Locate external hosts",disabled=not public):
        for x in public[:15]: S.intel[x]=services.lookup(x)
        st.rerun()
    flagged={x for al in alerts if al["severity"] in ("Critical","High") for x in (al["src"],al["dst"])}
    m=folium.Map(location=[20,0],zoom_start=2,tiles="OpenStreetMap")
    found=0
    for x in public:
        r=S.intel.get(x,{})
        if r.get("latitude") is None: continue
        color=SEV["Critical"] if r.get("malicious") or x in flagged else "#38d6e8"
        folium.CircleMarker([r["latitude"],r["longitude"]],radius=8,color=color,fill=True,tooltip=f"{x} {r.get('country')}").add_to(m); found+=1
    if found: components.html(m._repr_html_(),height=460)
    else: st.info("No located hosts yet.")

