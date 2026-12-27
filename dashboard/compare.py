import json
import pandas as pd, plotly.express as px, streamlit as st, folium, streamlit.components.v1 as components
from core import detect, services, store
from dashboard.theme import cards, banner, paint, SEV
from dashboard.charts import graph
S=st.session_state

def render(c):
    df,alerts,load,name=c["df"],c["alerts"],c["load"],c["name"]
    other=st.file_uploader("Second capture to compare",type=["pcap","pcapng"])
    if not other: return st.info("Upload a second capture to compare it with the current one.")
    o,warn=load(other.getvalue())
    for w in warn: st.warning(w)
    if o.empty: return st.error("The second capture has no readable packets.")
    show(df,alerts,o,detect.detect(o,S.th),name,other.name)

def show(df,a1,o,a2,n1,n2):
    n1,n2="A: "+n1,"B: "+n2
    for col,(label,fn) in zip(st.columns(4),{"Packets":len,"Hosts":lambda x:x.src.nunique(),"Bytes":lambda x:int(x["size"].sum()),"Protocols":lambda x:x.proto.nunique()}.items()):
        col.metric(label+" in B",fn(o),fn(o)-fn(df),delta_color="off")
    both=pd.concat([df.assign(capture=n1,second=df.time-df.time.min()),o.assign(capture=n2,second=o.time-o.time.min())])
    both["second"]=both.second.astype(int)
    st.plotly_chart(px.histogram(both,x="proto",color="capture",barmode="group",title="Protocols"),width="stretch")
    st.plotly_chart(px.line(both.groupby(["second","capture"]).size().reset_index(name="packets"),x="second",y="packets",color="capture",title="Packets per second from capture start"),width="stretch")
    def bad(al): 
        out={}
        for x in al:
            if x["severity"]!="Informational":
                for ip in (x["src"],x["dst"]): out.setdefault(ip,set()).add(x["detection"])
        return out
    x,y=bad(a1),bad(a2)
    st.subheader("Suspicious IP comparison")
    rows=[{"ip":i,"change":"In both" if i in x and i in y else "New in B" if i in y else "Only in A","detections A":", ".join(sorted(x.get(i,[]))),"detections B":", ".join(sorted(y.get(i,[])))} for i in sorted(set(x)|set(y))]
    if rows: st.dataframe(pd.DataFrame(rows),width="stretch",hide_index=True)
    else: st.success("No suspicious addresses in either capture.")
