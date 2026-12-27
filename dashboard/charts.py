import os, json, math
import pandas as pd, plotly.express as px, plotly.graph_objects as go, folium
import streamlit as st, streamlit.components.v1 as components
from core import detect, services, store
S=st.session_state
def top(ips,col,title):
    t=ips[col].value_counts().head(10).reset_index()
    st.plotly_chart(px.bar(t,x="count",y=col,orientation="h",title=title),width="stretch")

def graph(ips):
    e=ips.groupby(["src","dst"]).size().nlargest(40)
    nodes=sorted({n for pair in e.index for n in pair})
    if not nodes: return st.info("No IP traffic to draw.")
    import math
    pos={n:(math.cos(6.283*i/len(nodes)),math.sin(6.283*i/len(nodes))) for i,n in enumerate(nodes)}
    f=go.Figure()
    for s,d in e.index: f.add_scatter(x=[pos[s][0],pos[d][0]],y=[pos[s][1],pos[d][1]],mode="lines",line=dict(color="#475569"),hoverinfo="skip")
    f.add_scatter(x=[p[0] for p in pos.values()],y=[p[1] for p in pos.values()],mode="markers+text",text=nodes,textposition="top center",marker=dict(size=13,color="#22d3ee"))
    f.update_layout(showlegend=False,title="Communication graph (top 40 pairs)",xaxis_visible=False,yaxis_visible=False,height=520)
    st.plotly_chart(f,width="stretch")

