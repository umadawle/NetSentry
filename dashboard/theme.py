from html import escape
import streamlit as st
import plotly.io as pio
import plotly.graph_objects as go

SEV = {
    "Critical": "#ff4d6d",
    "High": "#ff944d",
    "Medium": "#f5c451",
    "Low": "#4c7dff",
    "Informational": "#8493ad"
}

VERDICT = {
    "MALICIOUS": "#ff4d6d",
    "SUSPICIOUS": "#f5c451",
    "CLEAN": "#3ddc97",
    "INCONCLUSIVE": "#8493ad"
}

def apply():
    mode = st.sidebar.radio(
        "🎨 Appearance",
        ["Dark", "Light"],
        horizontal=True,
        key="netsentry_theme"
    )

    if mode == "Dark":
        bg = "#08101f"
        sidebar = "#0b1528"
        card = "#0f1b31"
        text = "#dce7f7"
        muted = "#93a6c6"
        border = "#1f3354"
        button = "#142543"
        chart = "plotly_dark"
        
    else:
        
        bg = "#E8EDF3"
        sidebar = "#DCE3EC"
        card = "#F1F4F8"
        text = "#263445"
        muted = "#5C6B7D"
        border = "#C8D2DE"
        button = "#DCE6F1"
        chart = "plotly_white"
    css = f"""
    <style>
    @import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Sans:wght@400;500;700&display=swap');

    html, body, .stApp, button, input {{
        font-family: 'IBM Plex Sans', sans-serif;
    }}

    .stApp {{
        background: {bg};
        color: {text};
    }}

    header[data-testid=stHeader] {{
        background: {bg};
    }}

    .block-container {{
        padding-top: 2.5rem;
        max-width: 1500px;
    }}

    [data-testid=stSidebar] {{
        background: {sidebar};
        border-right: 1px solid {border};
    }}

    [data-testid=stSidebar] label,
    [data-testid=stSidebar] p {{
        color: {text};
    }}

    [data-testid=stSidebar] [role=radiogroup] label {{
        padding: 8px 10px;
        border-radius: 6px;
    }}

    .brand {{
        font-size: 1.5rem;
        font-weight: 700;
        color: #38d6e8;
    }}

    .cards {{
        display: grid;
        grid-template-columns: repeat(auto-fit,minmax(180px,1fr));
        gap: 12px;
        margin: 8px 0 16px;
    }}

    .card {{
        background: {card};
        border: 1px solid {border};
        border-radius: 8px;
        padding: 12px 16px;
        color: {muted};
    }}

    .card b {{
        display: block;
        font-size: 1.8rem;
        color: {text};
    }}

    .banner {{
        background: {card};
        border: 1px solid {border};
        border-left: 6px solid;
        border-radius: 6px;
        padding: 14px 18px;
        margin-bottom: 14px;
        color: {text};
    }}

    .bar {{
        height: 6px;
        background: {border};
        margin-top: 8px;
    }}

    .bar i {{
        display: block;
        height: 6px;
    }}

    [data-testid=stPlotlyChart],
    [data-testid=stDataFrame] {{
        border: 1px solid {border};
        border-radius: 8px;
        overflow: hidden;
    }}

    .stButton button,
    .stDownloadButton button {{
        background: {button};
        border: 1px solid #38d6e8;
        color: {text};
    }}

    h1, h2, h3, p, label {{
        color: {text};
    }}
    </style>
    """

    st.markdown(css, unsafe_allow_html=True)

    t = go.layout.Template(pio.templates[chart])
    t.layout.update(
        paper_bgcolor=card,
        plot_bgcolor=card,
        colorway=["#38d6e8", "#4c7dff", "#9d7bff", "#3ddc97", "#8493ad"],
        font_family="IBM Plex Sans",
        font_color=text
    )

    pio.templates["netsentry"] = t
    pio.templates.default = "netsentry"


def cards(values):
    st.markdown(
        '<div class="cards">' +
        "".join(
            f'<div class="card">{escape(str(k))}<b>{escape(str(v))}</b></div>'
            for k, v in values.items()
        ) +
        '</div>',
        unsafe_allow_html=True
    )


def banner(verdict, score, reason):
    c = VERDICT[verdict]
    st.markdown(
        f'<div class="banner" style="border-left-color:{c}">'
        f'<b style="color:{c};font-size:1.4rem">{verdict}</b> '
        f'&nbsp; Threat score {score}/100<br>{escape(reason)}'
        f'<div class="bar"><i style="width:{score}%;background:{c}"></i></div>'
        '</div>',
        unsafe_allow_html=True
    )


def paint(t):
    return t.style.map(
        lambda v: f"color:{SEV[v]};font-weight:700" if v in SEV else "",
        subset=["severity"]
    )
