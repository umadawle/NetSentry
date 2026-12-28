import pandas as pd
import streamlit as st


def render(c):

    df = c["df"].copy()

    st.title("📂 PCAP Analyzer")
    st.caption("Advanced packet inspection and traffic filtering")

    if df.empty:
        st.warning("No packets available.")
        return

    # Ensure expected columns exist
    defaults = {
        "no": 0,
        "time": 0,
        "src": "",
        "dst": "",
        "sport": 0,
        "dport": 0,
        "proto": "",
        "size": 0,
        "flags": "",
        "dns": "",
        "http": "",
        "host": "",
        "url": "",
        "user_agent": "",
        "tls_sni": "",
        "payload": 0
    }

    for col, default in defaults.items():
        if col not in df.columns:
            df[col] = default

    # Normalize numeric columns
    for col in ["sport", "dport", "size", "no", "time", "payload"]:
        df[col] = pd.to_numeric(df[col], errors="coerce").fillna(0)

    # Normalize text columns
    for col in [
        "src", "dst", "proto", "flags", "dns",
        "http", "host", "url", "user_agent", "tls_sni"
    ]:
        df[col] = df[col].fillna("").astype(str)

    st.markdown("### 🔎 Advanced Traffic Filters")

    filtered = df.copy()

    with st.expander("Search and Filter Options", expanded=True):

        q = st.text_input("Search across all packet fields")

        col1, col2, col3 = st.columns(3)

        with col1:
            protocols = sorted(df["proto"].unique())

            selected_protocols = st.multiselect(
                "Protocol",
                protocols
            )

        with col2:
            sources = sorted(df["src"].unique())

            selected_sources = st.multiselect(
                "Source IP",
                sources
            )

        with col3:
            destinations = sorted(df["dst"].unique())

            selected_destinations = st.multiselect(
                "Destination IP",
                destinations
            )

        col4, col5, col6 = st.columns(3)

        with col4:
            source_port = st.number_input(
                "Source Port (0 = Any)",
                min_value=0,
                max_value=65535,
                value=0
            )

        with col5:
            destination_port = st.number_input(
                "Destination Port (0 = Any)",
                min_value=0,
                max_value=65535,
                value=0
            )

        with col6:
            flags_available = sorted(df["flags"].unique())

            selected_flags = st.multiselect(
                "TCP Flags",
                flags_available
            )

        col7, col8 = st.columns(2)

        with col7:
            min_size = int(df["size"].min())
            max_size = int(df["size"].max())

            size_range = st.slider(
                "Packet Size (Bytes)",
                min_value=min_size,
                max_value=max_size,
                value=(min_size, max_size)
            )

        with col8:
            suspicious_only = st.checkbox(
                "Show Suspicious Packets Only"
            )

    # Apply filters

    if selected_protocols:
        filtered = filtered[
            filtered["proto"].isin(selected_protocols)
        ]

    if selected_sources:
        filtered = filtered[
            filtered["src"].isin(selected_sources)
        ]

    if selected_destinations:
        filtered = filtered[
            filtered["dst"].isin(selected_destinations)
        ]

    if source_port:
        filtered = filtered[
            filtered["sport"] == source_port
        ]

    if destination_port:
        filtered = filtered[
            filtered["dport"] == destination_port
        ]

    if selected_flags:
        filtered = filtered[
            filtered["flags"].isin(selected_flags)
        ]

    filtered = filtered[
        filtered["size"].between(*size_range)
    ]

       # Suspicious packet filtering
    if suspicious_only:
        alerts = c.get("alerts", [])

        suspicious_numbers = {
            a.get("packet")
            for a in alerts
            if isinstance(a, dict)
            and a.get("packet") is not None
        }

        if suspicious_numbers:
            filtered = filtered[
                filtered["no"].isin(suspicious_numbers)
            ]
        else:
            filtered = filtered.iloc[0:0]