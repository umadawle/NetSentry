import pandas as pd
import streamlit as st


def render(c):

    df = c["df"].copy()

    st.title("📂 PCAP Analyzer")
    st.caption("Advanced packet inspection and traffic filtering")

    if df.empty:
        st.warning("No packets available.")
        return

    # Ensure numeric columns are usable
    for col in ["sport", "dport", "size", "no", "time"]:
        if col in df.columns:
            df[col] = pd.to_numeric(df[col], errors="coerce")

    st.markdown("### 🔎 Advanced Traffic Filters")

    filtered = df.copy()

    with st.expander("Search and Filter Options", expanded=True):

        q = st.text_input("Search across all packet fields")

        col1, col2, col3 = st.columns(3)

        with col1:
            protocols = sorted(df["proto"].dropna().astype(str).unique())
            selected_protocols = st.multiselect(
                "Protocol",
                protocols
            )

        with col2:
            sources = sorted(df["src"].dropna().astype(str).unique())
            selected_sources = st.multiselect(
                "Source IP",
                sources
            )

        with col3:
            destinations = sorted(df["dst"].dropna().astype(str).unique())
            selected_destinations = st.multiselect(
                "Destination IP",
                destinations
            )

        col4, col5, col6 = st.columns(3)

        with col4:
            source_port = st.number_input(
                "Source Port (0 = Any)",
                0, 65535, 0
            )

        with col5:
            destination_port = st.number_input(
                "Destination Port (0 = Any)",
                0, 65535, 0
            )

        with col6:
            flags_available = (
                sorted(df["flags"].dropna().astype(str).unique())
                if "flags" in df.columns else []
            )

            selected_flags = st.multiselect(
                "TCP Flags",
                flags_available
            )

        col7, col8 = st.columns(2)

        with col7:
            min_size = int(df["size"].min()) if "size" in df.columns and df["size"].notna().any() else 0
            max_size = int(df["size"].max()) if "size" in df.columns and df["size"].notna().any() else 0

            size_range = st.slider(
                "Packet Size (Bytes)",
                min_value=min_size,
                max_value=max(max_size, min_size),
                value=(min_size, max(max_size, min_size))
            )

        with col8:
            suspicious_only = st.checkbox(
                "Show Suspicious Packets Only"
            )

    # Apply filters

    if selected_protocols:
        filtered = filtered[
            filtered["proto"].astype(str).isin(selected_protocols)
        ]

    if selected_sources:
        filtered = filtered[
            filtered["src"].astype(str).isin(selected_sources)
        ]

    if selected_destinations:
        filtered = filtered[
            filtered["dst"].astype(str).isin(selected_destinations)
        ]

    if source_port:
        filtered = filtered[
            filtered["sport"] == source_port
        ]

    if destination_port:
        filtered = filtered[
            filtered["dport"] == destination_port
        ]

    if selected_flags and "flags" in filtered.columns:
        filtered = filtered[
            filtered["flags"].astype(str).isin(selected_flags)
        ]

    if "size" in filtered.columns:
        filtered = filtered[
            filtered["size"].between(*size_range)
        ]

    if suspicious_only and "no" in filtered.columns:
        alerts = c.get("alerts", [])

        suspicious_numbers = {
            a.get("packet")
            for a in alerts
            if a.get("packet") is not None
        }

        if suspicious_numbers:
            filtered = filtered[
                filtered["no"].isin(suspicious_numbers)
            ]
        else:
            filtered = filtered.iloc[0:0]

    if q:
        mask = filtered.astype(str).apply(
            lambda col: col.str.contains(
                q,
                case=False,
                regex=False,
                na=False
            )
        ).any(axis=1)

        filtered = filtered[mask]

    # Results

    st.markdown("---")
    st.subheader("📊 Filter Results")

    a, b, d = st.columns(3)

    a.metric("Total Packets", f"{len(df):,}")
    b.metric("Matching Packets", f"{len(filtered):,}")
    d.metric(
        "Filtered Out",
        f"{len(df) - len(filtered):,}"
    )

    st.dataframe(
        filtered.head(10000),
        width="stretch",
        hide_index=True
    )

    # Export

    st.markdown("### 📥 Export Filtered Results")

    x, y = st.columns(2)

    with x:
        st.download_button(
            "Download CSV",
            filtered.to_csv(index=False),
            "filtered_packets.csv",
            "text/csv",
            width="stretch"
        )

    with y:
        st.download_button(
            "Download JSON",
            filtered.to_json(orient="records", indent=2),
            "filtered_packets.json",
            "application/json",
            width="stretch"
        )

    # Packet inspection

    st.markdown("---")
    st.subheader("🔬 Packet Inspection")

    available_numbers = filtered["no"].dropna().astype(int).tolist()

    if available_numbers:

        packet_number = st.selectbox(
            "Select Packet Number",
            available_numbers
        )

        packet = filtered[
            filtered["no"] == packet_number
        ]

        if not packet.empty:
            st.json(
                packet.astype(str).to_dict("records")[0]
            )

    else:
        st.info("No packets available for inspection with current filters.")

    # TCP conversations

    st.markdown("---")
    st.subheader("🔗 TCP Conversations")

    if {"proto", "src", "sport", "dst", "dport", "size", "flags"}.issubset(df.columns):

        tcp = df[df["proto"] == "TCP"]

        if not tcp.empty:

            conversations = (
                tcp.groupby(
                    ["src", "sport", "dst", "dport"],
                    dropna=False
                )
                .agg(
                    packets=("no", "size"),
                    bytes=("size", "sum"),
                    flags=(
                        "flags",
                        lambda f: " ".join(
                            sorted(set(f.dropna().astype(str)))
                        )
                    )
                )
                .reset_index()
            )

            st.dataframe(
                conversations,
                width="stretch",
                hide_index=True
            )
        else:
            st.info("No TCP conversations found.")

    # DNS and HTTP

    st.markdown("---")
    st.subheader("🌐 DNS and HTTP Traffic")

    if {"dns", "http"}.issubset(df.columns):

        dns_http = df[
            (df["dns"].fillna("").astype(str) != "") |
            (df["http"].fillna("").astype(str) != "")
        ]

        st.dataframe(
            dns_http[
                [
                    col for col in
                    ["no", "src", "dst", "dns", "http"]
                    if col in dns_http.columns
                ]
            ],
            width="stretch",
            hide_index=True
        )

        if dns_http.empty:
            st.info("No DNS or HTTP details found.")

