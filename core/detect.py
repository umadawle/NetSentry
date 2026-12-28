import ipaddress
import math
import pandas as pd
from collections import Counter

DEFAULTS = dict(
    scan_ports=20,
    syn_count=100,
    udp_pps=200,
    icmp_pps=50,
    brute_attempts=15,
    exfil_mb=10.0,
    beacon_min=8,
    beacon_jitter=0.1,
    dns_len=50,
    dns_unique=50,
    spike_factor=10
)

RISKY = {
    23: "Telnet",
    4444: "Metasploit default",
    1337: "backdoor",
    6667: "IRC",
    31337: "backdoor"
}

AUTH = [21, 22, 23, 3389, 445, 5900]


def is_public(ip):
    try:
        address = ipaddress.ip_address(str(ip).strip())
        return address.is_global and not address.is_multicast
    except (ValueError, TypeError):
        return False


def entropy(s):
    s = str(s)
    if not s:
        return 0

    counts = Counter(s)
    length = len(s)

    return -sum(
        (v / length) * math.log2(v / length)
        for v in counts.values()
    )


def detect(df, t=None):
    out = []

    if df is None or df.empty:
        return out

    # Validate and merge thresholds
    thresholds = DEFAULTS.copy()

    if isinstance(t, dict):
        thresholds.update(t)

    for key, default in DEFAULTS.items():
        try:
            value = float(thresholds[key])

            if not math.isfinite(value) or value <= 0:
                value = float(default)

            thresholds[key] = value

        except (TypeError, ValueError):
            thresholds[key] = float(default)

    thresholds["scan_ports"] = int(thresholds["scan_ports"])
    thresholds["syn_count"] = int(thresholds["syn_count"])
    thresholds["udp_pps"] = int(thresholds["udp_pps"])
    thresholds["icmp_pps"] = int(thresholds["icmp_pps"])
    thresholds["brute_attempts"] = int(thresholds["brute_attempts"])
    thresholds["beacon_min"] = int(thresholds["beacon_min"])
    thresholds["dns_len"] = int(thresholds["dns_len"])
    thresholds["dns_unique"] = int(thresholds["dns_unique"])

    # Required dataframe columns
    required = [
        "src", "dst", "proto", "time", "flags",
        "dport", "sport", "dns", "size", "payload"
    ]

    d = df.copy()

    for column in required:
        if column not in d.columns:
            d[column] = 0 if column in (
                "time", "dport", "sport", "size", "payload"
            ) else ""

    # Normalize input data
    d["src"] = d["src"].fillna("").astype(str)
    d["dst"] = d["dst"].fillna("").astype(str)
    d["proto"] = d["proto"].fillna("").astype(str).str.upper()
    d["flags"] = d["flags"].fillna("").astype(str).str.upper()
    d["dns"] = d["dns"].fillna("").astype(str)

    for column in ("time", "dport", "sport", "size", "payload"):
        d[column] = pd.to_numeric(d[column], errors="coerce").fillna(0)

    d = d.dropna(subset=["src", "dst"])
    d = d[(d.src != "") & (d.dst != "")]

    if d.empty:
        return out

    def add(g, src, dst, proto, name, sev, conf,
            evidence, desc, action):

        if g is None or g.empty:
            return

        event_time = pd.to_numeric(
            g["time"], errors="coerce"
        ).dropna()

        timestamp = float(event_time.min()) if not event_time.empty else 0.0

        out.append(dict(
            id=f"NS-{len(out)+1:04}",
            time=timestamp,
            src=src,
            dst=dst,
            protocol=proto,
            detection=name,
            severity=sev,
            confidence=conf,
            evidence=evidence,
            description=desc,
            action=action,
            status="Open"
        ))

    tcp = d[d.proto == "TCP"]
    syn = tcp[tcp["flags"] == "S"]

    # TCP port scan and SYN flood
    for (s, x), g in syn.groupby(["src", "dst"]):
        n = g.dport.nunique()

        if n >= thresholds["scan_ports"]:
            add(
                g, s, x, "TCP", "Port scan",
                "High", 85,
                f"SYNs to {n} distinct ports",
                "One host probed many services.",
                "Block the source and review exposed ports."
            )

        replies = (
            (tcp.src == x) &
            (tcp.dst == s) &
            (tcp["flags"] == "SA")
        ).sum()

        if (
            len(g) >= thresholds["syn_count"]
            and n < thresholds["scan_ports"]
            and replies < len(g) * 0.5
        ):
            add(
                g, s, x, "TCP", "SYN flood indicator",
                "High", 75,
                f"{len(g)} SYNs, {replies} SYN-ACKs",
                "Many half-open connection attempts.",
                "Enable SYN cookies and rate limit."
            )

        for port, h in g[g.dport.isin(AUTH)].groupby("dport"):
            if h.sport.nunique() >= thresholds["brute_attempts"]:
                add(
                    h, s, x, "TCP", "Brute force indicator",
                    "Medium", 65,
                    f"{h.sport.nunique()} connection attempts to port {int(port)}",
                    "Repeated connections to a login service; verify with auth logs.",
                    "Check logs, enforce lockout and MFA."
                )

    # UDP and ICMP flood
    for proto, key, name in (
        ("UDP", "udp_pps", "UDP flood indicator"),
        ("ICMP", "icmp_pps", "ICMP flood indicator")
    ):
        for (s, x), g in d[d.proto == proto].groupby(["src", "dst"]):
            peak = g.time.astype(int).value_counts().max()

            if peak >= thresholds[key]:
                add(
                    g, s, x, proto, name,
                    "High", 70,
                    f"Peak {peak} packets/s",
                    "Traffic burst above threshold.",
                    "Rate limit and confirm the source is legitimate."
                )

    # DNS tunnelling indicator
    for s, g in d[
        (d.dns != "") & (d.dport == 53)
    ].groupby("src"):

        odd = [
            q for q in g.dns.unique()
            if len(q) >= thresholds["dns_len"]
            or (
                len(q.split(".")[0]) >= 20
                and entropy(q.split(".")[0]) > 3.8
            )
        ]

        if len(odd) >= 5:
            add(
                g, s, g.dst.iloc[0], "DNS",
                "DNS tunnelling indicator",
                "High", 70,
                f"{len(odd)} long/random names, e.g. {odd[0]}",
                "Query names look encoded.",
                "Inspect the domain and the host process."
            )

    # Suspicious port communication
    for (s, x, port), g in d[
        d.dport.isin(list(RISKY))
    ].groupby(["src", "dst", "dport"]):

        if len(g) >= 3:
            add(
                g, s, x, g.proto.iloc[0],
                "Suspicious port communication",
                "Low", 40,
                f"{len(g)} packets to {int(port)} ({RISKY[int(port)]})",
                "A port number alone does not prove compromise.",
                "Identify the service on that port."
            )

    # Data exfiltration and beaconing
    for (s, x), g in d.groupby(["src", "dst"]):
        mb = g["size"].sum() / 1e6

        if not is_public(s) and is_public(x):
            back = d[
                (d.src == x) & (d.dst == s)
            ]["size"].sum() / 1e6

            if mb >= thresholds["exfil_mb"] and mb > 5 * back:
                add(
                    g, s, x, g.proto.mode().iloc[0],
                    "Potential data exfiltration",
                    "High", 60,
                    f"{mb:.1f} MB out, {back:.1f} MB back",
                    "Large one-way upload to an external host.",
                    "Confirm the destination and data owner."
                )

            starts = g[
                g["flags"] == "S"
            ].time.sort_values().diff().dropna()

            if len(starts) + 1 >= thresholds["beacon_min"]:
                mean_interval = starts.mean()
                std_interval = starts.std(ddof=0)

                if (
                    math.isfinite(mean_interval)
                    and math.isfinite(std_interval)
                    and mean_interval >= 2
                    and mean_interval > 0
                    and std_interval / mean_interval
                    <= thresholds["beacon_jitter"]
                ):
                    add(
                        g, s, x, "TCP",
                        "Beaconing behaviour",
                        "High", 75,
                        f"{len(starts)+1} connections every {mean_interval:.1f}s",
                        "Very regular callbacks; also seen in legitimate updaters.",
                        "Check destination reputation and isolate if unknown."
                    )

    # DNS anomaly
    for s, g in d[
        (d.dns != "") & (d.dport == 53)
    ].groupby("src"):

        if g.dns.nunique() >= thresholds["dns_unique"]:
            add(
                g, s, g.dst.iloc[0], "DNS",
                "DNS anomaly",
                "Medium", 60,
                f"{g.dns.nunique()} unique query names",
                "Unusually varied DNS activity.",
                "Review queried domains and the calling process."
            )

    # Unusual traffic volume
    if len(d):
        sec = d.time.astype(int).value_counts()
        peak = sec.max()

        quiet = sec.reindex(
            range(sec.index.min(), sec.index.max() + 1),
            fill_value=0
        ).median()

        if (
            peak >= 100
            and peak >= thresholds["spike_factor"] * max(quiet, 1)
        ):
            g = d[d.time.astype(int) == sec.idxmax()]

            if not g.empty:
                add(
                    g, g.src.mode().iloc[0],
                    g.dst.mode().iloc[0],
                    "Mixed", "Unusual traffic volume",
                    "Low", 50,
                    f"{peak} packets/s against median {quiet:.0f}",
                    "Short traffic spike.",
                    "Compare with expected jobs and backups."
                )

    # Suspicious external connections and C2
    for (s, x, port), g in d[
        d.dport.isin(list(RISKY)) & (d.proto == "TCP")
    ].groupby(["src", "dst", "dport"]):

        if len(g) < 3 or not (is_public(s) or is_public(x)):
            continue

        back = d[
            (d.src == x) &
            (d.dst == s) &
            (d.sport == port)
        ]

        if (
            port in (4444, 31337)
            and g.payload.sum() > 0
            and back.payload.sum() > 0
        ):
            add(
                g, s, x, "TCP",
                "Possible command-and-control session",
                "Critical", 80,
                f"Two-way data on external port {int(port)}",
                "Interactive-style session on a port common in attack tools.",
                "Isolate the host and capture memory and logs."
            )
        else:
            add(
                g, s, x, "TCP",
                "Suspicious external connection",
                "High", 65,
                f"{len(g)} packets to external port {int(port)}",
                "External traffic on a risky service port.",
                "Verify business need; block if unexplained."
            )

    # Stealth port scan
    for (s, x), g in tcp[
        tcp["flags"].isin(["", "F", "FPU"])
    ].groupby(["src", "dst"]):

        if g.dport.nunique() >= thresholds["scan_ports"]:
            add(
                g, s, x, "TCP",
                "Stealth port scan (NULL/FIN/XMAS)",
                "High", 85,
                f"{g.dport.nunique()} ports probed with unusual flags",
                "Flag patterns used to evade filters.",
                "Block the source."
            )

    # UDP port scan
    for (s, x), g in d[
        (d.proto == "UDP") & (d.dport < 1024)
    ].groupby(["src", "dst"]):

        if g.dport.nunique() >= thresholds["scan_ports"]:
            add(
                g, s, x, "UDP", "UDP port scan",
                "High", 75,
                f"{g.dport.nunique()} distinct UDP ports",
                "One host probed many UDP services.",
                "Block the source."
            )

    # Horizontal port sweep
    for (s, port), g in syn.groupby(["src", "dport"]):
        if (
            not is_public(g.dst.iloc[0])
            and g.dst.nunique() >= thresholds["scan_ports"]
        ):
            add(
                g, s, g.dst.iloc[0], "TCP",
                "Horizontal port sweep",
                "High", 75,
                f"Port {int(port)} tried on {g.dst.nunique()} hosts",
                "One port probed across many internal hosts.",
                "Isolate and check the source."
            )

    # External communication inventory
    external_mask = [
        not is_public(a) and is_public(b)
        for a, b in zip(d.src, d.dst)
    ]

    external = d.loc[external_mask]

    for s, g in external.groupby("src"):
        add(
            g, s, g.dst.iloc[0], "IP",
            "External communication observed",
            "Informational", 100,
            f"{g.dst.nunique()} external destinations",
            "Inventory note, not a threat by itself.",
            "No action unless a destination is unexpected."
        )

    # Correlated multi-stage activity
    for s in {a["src"] for a in out}:
        hi = [
            a for a in out
            if a["src"] == s and a["severity"] == "High"
        ]

        names = {a["detection"] for a in hi}

        if len(names) >= 2:
            source_data = d[d.src == s]

            if not source_data.empty:
                add(
                    source_data, s, hi[0]["dst"],
                    "Mixed", "Correlated multi-stage activity",
                    "Critical", 80,
                    ", ".join(sorted(names)),
                    "One source triggered several high-severity behaviours.",
                    "Open an incident and isolate the source."
                )

    return out


def verdict(df, alerts, bad_ips=()):
    weight = {
        "Critical": 45,
        "High": 25,
        "Medium": 12,
        "Low": 4,
        "Informational": 1
    }

    if df is None:
        df_length = 0
    else:
        df_length = len(df)

    alerts = alerts if isinstance(alerts, (list, tuple)) else []
    bad_ips = bad_ips or ()

    valid_alerts = [
        a for a in alerts
        if isinstance(a, dict)
    ]

    live = [
        a for a in valid_alerts
        if a.get("status", "Open") != "False positive"
        and a.get("severity") != "Informational"
        and a.get("severity") in weight
    ]

    score_value = sum(
        weight[a["severity"]] *
        max(0, min(100, float(a.get("confidence", 0)))) / 100
        for a in live
    )

    score = min(
        100,
        int(score_value + 30 * len(bad_ips))
    )

    strong = [
        a for a in live
        if a["severity"] in ("Critical", "High")
        and float(a.get("confidence", 0)) >= 70
    ]

    if df_length < 20:
        return (
            "INCONCLUSIVE",
            score,
            "Fewer than 20 packets: too little evidence."
        )

    if (
        (bad_ips and strong)
        or len({a.get("detection") for a in strong}) >= 2
    ):
        return (
            "MALICIOUS",
            score,
            f"{len(strong)} strong detections and "
            f"{len(bad_ips)} flagged IPs corroborate each other."
        )

    if live or bad_ips:
        return (
            "SUSPICIOUS",
            score,
            f"{len(live)} alerts and {len(bad_ips)} flagged IPs "
            "need analyst review; not conclusive."
        )

    return (
        "CLEAN",
        score,
        "No rule crossed its threshold. This does not prove the traffic is safe."
    )