import ipaddress, math
from collections import Counter

DEFAULTS=dict(scan_ports=20, syn_count=100, udp_pps=200, icmp_pps=50, brute_attempts=15,
              exfil_mb=10.0, beacon_min=8, beacon_jitter=0.1, dns_len=50, dns_unique=50, spike_factor=10)
RISKY={23:"Telnet",4444:"Metasploit default",1337:"backdoor",6667:"IRC",31337:"backdoor"}
AUTH=[21,22,23,3389,445,5900]

def is_public(ip):
    try:
        a=ipaddress.ip_address(ip); return a.is_global and not a.is_multicast
    except (ValueError,TypeError): return False

def entropy(s):
    return -sum(v/len(s)*math.log2(v/len(s)) for v in Counter(s).values()) if s else 0

def detect(df, t=DEFAULTS):
    out=[]
    def add(g, src, dst, proto, name, sev, conf, evidence, desc, action):
        out.append(dict(id=f"NS-{len(out)+1:04}", time=float(g.time.min()), src=src, dst=dst, protocol=proto,
            detection=name, severity=sev, confidence=conf, evidence=evidence, description=desc, action=action, status="Open"))
    d=df.dropna(subset=["src","dst"])
    tcp=d[d.proto=="TCP"]; syn=tcp[tcp["flags"]=="S"]
    for (s,x),g in syn.groupby(["src","dst"]):
        n=g.dport.nunique()
        if n>=t["scan_ports"]:
            add(g,s,x,"TCP","Port scan","High",85,f"SYNs to {n} distinct ports","One host probed many services.","Block the source and review exposed ports.")
        replies=((tcp.src==x)&(tcp.dst==s)&(tcp["flags"]=="SA")).sum()
        if len(g)>=t["syn_count"] and n<t["scan_ports"] and replies<len(g)*.5:
            add(g,s,x,"TCP","SYN flood indicator","High",75,f"{len(g)} SYNs, {replies} SYN-ACKs","Many half-open connection attempts.","Enable SYN cookies and rate limit.")
        for port,h in g[g.dport.isin(AUTH)].groupby("dport"):
            if h.sport.nunique()>=t["brute_attempts"]:
                add(h,s,x,"TCP","Brute force indicator","Medium",65,f"{h.sport.nunique()} connection attempts to port {port}","Repeated connections to a login service; verify with auth logs.","Check logs, enforce lockout and MFA.")
    for proto,key,name in (("UDP","udp_pps","UDP flood indicator"),("ICMP","icmp_pps","ICMP flood indicator")):
        for (s,x),g in d[d.proto==proto].groupby(["src","dst"]):
            peak=g.time.astype(int).value_counts().max()
            if peak>=t[key]:
                add(g,s,x,proto,name,"High",70,f"Peak {peak} packets/s","Traffic burst above threshold.","Rate limit and confirm the source is legitimate.")
    for s,g in d[(d.dns!="")&(d.dport==53)].groupby("src"):
        odd=[q for q in g.dns.unique() if len(q)>=t["dns_len"] or (len(q.split(".")[0])>=20 and entropy(q.split(".")[0])>3.8)]
        if len(odd)>=5:
            add(g,s,g.dst.iloc[0],"DNS","DNS tunnelling indicator","High",70,f"{len(odd)} long/random names, e.g. {odd[0]}","Query names look encoded.","Inspect the domain and the host process.")
    for (s,x,port),g in d[d.dport.isin(list(RISKY))].groupby(["src","dst","dport"]):
        if len(g)>=3:
            add(g,s,x,g.proto.iloc[0],"Suspicious port communication","Low",40,f"{len(g)} packets to {port} ({RISKY[int(port)]})","A port number alone does not prove compromise.","Identify the service on that port.")
    for (s,x),g in d.groupby(["src","dst"]):
        mb=g["size"].sum()/1e6
        if not is_public(s) and is_public(x):
            back=d[(d.src==x)&(d.dst==s)]["size"].sum()/1e6
            if mb>=t["exfil_mb"] and mb>5*back:
                add(g,s,x,g.proto.mode()[0],"Potential data exfiltration","High",60,f"{mb:.1f} MB out, {back:.1f} MB back","Large one-way upload to an external host.","Confirm the destination and data owner.")
            starts=g[g["flags"]=="S"].time.sort_values().diff().dropna()
            if len(starts)+1>=t["beacon_min"] and starts.mean()>=2 and starts.std()/starts.mean()<=t["beacon_jitter"]:
                add(g,s,x,"TCP","Beaconing behaviour","High",75,f"{len(starts)+1} connections every {starts.mean():.1f}s","Very regular callbacks; also seen in legitimate updaters.","Check destination reputation and isolate if unknown.")
    for s,g in d[(d.dns!="")&(d.dport==53)].groupby("src"):
        if g.dns.nunique()>=t["dns_unique"]:
            add(g,s,g.dst.iloc[0],"DNS","DNS anomaly","Medium",60,f"{g.dns.nunique()} unique query names","Unusually varied DNS activity.","Review queried domains and the calling process.")
    if len(d):
        sec=d.time.astype(int).value_counts(); peak=sec.max()
        quiet=sec.reindex(range(sec.index.min(),sec.index.max()+1),fill_value=0).median()
        if peak>=100 and peak>=t["spike_factor"]*max(quiet,1):
            g=d[d.time.astype(int)==sec.idxmax()]
            add(g,g.src.mode()[0],g.dst.mode()[0],"Mixed","Unusual traffic volume","Low",50,f"{peak} packets/s against median {quiet:.0f}","Short traffic spike.","Compare with expected jobs and backups.")
    for (s,x,port),g in d[d.dport.isin(list(RISKY))&(d.proto=="TCP")].groupby(["src","dst","dport"]):
        if len(g)<3 or not (is_public(s) or is_public(x)): continue
        back=d[(d.src==x)&(d.dst==s)&(d.sport==port)]
        if port in (4444,31337) and g.payload.sum()>0 and back.payload.sum()>0:
            add(g,s,x,"TCP","Possible command-and-control session","Critical",80,f"Two-way data on external port {port}","Interactive-style session on a port common in attack tools.","Isolate the host and capture memory and logs.")
        else:
            add(g,s,x,"TCP","Suspicious external connection","High",65,f"{len(g)} packets to external port {port}","External traffic on a risky service port.","Verify business need; block if unexplained.")
    for (s,x),g in tcp[tcp["flags"].isin(["","F","FPU"])].groupby(["src","dst"]):
        if g.dport.nunique()>=t["scan_ports"]:
            add(g,s,x,"TCP","Stealth port scan (NULL/FIN/XMAS)","High",85,f"{g.dport.nunique()} ports probed with unusual flags","Flag patterns used to evade filters.","Block the source.")
    for (s,x),g in d[(d.proto=="UDP")&(d.dport<1024)].groupby(["src","dst"]):
        if g.dport.nunique()>=t["scan_ports"]:
            add(g,s,x,"UDP","UDP port scan","High",75,f"{g.dport.nunique()} distinct UDP ports","One host probed many UDP services.","Block the source.")
    for (s,port),g in syn.groupby(["src","dport"]):
        if not is_public(g.dst.iloc[0]) and g.dst.nunique()>=t["scan_ports"]:
            add(g,s,g.dst.iloc[0],"TCP","Horizontal port sweep","High",75,f"Port {port} tried on {g.dst.nunique()} hosts","One port probed across many internal hosts.","Isolate and check the source.")
    for s,g in d[[not is_public(a) and is_public(b) for a,b in zip(d.src,d.dst)]].groupby("src"):
        add(g,s,g.dst.iloc[0],"IP","External communication observed","Informational",100,f"{g.dst.nunique()} external destinations","Inventory note, not a threat by itself.","No action unless a destination is unexpected.")
    for s in {a["src"] for a in out}:
        hi=[a for a in out if a["src"]==s and a["severity"]=="High"]
        names={a["detection"] for a in hi}
        if len(names)>=2:
            add(d[d.src==s],s,hi[0]["dst"],"Mixed","Correlated multi-stage activity","Critical",80,", ".join(sorted(names)),"One source triggered several high-severity behaviours.","Open an incident and isolate the source.")
    return out

def verdict(df, alerts, bad_ips=()):
    weight = {
        "Critical": 45,
        "High": 25,
        "Medium": 12,
        "Low": 4,
        "Informational": 1
    }

    live = [
        a for a in alerts
        if a["status"] != "False positive"
        and a["severity"] != "Informational"
    ]

    score = min(
        100,
        int(
            sum(weight[a["severity"]] * a["confidence"] / 100 for a in live)
            + 30 * len(bad_ips)
        )
    )

    strong = [
        a for a in live
        if a["severity"] in ("Critical", "High")
        and a["confidence"] >= 70
    ]

    if len(df) < 20:
        return "INCONCLUSIVE", score, "Fewer than 20 packets: too little evidence."

    if (bad_ips and strong) or len({a["detection"] for a in strong}) >= 2:
        return "MALICIOUS", score, (
            f"{len(strong)} strong detections and "
            f"{len(bad_ips)} flagged IPs corroborate each other."
        )

    if live or bad_ips:
        return "SUSPICIOUS", score, (
            f"{len(live)} alerts and {len(bad_ips)} flagged IPs "
            "need analyst review; not conclusive."
        )

    return "CLEAN", score, (
        "No rule crossed its threshold. This does not prove the traffic is safe."
    )