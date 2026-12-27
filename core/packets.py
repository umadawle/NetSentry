import pandas as pd
from scapy.all import PcapReader, IP, IPv6, TCP, UDP, ICMP, ARP, DNSQR, Raw

COLS="no time src dst sport dport proto size flags dns http host url user_agent tls_sni payload".split()

def parse(path, limit=200_000):
    """Stream packets. Returns (DataFrame, warnings)."""
    rows, warn = [], []
    try:
        with PcapReader(path) as reader:
            for n, p in enumerate(reader, 1):
                if n > limit:
                    warn.append(f"Stopped at {limit:,} packets; results are partial."); break
                r = dict.fromkeys(COLS)
                r.update(no=n, time=float(p.time), size=len(p), proto="Other", flags="", dns="", http="", host="", url="", user_agent="", tls_sni="", payload=0)
                ip = p.getlayer(IP) or p.getlayer(IPv6)
                if ip: r.update(src=ip.src, dst=ip.dst, proto="IP")
                elif ARP in p: r.update(src=p[ARP].psrc, dst=p[ARP].pdst, proto="ARP")
                for layer, name in ((TCP,"TCP"),(UDP,"UDP")):
                    if layer in p:
                        l=p[layer]; r.update(proto=name, sport=l.sport, dport=l.dport, payload=len(l.payload))
                if TCP in p: r["flags"]=str(p[TCP].flags)
                if ICMP in p: r["proto"]="ICMP"
                if DNSQR in p: r["dns"]=p[DNSQR].qname.decode(errors="replace").rstrip(".")
                if TCP in p and Raw in p:
                    raw=bytes(p[Raw])[:65536]
                    if raw.startswith((b"GET ",b"POST ",b"PUT ",b"HEAD ",b"PATCH ",b"DELETE ",b"HTTP/")):
                        text=raw.decode(errors="replace")
                        r["http"]=text[:2000]
                        import re
                        hm=re.search(r"(?im)^host\s*:\s*([^\r\n]+)",text)
                        um=re.search(r"(?im)^user-agent\s*:\s*([^\r\n]+)",text)
                        if hm:
                            r["host"]=hm.group(1).strip()
                            first=text.splitlines()[0].split()
                            if len(first)>=2 and first[1].startswith("/"):
                                r["url"]="http://"+r["host"].split(":")[0]+first[1]
                        if um: r["user_agent"]=um.group(1).strip()[:512]
                    # TLS SNI is metadata visible in ClientHello, not decrypted content.
                    try:
                        from scapy.layers.tls.handshake import TLSClientHello
                        from scapy.layers.tls.extensions import TLS_Ext_ServerName
                        hello=p.getlayer(TLSClientHello)
                        if hello:
                            for ext in hello.ext or []:
                                if isinstance(ext,TLS_Ext_ServerName):
                                    names=getattr(ext,"servernames",[]) or []
                                    if names: r["tls_sni"]=names[0].servername.decode(errors="replace")
                    except Exception:
                        pass
                rows.append(r)
    except Exception as e:
        warn.append(f"Capture could not be fully read ({type(e).__name__}).")
    df=pd.DataFrame(rows, columns=COLS)
    for c in ("sport","dport"): df[c]=df[c].astype("Int64")
    return df, warn
