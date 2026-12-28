import os, pandas as pd, pytest, requests
from scapy.all import Ether,IP,TCP,wrpcap,PcapNgWriter
from streamlit.testing.v1 import AppTest
from core import packets,detect,services,store
A,B,X="192.168.1.5","192.168.1.9","8.8.8.8"

def frame(n,**kw):
    rows=[]
    for i in range(n):
        r=dict(no=i,time=1000+i*.001,src=A,dst=B,sport=40000+i,dport=80,proto="TCP",size=100,flags="A",dns="",http="",payload=0)
        r.update({k:v(i) if callable(v) else v for k,v in kw.items()}); rows.append(r)
    return pd.DataFrame(rows)

CASES={"Port scan":frame(30,flags="S",dport=lambda i:i+1),
 "SYN flood indicator":frame(150,flags="S"),
 "Brute force indicator":frame(20,flags="S",dport=22),
 "UDP flood indicator":frame(300,proto="UDP"),
 "ICMP flood indicator":frame(80,proto="ICMP"),
 "DNS tunnelling indicator":frame(8,proto="UDP",dport=53,dns=lambda i:"a"*60+f"{i}.example.com"),
 "DNS anomaly":frame(60,proto="UDP",dport=53,dns=lambda i:f"h{i}.example.com"),
 "Suspicious port communication":frame(4,dport=23),
 "Potential data exfiltration":frame(12,dst=X,size=1_000_000),
 "Beaconing behaviour":frame(10,dst=X,flags="S",time=lambda i:i*30),
 "Unusual traffic volume":frame(201,time=lambda i:i if i<50 else 25),
 "Suspicious external connection":frame(4,dst=X,dport=1337)}

@pytest.mark.parametrize("name",CASES)
def test_rule(name): assert name in [a["detection"] for a in detect.detect(CASES[name])]

def test_critical_and_clean():
    c2=pd.concat([frame(4,dst=X,dport=4444,payload=10),frame(4,src=X,dst=A,sport=4444,payload=10)])
    assert "Critical" in [a["severity"] for a in detect.detect(c2)]
    multi=pd.concat([CASES["Port scan"],CASES["Beaconing behaviour"]])
    assert "Correlated multi-stage activity" in [a["detection"] for a in detect.detect(multi)]
    assert detect.verdict(frame(30),detect.detect(frame(30)))[0]=="CLEAN"
    assert detect.verdict(frame(3),[])[0]=="INCONCLUSIVE"

class R:
    status_code=200
    def __init__(s,j): s.j=j
    def raise_for_status(s): pass
    def json(s): return s.j

def test_intel_and_ai(monkeypatch):
    def get(url,**k):
        if "virustotal" in url: return R({"data":{"attributes":{"last_analysis_stats":{"malicious":5}}}})
        if "abuseipdb" in url: return R({"data":{"abuseConfidenceScore":90,"countryCode":"US"}})
        return R({"country":"US"})
    monkeypatch.setattr(requests,"get",get)
    for k in ("VIRUSTOTAL_API_KEY","ABUSEIPDB_API_KEY","LLM_API_KEY"): monkeypatch.setenv(k,"test")
    r=services.lookup(X); assert r["malicious"] and r["abuse_score"]==90
    assert "private" in services.lookup(A)["error"]
    monkeypatch.setattr(requests,"post",lambda url,**k:R({"message":{"content":"ok"}} if "api/chat" in url else {"choices":[{"message":{"content":"ok"}}]}))
    assert services.investigate("x","Ollama","m")=="ok"==services.investigate("x","External API","m")
    def down(*a,**k): raise requests.ConnectionError
    monkeypatch.setattr(requests,"post",down)
    assert "unavailable" in services.investigate("x","Ollama","m")

def test_files_storage_pdf(tmp_path,monkeypatch):
    monkeypatch.setenv("NETSENTRY_DB",str(tmp_path/"t.db"))
    f=str(tmp_path/"a.pcapng"); w=PcapNgWriter(f); w.write(Ether()/IP(src=A,dst=B)/TCP()); w.close()
    assert len(packets.parse(f)[0])==1
    (tmp_path/"e").write_bytes(b""); assert packets.parse(str(tmp_path/"e"))[0].empty
    a=detect.detect(CASES["Port scan"]); store.set_status("c",a[0],"Resolved","done")
    assert store.restore("c",a)[0]["status"]=="Resolved"
    assert store.pdf("x",CASES["Port scan"],a,"SUSPICIOUS",20,"r","",[]).startswith(b"%PDF")

PAGES=["Overview","Packets","Network","Alerts","Intelligence","AI Investigator","Reports","Compare","History","Settings"]
def test_new_rules():
    names=lambda d:[a["detection"] for a in detect.detect(d)]
    port=lambda i:i+1
    for fl in ("","F","FPU"): assert "Stealth port scan (NULL/FIN/XMAS)" in names(frame(25,flags=fl,dport=port))
    assert "UDP port scan" in names(frame(25,proto="UDP",dport=port))
    assert "Horizontal port sweep" in names(frame(25,flags="S",dst=lambda i:f"10.0.0.{i}"))
    info=detect.detect(frame(30,dst=X))
    assert [a["severity"] for a in info]==["Informational"] and detect.verdict(frame(30,dst=X),info)[0]=="CLEAN"

def test_app(tmp_path,monkeypatch):
    monkeypatch.setenv("NETSENTRY_DB",str(tmp_path/"t.db"))
    monkeypatch.setattr(services,"lookup",lambda ip:dict(ip=ip,latitude=1.0,longitude=2.0,country="X",malicious=False))
    monkeypatch.setattr(services,"investigate",lambda *a:"mock finding")
    at=AppTest.from_file(os.path.abspath("app.py"),default_timeout=60).run()
    at.sidebar.checkbox[0].check().run()
    go=lambda p:next(r for r in at.sidebar.radio if r.label=="Workspace").set_value(p).run()
    press=lambda label:next(b for b in at.button if b.label==label).click().run()
    for p in PAGES: go(p); assert not at.exception,p
    go("Network"); press("Locate external hosts"); assert not at.exception
    go("Intelligence"); press("Run IOC enrichment"); assert not at.exception
    go("AI Investigator"); press("Investigate"); assert any("mock finding" in m.value for m in at.markdown)
    go("Alerts"); next(s for s in at.selectbox if s.label=="New status").set_value("Resolved"); press("Update status")
    assert store.db().execute("select status from incidents").fetchone()[0]=="Resolved"
    go("Settings"); at.number_input[0].set_value(33); press("Save Thresholds")
    assert store.load_thresholds(detect.DEFAULTS)["scan_ports"]==33

def test_compare_view():
    def view():
        from core import packets,detect
        from dashboard import compare
        d,_=packets.parse("samples/demo.pcap"); a=detect.detect(d)
        compare.show(d,a,d.head(40),detect.detect(d.head(40)),"a","b")
    at=AppTest.from_function(view,default_timeout=60).run()
    assert not at.exception and len(at.metric)==4


def test_ioc_extraction_and_verdict():
    from core import ioc
    rows = pd.DataFrame([dict(src="8.8.8.8", dst="1.1.1.1", dns="example.com", url="http://example.com/login", http="GET /login HTTP/1.1\\r\\nHost: example.com\\r\\nUser-Agent: TestAgent/1.0", host="example.com", user_agent="TestAgent/1.0", tls_sni="example.com")])
    found = ioc.extract(rows)
    assert "8.8.8.8" in found["ips"]
    assert "example.com" in found["domains"]
    assert any("example.com/login" in u for u in found["urls"])
    assert "TestAgent/1.0" in found["user_agents"]
    sc, ev = ioc.score([{"type":"ip","value":"8.8.8.8","virustotal":{"malicious":True}}], [])
    assert sc == 30 and ev
    assert ioc.verdict(0, 30, [{"checked":True,"type":"ip","value":"8.8.8.8"}], [])[0] == "INCONCLUSIVE"




