import io, os, json, sqlite3, datetime as dt
import ipaddress
from xml.sax.saxutils import escape
from reportlab.platypus import SimpleDocTemplate, Paragraph, Table, Spacer
from reportlab.graphics.shapes import Drawing, String
from reportlab.graphics.charts.barcharts import VerticalBarChart
from reportlab.lib.colors import HexColor
from reportlab.lib.styles import getSampleStyleSheet

def db():
    c=sqlite3.connect(os.getenv("NETSENTRY_DB","netsentry.db"))
    c.execute("create table if not exists incidents(capture text,fp text,status text,notes text,updated text,primary key(capture,fp))")
    c.execute("create table if not exists runs(id integer primary key,at text,file text,packets int,score int,verdict text,alerts text)")
    c.execute("create table if not exists settings(key text primary key,value text)")
    have={r[1] for r in c.execute("pragma table_info(runs)")}
    for col in ("capture","stats"):
        if col not in have: c.execute(f"alter table runs add column {col} text")
    return c

def load_thresholds(defaults):
    c=db(); saved=dict(c.execute("select key,value from settings")); c.close()
    return {k:type(v)(float(saved.get(k,v))) for k,v in defaults.items()}

def save_thresholds(values):
    c=db()
    with c: c.executemany("insert or replace into settings values(?,?)",[(k,str(v)) for k,v in values.items()])
    c.close()

def stats(df):
    return dict(protocols=df.proto.value_counts().to_dict(),sources=df.src.value_counts().head(10).to_dict(),
        timeline=df.time.astype(int).value_counts().sort_index().to_dict(),bytes=int(df["size"].sum()))

def save(file,packets,score,verdict,alerts,summary=None,capture=""):
    c=db()
    with c: c.execute("insert into runs(at,file,packets,score,verdict,alerts,capture,stats) values(?,?,?,?,?,?,?,?)",(dt.datetime.now().isoformat(timespec="seconds"),file,packets,score,verdict,json.dumps(alerts),capture,json.dumps(summary or {})))
    c.close()

def fp(a): return "|".join(str(a[k]) for k in ("detection","src","dst","evidence"))

def set_status(capture,a,status,notes=""):
    c=db()
    with c: c.execute("insert or replace into incidents values(?,?,?,?,?)",(capture,fp(a),status,notes,dt.datetime.now().isoformat(timespec="seconds")))
    c.close()

def restore(capture,alerts):
    c=db(); saved={r[0]:r[1:] for r in c.execute("select fp,status,notes from incidents where capture=?",(capture,))}; c.close()
    for a in alerts: a["status"],a["notes"]=saved.get(fp(a),("Open",""))
    return alerts

def chart(counts,title):
    d=Drawing(450,170); b=VerticalBarChart()
    b.x,b.y,b.width,b.height=40,25,390,120
    b.data=[[int(v) for v in counts.values()]]; b.categoryAxis.categoryNames=[str(k) for k in counts]
    b.valueAxis.valueMin=0; b.bars[0].fillColor=HexColor("#0891b2")
    d.add(b); d.add(String(40,155,title,fontSize=11)); return d

def brand(c,doc):
    w,h=doc.pagesize
    c.setFillColor(HexColor("#0c1424")); c.rect(0,h-42,w,42,fill=1,stroke=0)
    c.setFillColor(HexColor("#22d3ee")); c.setFont("Helvetica-Bold",15); c.drawString(72,h-27,"NetSentry")
    c.setFillColor(HexColor("#475569")); c.setFont("Helvetica",8); c.drawRightString(w-72,30,f"Page {doc.page}")

def pdf(name,df,alerts,verdict,score,reason,ai,iocs):
    buf=io.BytesIO(); s=getSampleStyleSheet(); story=[]
    def p(text,style="BodyText"): story.append(Paragraph(escape(str(text)).replace("\n","<br/>"),s[style]))
    def table(rows): story.append(Table([[Paragraph(escape(str(c)),s["BodyText"]) for c in r] for r in rows],style=[("GRID",(0,0),(-1,-1),.4,"#8899aa")])); story.append(Spacer(1,10))
    p("NetSentry investigation report","Title")
    p(f"File: {name}\nGenerated: {dt.datetime.now():%Y-%m-%d %H:%M}")
    p("Executive summary","Heading2"); p(f"Final verdict: {verdict} (score {score}/100). {reason}")
    p("Network statistics","Heading2"); table([["Packets",len(df)],["Source IPs",df.src.nunique()],["Destination IPs",df.dst.nunique()],["Bytes",int(df["size"].sum())]])
    p("Protocol distribution","Heading2"); table([["Protocol","Packets"]]+[[k,v] for k,v in df.proto.value_counts().items()])
    story.append(chart(df.proto.value_counts().to_dict(),"Packets by protocol"))
    story.append(chart({k:sum(a["severity"]==k for a in alerts) for k in ("Critical","High","Medium","Low","Informational")},"Alerts by severity"))
    p("Suspicious IP addresses","Heading2"); suspicious_ips = {ip for a in alerts for ip in (a["src"], a["dst"]) if ipaddress.ip_address(ip).is_global}; p(", ".join(sorted(suspicious_ips)) or "None")
    p("Findings","Heading2")
    for a in alerts:
        p(f"{a['id']} {a['detection']} [{a['severity']}, {a['confidence']}%]","Heading3")
        p(f"{a['src']} to {a['dst']}\nEvidence: {a['evidence']}\nMitigation: {a['action']}\nStatus: {a['status']}")
    if not alerts: p("No detections.")
    p("Severity breakdown","Heading2")
    for k in ("Critical","High","Medium","Low","Informational"): p(f"{k}: {sum(a['severity']==k for a in alerts)}")
    p("Indicators of Compromise (Candidates)", "Heading2")
    if iocs:
        ioc_rows = []
        for i in range(0, len(iocs), 2):
            left = Paragraph(escape(str(iocs[i])), s["BodyText"])
            right = Paragraph(escape(str(iocs[i+1])) if i+1 < len(iocs) else "", s["BodyText"])
            ioc_rows.append([left, right])
        story.append(Table(ioc_rows, colWidths=[234, 234], style=[
            ("VALIGN", (0,0), (-1,-1), "TOP"),
            ("LEFTPADDING", (0,0), (-1,-1), 5),
            ("RIGHTPADDING", (0,0), (-1,-1), 5),
            ("BOTTOMPADDING", (0,0), (-1,-1), 4)
        ]))
        story.append(Spacer(1,10))
    else:
        p("None")
    p("AI investigation","Heading2"); p(ai or "Not run.")
    SimpleDocTemplate(buf).build(story,onFirstPage=brand,onLaterPages=brand); return buf.getvalue()




