"""Extract observable indicators from packet metadata without decrypting TLS."""
import ipaddress, re
from urllib.parse import urljoin, urlparse, urlunparse, parse_qsl, urlencode

URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.I)
HOST_RE = re.compile(rb"(?im)^host\s*:\s*([^\r\n]+)")
UA_RE = re.compile(rb"(?im)^user-agent\s*:\s*([^\r\n]+)")


def _is_nonpublic_ip(host):
    try:
        addr = ipaddress.ip_address(host)
        return not addr.is_global or addr.is_multicast
    except (ValueError, TypeError):
        return False

def _is_ip_address(value):
    try:
        ipaddress.ip_address(value)
        return True
    except (ValueError, TypeError):
        return False

def _is_public_ip(value):
    try:
        addr = ipaddress.ip_address(value)
        return addr.is_global and not addr.is_multicast
    except (ValueError, TypeError):
        return False

def _clean_url(value):
    try:
        parsed = urlparse(value)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return None
        tracking = ("utm_", "fbclid", "gclid")
        query = [(k, v) for k, v in parse_qsl(parsed.query) if not k.lower().startswith(tracking)]
        return urlunparse((parsed.scheme.lower(), parsed.netloc.lower(), parsed.path, parsed.params, urlencode(query), ""))
    except (ValueError, TypeError):
        return None

def extract(df):
    ips, domains, urls, agents = set(), set(), set(), set()
    for _, row in df.iterrows():
        for col in ("src", "dst"):
            value = row.get(col)
            if value and str(value) not in ("nan", "None"):
                ips.add(str(value))
        dns = str(row.get("dns") or "").strip().rstrip(".")
        if dns and dns.lower() not in ("nan", "none"):
            domains.add(dns.lower())
        for col in ("url", "http", "host", "user_agent", "tls_sni"):
            value = row.get(col)
            if not value or str(value).lower() in ("nan", "none"):
                continue
            text = str(value)
            if col == "url" or text.lower().startswith(("http://", "https://")):
                for u in URL_RE.findall(text):
                    urls.add(u.rstrip(".,);]"))
            if col in ("host", "tls_sni"):
                domains.add(text.lower().split(":")[0].rstrip("."))
            if col == "user_agent":
                agents.add(text[:512])
            if col == "http":
                raw = text.encode("latin1", errors="ignore")
                host = HOST_RE.search(raw)
                ua = UA_RE.search(raw)
                if host:
                    h = host.group(1).decode(errors="replace").strip().lower()
                    domains.add(h.split(":")[0])
                    first = text.splitlines()[0] if text else ""
                    parts = first.split()
                    if len(parts) >= 2 and parts[1].startswith("/"):
                        urls.add(urljoin("http://" + h, parts[1]))
                if ua:
                    agents.add(ua.group(1).decode(errors="replace").strip()[:512])
    # Exclude obvious non-domain values accidentally found in host-like fields.
    domains = {
    d for d in domains
    if "." in d
    and " " not in d
    and len(d) < 254
    and not d.endswith((".in-addr.arpa", ".ip6.arpa"))
    and not _is_ip_address(d)
}
    ips = {ip for ip in ips if _is_public_ip(ip)}

    cleaned_urls = set()
    for url in urls:
        cleaned = _clean_url(url)
        if cleaned and not (
            urlparse(cleaned).hostname and
            _is_nonpublic_ip(urlparse(cleaned).hostname)
        ):
            cleaned_urls.add(cleaned)
    urls = cleaned_urls
    return {"ips": sorted(ips), "domains": sorted(domains), "urls": sorted(urls), "user_agents": sorted(agents)}


def score(results, alerts):
    """Evidence-based capped score; safely ignores invalid entries."""
    total = 0
    evidence = []

    for item in results or []:
        if not isinstance(item, dict):
            continue

        value = item.get("value", "")

        for source, weight in (
            ("virustotal", 30),
            ("urlscan", 25),
            ("abuseipdb", 25),
        ):
            result = item.get(source) or {}

            if not isinstance(result, dict):
                continue

            if result.get("malicious"):
                total += weight
                evidence.append(
                    f"{source} flagged {item.get('type')} {value}"
                )
            elif result.get("suspicious"):
                total += weight // 2
                evidence.append(
                    f"{source} marked {item.get('type')} {value} suspicious"
                )

    sev_weight = {
        "Critical": 25,
        "High": 15,
        "Medium": 7,
        "Low": 2,
    }

    for alert in alerts or []:
        if not isinstance(alert, dict):
            continue

        if alert.get("status") != "False positive":
            weight = sev_weight.get(alert.get("severity"), 0)

            if weight:
                try:
                    confidence = float(alert.get("confidence", 0))
                except (TypeError, ValueError):
                    confidence = 0

                total += weight * confidence / 100
                evidence.append(
                    f"{alert.get('severity')} behaviour alert: "
                    f"{alert.get('detection')}"
                )

    return min(100, round(total)), evidence


def verdict(score_value, packet_count, results, alerts):
    if packet_count < 20:
        return "INCONCLUSIVE", "Fewer than 20 packets; insufficient capture evidence."

    results = [r for r in (results or []) if isinstance(r, dict)]
    alerts = [a for a in (alerts or []) if isinstance(a, dict)]

    def successful(r, key):
        item = r.get(key) or {}
        return isinstance(item, dict) and bool(item) and not item.get("error")

    checked = [
        r for r in results
        if r.get("checked") and any(
            successful(r, k)
            for k in ("virustotal", "urlscan", "abuseipdb")
        )
    ]

    positives = sum(
        bool(
            (r.get("virustotal") or {}).get("malicious")
            or (r.get("urlscan") or {}).get("malicious")
            or (r.get("abuseipdb") or {}).get("malicious")
        )
        for r in checked
    )

    strong = any(
        a.get("severity") in ("Critical", "High")
        and a.get("confidence", 0) >= 70
        for a in alerts
    )

    if score_value >= 60 and (positives or strong):
        return "MALICIOUS", "Multiple reputation/behaviour indicators support a malicious assessment."

    if score_value >= 25 or positives or any(
        a.get("severity") in ("Medium", "High", "Critical")
        for a in alerts
    ):
        return "SUSPICIOUS", "One or more indicators require analyst review; evidence is not conclusive."

    if checked and all(
        not any(
            (r.get(s) or {}).get("malicious")
            or (r.get(s) or {}).get("suspicious")
            for s in ("virustotal", "urlscan", "abuseipdb")
        )
        for r in checked
    ):
        return "BENIGN", "Checked indicators were not flagged and no significant behaviour alert was found. This is not proof of safety."

    return "INCONCLUSIVE", "No sufficient threat-intelligence evidence is available for a confident verdict."









