# NetSentry – System Architecture

## 1. Overview

NetSentry is a Python-based PCAP Threat Detection and Network Investigation Platform built using Streamlit. It analyzes network packet captures, identifies suspicious activities, extracts Indicators of Compromise (IOCs), and provides security insights through an interactive dashboard.

## 2. System Architecture

The application follows a modular architecture consisting of:

- **Presentation Layer:** Streamlit dashboard and visualization.
- **Processing Layer:** PCAP parsing, packet analysis, and threat detection.
- **Threat Intelligence Layer:** IOC extraction and external reputation lookups.
- **Storage Layer:** SQLite database for investigation history and configurations.
- **Reporting Layer:** Investigation reports and PDF generation.

## 3. Project Structure

```text
NetSentry/
│
├── app.py
├── requirements.txt
├── README.md
├── ARCHITECTURE.md
├── LICENSE
├── .env.example
├── .gitignore
│
├── core/
│   ├── packets.py
│   ├── detect.py
│   ├── ioc.py
│   ├── services.py
│   └── store.py
│
├── dashboard/
│   ├── overview.py
│   ├── pcap_analyzer.py
│   ├── network_investigation.py
│   ├── alerts_page.py
│   ├── threat_intelligence.py
│   ├── ai_investigator.py
│   ├── reports.py
│   ├── compare.py
│   ├── history.py
│   ├── charts.py
│   └── theme.py
│
├── samples/
├── screenshots/
├── demo/
└── tests/
```

## 4. Core Modules

| Module | Responsibility |
|---|---|
| packets.py | Parses PCAP files and extracts packet information. |
| detect.py | Detects suspicious network activities and generates alerts. |
| ioc.py | Extracts IOCs and calculates threat scores. |
| services.py | Handles external threat intelligence and AI service requests. |
| store.py | Manages SQLite storage, thresholds, statistics, and PDF generation. |

## 5. Dashboard Modules

| Module | Responsibility |
|---|---|
| overview.py | Displays investigation overview. |
| pcap_analyzer.py | PCAP upload, packet inspection, and filtering. |
| network_investigation.py | Network traffic investigation. |
| alerts_page.py | Displays security alerts and severity. |
| threat_intelligence.py | IOC enrichment and threat intelligence. |
| ai_investigator.py | Optional AI-assisted investigation. |
| reports.py | Investigation report interface. |
| compare.py | Compares PCAP captures. |
| history.py | Displays previous investigations. |
| charts.py | Generates traffic visualizations. |
| theme.py | Dashboard styling and UI components. |

## 6. PCAP Analysis Workflow

1. User uploads a PCAP or PCAPNG file.
2. Application temporarily processes the uploaded capture.
3. Scapy parses network packets.
4. Packet information is processed using Pandas.
5. Detection engine analyzes suspicious network behaviour.
6. Alerts and threat scores are generated.
7. Results are displayed through the Streamlit dashboard.

## 7. Threat Intelligence Workflow

1. Extract IP addresses, domains, and URLs from network traffic.
2. Identify relevant Indicators of Compromise.
3. Query supported external intelligence services.
4. Collect available reputation information.
5. Combine available intelligence with network behaviour evidence.
6. Present investigation results.

## 8. Storage and Reporting

NetSentry uses SQLite to maintain investigation history and detection configurations.

Investigation reports can be generated in PDF format with relevant packet, alert, threat score, and IOC information.

## 9. Technologies

- Python
- Streamlit
- Scapy
- Pandas
- Plotly
- Folium
- SQLite
- VirusTotal API
- AbuseIPDB API
- URLScan
- ipwho.is

## 10. Security Considerations

- API credentials are configured through environment variables.
- `.env` is excluded from version control.
- Detection results are heuristic indicators, not definitive proof of compromise.
- HTTPS payloads are not decrypted.
- IP geolocation is approximate.
- External intelligence depends on API availability and rate limits.