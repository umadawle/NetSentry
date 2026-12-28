# 🛡️ NetSentry

### Automated PCAP Threat Detection \& Network Investigation Platform

NetSentry is a Python-based network security analysis platform designed to inspect PCAP/PCAPNG files, identify suspicious network activities, detect potential threats, and support network investigations through an interactive Streamlit dashboard.

The platform combines packet analysis, rule-based threat detection, IOC enrichment, IP geolocation, and security reporting to help analyze network traffic.

## 🚀 Key Features

* **PCAP Analysis:** Upload and analyze PCAP and PCAPNG files.
* **Packet Inspection:** Inspect packet details, protocols, source IPs, destination IPs, and ports.
* **Traffic Filtering:** Filter packets by protocol, IP address, ports, TCP flags, and packet size.
* **Threat Detection:** Identify suspicious activities such as port scanning and beaconing.
* **Security Alerts:** View detected alerts with severity levels.
* **Threat Intelligence:** Enrich IP addresses, domains, and URLs using external intelligence services.
* **IP Geolocation:** Visualize public IP locations on a geographic map.
* **IOC Analysis:** Extract and investigate Indicators of Compromise.
* **AI Investigator:** Optional AI-assisted investigation.
* **Network Investigation:** Analyze network conversations and traffic patterns.
* **PCAP Comparison:** Compare network capture files.
* **Reports:** Generate investigation reports.
* **History:** Maintain investigation records using SQLite.

## 🧰 Technologies Used

|Technology|Purpose|
|-|-|
|Python|Core development|
|Streamlit|Interactive dashboard|
|Scapy|Packet analysis|
|Pandas|Data processing|
|Plotly|Interactive visualizations|
|Folium|Geographic visualization|
|SQLite|Investigation history|
|VirusTotal API|Threat intelligence|
|AbuseIPDB API|IP reputation|
|URLScan|URL intelligence|
|ipwho.is|IP geolocation|

## 📂 Project Modules

|Module|Description|
|-|-|
|Overview|Project dashboard and investigation summary|
|PCAP Analyzer|PCAP upload and packet analysis|
|Network|Network traffic investigation and geolocation|
|Packets|Packet-level inspection and filtering|
|Alerts|Security alerts and severity analysis|
|Intelligence|IOC extraction and reputation enrichment|
|AI Investigator|Optional AI-assisted investigation|
|Reports|Investigation report generation|
|Compare|PCAP comparison|
|History|Previous investigation records|
|Settings|Detection thresholds and API configuration|

## ⚙️ Installation \& Setup

### 1\. Clone Repository

```bash
git clone https://github.com/umadawle/NetSentry.git
cd NetSentry
```

### 2\. Create Virtual Environment

**Windows:**

```powershell
python -m venv venv
venv\\Scripts\\activate
```

**Linux / Kali Linux:**

```bash
python3 -m venv venv
source venv/bin/activate
```

### 3\. Install Dependencies

```bash
pip install -r requirements.txt
```

### 4\. Configure Environment Variables

Create a `.env` file:

```powershell
Copy-Item .env.example .env
```

Add your API keys inside `.env` if required.

```env
VIRUSTOTAL\_API\_KEY=
ABUSEIPDB\_API\_KEY=
LLM\_API\_KEY=
```

API keys are optional. Some enrichment and AI features require their respective API configuration.

### 5\. Run Application

```bash
streamlit run app.py
```

Open the local Streamlit URL displayed in the terminal.

## 🎬 Project Demo

Watch the NetSentry platform demonstration:

[▶ Watch NetSentry Demo Video](demo/NetSentry-Demo-Compressed.mp4)

## 📸 Application Screenshots

### 1\. Dashboard Overview

!\[NetSentry Overview](screenshots/01-overview.png)

### 2\. PCAP Upload

!\[PCAP Upload](screenshots/02-pcap-upload.png)

### 3\. Traffic Filters

!\[Traffic Filters](screenshots/03-traffic-filters.png)

### 4\. Filter Results

!\[Filter Results](screenshots/04-filter-results.png)

### 5\. Traffic Visualization

!\[Traffic Visualization 1](screenshots/05-traffic-visualization-1.png)
!\[Traffic Visualization 2](screenshots/05-traffic-visualization-2.png)
!\[Traffic Visualization 3](screenshots/05-traffic-visualization-3.png)
!\[Traffic Visualization 4](screenshots/05-traffic-visualization-4.png)

### 6\. Geolocation Map

!\[Geolocation Map](screenshots/06-geolocation-map.png)

### 7\. Alert Severity

!\[Alert Severity](screenshots/07-alert-severity.png)

## 🔍 Threat Intelligence
## 🛡️ Detection Rules & Threat Scoring

NetSentry uses configurable, rule-based detection to identify suspicious network behaviour from packet metadata.

### Supported Detection Rules

| Detection Rule | Description | Default Threshold |
|---|---|---|
| Port Scan | Detects SYN requests to multiple destination ports | 20 distinct ports |
| SYN Flood Indicator | Detects excessive SYN requests with limited SYN-ACK responses | 100 SYN packets |
| Brute Force Indicator | Detects repeated connections to authentication services | 15 attempts |
| UDP Flood Indicator | Detects high UDP packet rates | 200 packets/second |
| ICMP Flood Indicator | Detects high ICMP packet rates | 50 packets/second |
| DNS Tunnelling Indicator | Detects unusually long or random DNS query names | 50 characters |
| DNS Anomaly | Detects unusually high DNS query diversity | 50 unique names |
| Potential Data Exfiltration | Detects large outbound transfers with limited return traffic | 10 MB |
| Beaconing Behaviour | Detects regularly repeated outbound connections | 8 connections |
| Suspicious Port Communication | Identifies communication involving commonly risky ports | 3 packets |
| Unusual Traffic Volume | Detects sudden traffic spikes | 10x median traffic |
| Horizontal Port Sweep | Detects one port probed across multiple internal hosts | 20 hosts |
| UDP Port Scan | Detects probes across multiple UDP ports | 20 ports |
| Stealth Port Scan | Detects NULL, FIN and XMAS scan patterns | 20 ports |
| Correlated Multi-stage Activity | Identifies multiple high-severity behaviours from one source | 2 detection types |

Additional detection includes possible command-and-control sessions and suspicious external connections.

### Threat Score Calculation

NetSentry calculates a risk score using alert severity, detection confidence, and flagged IP addresses.

**Severity Weights:**

| Severity | Weight |
|---|---:|
| Critical | 45 |
| High | 25 |
| Medium | 12 |
| Low | 4 |
| Informational | 1 |

**Formula:**

Threat Score = Sum of (Severity Weight × Confidence / 100) + (30 × Flagged IP Count)

The final score is capped at 100.

False-positive and Informational alerts are excluded from the score calculation.

### Investigation Verdicts

| Verdict | Meaning |
|---|---|
| CLEAN | No detection rule crossed its threshold. |
| SUSPICIOUS | Alerts or flagged IPs require analyst review. |
| MALICIOUS | Strong detections or flagged IPs provide corroborating evidence. |
| INCONCLUSIVE | Fewer than 20 packets are available for analysis. |

**Note:** Detection is heuristic-based. A suspicious alert or high score does not independently prove malicious activity. Analyst verification is recommended.

NetSentry supports IOC enrichment through:

* VirusTotal
* AbuseIPDB
* URLScan
* ipwho.is

The platform combines available reputation information with network behaviour evidence to calculate a threat score.

## 🧪 Sample Testing

## 🔑 API Configuration

NetSentry supports optional external services for threat intelligence, IP geolocation, and AI-assisted investigation.

### Supported Services

| Service | API Key Required | Functionality |
|---|---|---|
| VirusTotal | Yes | IP, domain, and URL reputation analysis |
| AbuseIPDB | Yes | IP abuse confidence score checking |
| URLScan | No | Searches existing URL scan records |
| ipwho.is | No | Public IP geolocation |
| Ollama | No API key for local setup | Local AI-assisted investigation |
| External AI Provider | Yes | AI-assisted network investigation |

### API Key Setup

1. Create an account with VirusTotal to obtain an API key.
2. Create an account with AbuseIPDB to obtain an API key.
3. Add the keys to your local `.env` file.

Example:

```env
VIRUSTOTAL_API_KEY=your_virustotal_api_key
ABUSEIPDB_API_KEY=your_abuseipdb_api_key
LLM_API_KEY=your_ai_provider_api_key
LLM_BASE_URL=https://api.openai.com/v1
OLLAMA_URL=http://localhost:11434
AI_MODEL=llama3.1
```

### AI Investigator Configuration

NetSentry supports two AI investigation options:

- **Ollama:** Uses a locally configured Ollama server and model.
- **External API:** Uses an external AI provider configured through `LLM_BASE_URL`, `LLM_API_KEY`, and the selected model.

AI investigation is optional. Rule-based threat detection works independently of AI availability.

**Important:** Never share or upload actual API keys. Keep credentials inside your local `.env` file.
## 🔐 Security \& Limitations

* Detection is based on heuristics and available intelligence, not definitive proof of compromise.
* HTTPS payloads are not decrypted.
* IP geolocation is approximate.
* Private and reserved IP addresses are excluded from external reputation lookups.
* External API availability and rate limits may affect enrichment.
* PCAP uploads are subject to application size and packet-processing limits.

## 🎯 Project Objective

The objective of NetSentry is to simplify network traffic investigation by combining packet analysis, threat detection, IOC enrichment, and security visualization in one platform.





\## 🔒 Data Privacy \& External API Usage



NetSentry uses external services for IP geolocation, threat intelligence enrichment and AI-based investigation.



\### External Services and Data Shared



| Service | Data Shared | Purpose |

|---|---|---|

| ipwho.is | Public IP addresses | IP geolocation, country, city and ISP information |

| VirusTotal | Public IPs, domains and URLs | Threat reputation analysis |

| AbuseIPDB | Public IP addresses | Abuse confidence score checking |

| URLScan | Extracted URLs as search queries | Search existing scan records |

| External AI Provider | Protocol statistics, up to 30 alerts, threat intelligence and network verdict | AI-based investigation |

| Ollama | Investigation summary | Local AI investigation |



\### Privacy Notes



\- Private and reserved IP addresses are not sent for IP reputation lookups.

\- PCAP files are not automatically uploaded to URLScan. NetSentry searches existing URLScan records only.

\- External AI providers receive summarized network investigation data, not the complete PCAP file.

\- The AI investigation summary is limited to 12,000 characters.

\- Ollama can be used for local AI investigation when configured to run locally.

\- VirusTotal and AbuseIPDB enrichment requires their respective API keys.

\- API keys must be stored in the local `.env` file and must never be uploaded to GitHub.

## 🔒 Data Privacy & External API Usage

NetSentry uses external services for IP geolocation, threat intelligence enrichment and AI-based investigation.

### External Services and Data Shared

| Service | Data Shared | Purpose |
|---|---|---|
| ipwho.is | Public IP addresses | IP geolocation, country, city and ISP information |
| VirusTotal | Public IPs, domains and URLs | Threat reputation analysis |
| AbuseIPDB | Public IP addresses | Abuse confidence score checking |
| URLScan | Extracted URLs as search queries | Search existing scan records |
| External AI Provider | Protocol statistics, up to 30 alerts, threat intelligence and network verdict | AI-based investigation |
| Ollama | Investigation summary | Local AI investigation |

### Privacy Notes

- Private and reserved IP addresses are not sent for IP reputation lookups.
- PCAP files are not automatically uploaded to URLScan.
- URLScan searches existing scan records only.
- External AI providers receive summarized network investigation data, not the complete PCAP file.
- AI investigation summaries are limited to 12,000 characters.
- Ollama can be used for local AI investigation when configured locally.
- API keys must be stored in the local `.env` file and never uploaded to GitHub.

📄 License

This project is licensed under the MIT License.

