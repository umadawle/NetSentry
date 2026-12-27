# 🛡️ NetSentry
### Automated PCAP Threat Detection & Network Investigation Platform

NetSentry is a Python-based network security analysis platform designed to inspect PCAP/PCAPNG files, identify suspicious network activities, detect potential threats, and support network investigations through an interactive Streamlit dashboard.

The platform combines packet analysis, rule-based threat detection, IOC enrichment, IP geolocation, and security reporting to help analyze network traffic.

## 🚀 Key Features

- **PCAP Analysis:** Upload and analyze PCAP and PCAPNG files.
- **Packet Inspection:** Inspect packet details, protocols, source IPs, destination IPs, and ports.
- **Traffic Filtering:** Filter packets by protocol, IP address, ports, TCP flags, and packet size.
- **Threat Detection:** Identify suspicious activities such as port scanning and beaconing.
- **Security Alerts:** View detected alerts with severity levels.
- **Threat Intelligence:** Enrich IP addresses, domains, and URLs using external intelligence services.
- **IP Geolocation:** Visualize public IP locations on a geographic map.
- **IOC Analysis:** Extract and investigate Indicators of Compromise.
- **AI Investigator:** Optional AI-assisted investigation.
- **Network Investigation:** Analyze network conversations and traffic patterns.
- **PCAP Comparison:** Compare network capture files.
- **Reports:** Generate investigation reports.
- **History:** Maintain investigation records using SQLite.

## 🧰 Technologies Used

| Technology | Purpose |
|---|---|
| Python | Core development |
| Streamlit | Interactive dashboard |
| Scapy | Packet analysis |
| Pandas | Data processing |
| Plotly | Interactive visualizations |
| Folium | Geographic visualization |
| SQLite | Investigation history |
| VirusTotal API | Threat intelligence |
| AbuseIPDB API | IP reputation |
| URLScan | URL intelligence |
| ipwho.is | IP geolocation |

## 📂 Project Modules

| Module | Description |
|---|---|
| Overview | Project dashboard and investigation summary |
| PCAP Analyzer | PCAP upload and packet analysis |
| Network | Network traffic investigation and geolocation |
| Packets | Packet-level inspection and filtering |
| Alerts | Security alerts and severity analysis |
| Intelligence | IOC extraction and reputation enrichment |
| AI Investigator | Optional AI-assisted investigation |
| Reports | Investigation report generation |
| Compare | PCAP comparison |
| History | Previous investigation records |
| Settings | Detection thresholds and API configuration |

## ⚙️ Installation & Setup

### 1. Clone Repository

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
cd YOUR_PROJECT_FOLDER
```

### 2. Create Virtual Environment

**Windows:**

```powershell
python -m venv venv
venv\Scripts\activate
```

**Linux / Kali Linux:**

```bash
python3 -m venv venv
source venv/bin/activate
```

### 3. Install Dependencies

```bash
pip install -r requirements.txt
```

### 4. Configure Environment Variables

Create a `.env` file:

```powershell
Copy-Item .env.example .env
```

Add your API keys inside `.env` if required.

```env
VIRUSTOTAL_API_KEY=
ABUSEIPDB_API_KEY=
LLM_API_KEY=
```

API keys are optional. Some enrichment and AI features require their respective API configuration.

### 5. Run Application

```bash
streamlit run app.py
```

Open the local Streamlit URL displayed in the terminal.

## 🎬 Project Demo

Watch the NetSentry platform demonstration:

[▶ Watch NetSentry Demo Video](demo/NetSentry-Demo-Compressed.mp4)

## 📸 Application Screenshots

### 1. Dashboard Overview
![NetSentry Overview](screenshots/01-overview.png)

### 2. PCAP Upload
![PCAP Upload](screenshots/02-pcap-upload.png)

### 3. Traffic Filters
![Traffic Filters](screenshots/03-traffic-filters.png)

### 4. Filter Results
![Filter Results](screenshots/04-filter-results.png)

### 5. Traffic Visualization
![Traffic Visualization 1](screenshots/05-traffic-visualization-1.png)
![Traffic Visualization 2](screenshots/05-traffic-visualization-2.png)
![Traffic Visualization 3](screenshots/05-traffic-visualization-3.png)
![Traffic Visualization 4](screenshots/05-traffic-visualization-4.png)

### 6. Geolocation Map
![Geolocation Map](screenshots/06-geolocation-map.png)

### 7. Alert Severity
![Alert Severity](screenshots/07-alert-severity.png)

## 🔍 Threat Intelligence

NetSentry supports IOC enrichment through:

- VirusTotal
- AbuseIPDB
- URLScan
- ipwho.is

The platform combines available reputation information with network behaviour evidence to calculate a threat score.

## 🧪 Sample Testing

Use the **Use sample capture** option in the sidebar to test the application with the included sample PCAP file.

## 🔐 Security & Limitations

- Detection is based on heuristics and available intelligence, not definitive proof of compromise.
- HTTPS payloads are not decrypted.
- IP geolocation is approximate.
- Private and reserved IP addresses are excluded from external reputation lookups.
- External API availability and rate limits may affect enrichment.
- PCAP uploads are subject to application size and packet-processing limits.

## 🎯 Project Objective

The objective of NetSentry is to simplify network traffic investigation by combining packet analysis, threat detection, IOC enrichment, and security visualization in one platform.

## 📄 License

This project is licensed under the MIT License.