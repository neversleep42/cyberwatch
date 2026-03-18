# CYBERWATCH — Global Threat Intelligence Platform

Interactive cybersecurity threat map with real-time attack visualization, powered by **Rust**, **Python**, and a browser-based SOC dashboard.

![Dashboard](https://img.shields.io/badge/Dashboard-HTML%2FJS%2FCanvas-00f0ff?style=flat-square)
![Python](https://img.shields.io/badge/Backend-Python%203.8+-3776ab?style=flat-square)
![Rust](https://img.shields.io/badge/Analyzer-Rust-dea584?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)

---

## Overview

CYBERWATCH is a full-stack cybersecurity monitoring platform that visualizes cyber attacks on an interactive world map. It combines:

- **Real-time threat intelligence** from open-source feeds (DShield, abuse.ch, ip-api)
- **A high-performance Rust engine** for network traffic analysis and attack pattern detection
- **A Python backend** for threat data aggregation, IP intelligence, and geolocation
- **An interactive SOC dashboard** with animated attack arcs, live feed, and analytics

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│                   Browser Dashboard                      │
│  ┌──────────┐  ┌──────────────┐  ┌───────────────────┐  │
│  │ World Map │  │ Attack Feed  │  │  Analytics/Charts │  │
│  │ (Canvas)  │  │ (Real-time)  │  │  (Chart.js)       │  │
│  └─────┬─────┘  └──────┬───────┘  └────────┬──────────┘  │
│        └───────────────┼────────────────────┘             │
│                        │ /api/*                           │
├────────────────────────┼──────────────────────────────────┤
│              Python Backend (server.py)                   │
│  ┌──────────┐  ┌──────────────┐  ┌───────────────────┐  │
│  │ DShield  │  │ abuse.ch     │  │  ip-api.com       │  │
│  │ API      │  │ Feodo/URLhaus│  │  Geolocation      │  │
│  └──────────┘  └──────────────┘  └───────────────────┘  │
├──────────────────────────────────────────────────────────┤
│          Rust Analyzer (attack_analyzer.rs)               │
│  ┌──────────┐  ┌──────────────┐  ┌───────────────────┐  │
│  │ Signature│  │  Anomaly     │  │  Correlation      │  │
│  │ Matching │  │  Detection   │  │  Engine           │  │
│  └──────────┘  └──────────────┘  └───────────────────┘  │
├──────────────────────────────────────────────────────────┤
│        Python Threat Intel (threat_intel.py)              │
│  ┌──────────┐  ┌──────────────┐  ┌───────────────────┐  │
│  │ IP Intel │  │ MITRE ATT&CK │  │  Report Generator │  │
│  │ Engine   │  │ Mapping      │  │                   │  │
│  └──────────┘  └──────────────┘  └───────────────────┘  │
└──────────────────────────────────────────────────────────┘
```

## Features

### Interactive Dashboard (`index.html`)
- **World map** with Mercator projection, animated radar sweep, and land mass rendering
- **Attack arcs** animated between source/target cities with per-type color coding
- **Live attack feed** with real-time scrolling events (simulated + real data)
- **Statistics bar**: total attacks, rate, top target, top attack type, threat level
- **Filter panel**: filter by attack type, severity, IP address, source/target country
- **IP Intelligence panel**: click any attack for detailed IP info (ASN, ISP, geolocation, threat score)
- **Analytics panel**: real-time charts (timeline, distribution donut, top countries bar chart)
- **Visual effects**: matrix background, scanlines, pulsing dots, glowing particles, radar sweep
- **Data source toggle**: switch between simulated and live threat feeds

### Attack Types Visualized
| Type | Color | Description |
|------|-------|-------------|
| DDoS | 🔴 Red | Distributed Denial of Service |
| Ransomware | 🟣 Purple | Encryption-based extortion |
| Phishing | 🟠 Orange | Credential harvesting |
| SQL Injection | 🔵 Cyan | Database exploitation |
| Brute Force | 🟡 Yellow | Credential stuffing |
| Zero-Day | 🩷 Magenta | Unknown vulnerability exploit |
| Man-in-the-Middle | 🟢 Green | Traffic interception |

### Python Backend (`server.py`)
- Aggregates **real** threat intelligence from:
  - **SANS DShield**: top attacker IPs, top attacked ports, threat level (infocon)
  - **Feodo Tracker** (abuse.ch): active botnet C&C server IPs
  - **URLhaus** (abuse.ch): malware distribution URLs
  - **ip-api.com**: IP geolocation (city, country, ISP, ASN)
- REST API with 10 endpoints
- Background workers for periodic feed refresh (5-min cache)
- IP geolocation with rate-limit-aware batching (45 req/min)
- Thread-safe data cache

### Python Threat Intel (`threat_intel.py`)
- IP intelligence engine with threat scoring (0-100)
- Attack pattern analysis with MITRE ATT&CK technique mapping
- CVE correlation per attack type
- Risk assessment with multi-factor scoring
- Automated response recommendations
- JSON report generation

### Rust Attack Analyzer (`attack_analyzer.rs`)
- **Signature-based detection**: SQL injection, ransomware, phishing, C2 patterns
- **Behavioral analysis**: SYN flood, port scan, brute force classification
- **Statistical anomaly detection**: z-score based deviation from traffic baselines
- **Event correlation engine**: multi-stage attack chain detection (recon → exploit → impact)
- **IP threat profiling**: per-IP scoring with attack history tracking
- **Performance**: processes ~90,000 events/second

## Quick Start

### Prerequisites
- Python 3.8+
- Rust toolchain (for the analyzer) — [install from rustup.rs](https://rustup.rs)
- A modern web browser

### 1. Run the Dashboard with Real Data

```bash
# Clone the repository
git clone https://github.com/<your-username>/cyberwatch.git
cd cyberwatch

# Start the backend server (fetches real threat data + serves dashboard)
python3 server.py
```

Open your browser at **http://localhost:8080/index.html**

The dashboard will:
1. Start with simulated attack traffic immediately
2. Auto-detect the backend API after 2 seconds
3. Switch to **LIVE FEEDS** mode, displaying real attacker IPs from DShield

Click the **"Data Source"** card in the top bar to toggle between LIVE and SIMULATED.

### 2. Run the Dashboard (Simulation Only)

If you just want the visual dashboard without backend:

```bash
# Any static file server works
python3 -m http.server 8080

# Or use Node
npx serve -p 8080
```

The dashboard runs fully client-side in simulation mode.

### 3. Run the Python Threat Analyzer

```bash
python3 threat_intel.py
```

Outputs:
- Detailed analysis of 50 simulated attack events
- MITRE ATT&CK technique mapping
- Threat report with attack distribution
- IP intelligence lookups with threat scoring
- `threat_report.json` — full report in JSON

### 4. Compile and Run the Rust Analyzer

```bash
# Compile
rustc attack_analyzer.rs -o attack_analyzer

# Run
./attack_analyzer
```

Outputs:
- Analysis of 1,000 network events
- Attack type distribution with bar charts
- Severity breakdown
- Top attacker IPs with threat profiles
- Correlated multi-stage attack chains
- Processing throughput metrics

## API Reference

When running `server.py`, the following endpoints are available:

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/feed` | GET | Enriched real-time attack events (geolocated) |
| `/api/stats` | GET | Aggregate statistics (countries, ports, types) |
| `/api/topips` | GET | DShield top 50 attacker IPs |
| `/api/topports` | GET | DShield top 30 attacked ports |
| `/api/infocon` | GET | DShield global threat level |
| `/api/daily` | GET | 7-day attack volume summary |
| `/api/c2` | GET | Feodo Tracker active C&C servers |
| `/api/malware_urls` | GET | URLhaus recent malware URLs |
| `/api/geolocate/<ip>` | GET | IP geolocation lookup |
| `/api/health` | GET | Service health and feed status |

### Example

```bash
# Check which feeds are active
curl http://localhost:8080/api/health | python3 -m json.tool

# Get real attack events
curl http://localhost:8080/api/feed | python3 -m json.tool

# Geolocate an IP
curl http://localhost:8080/api/geolocate/8.8.8.8 | python3 -m json.tool
```

## Real Threat Data Sources

| Source | Auth | Data | Rate Limit |
|--------|------|------|------------|
| [SANS DShield](https://isc.sans.edu/api/) | None | Top attacker IPs, ports, threat level | Soft (~1 req/sec) |
| [ip-api.com](http://ip-api.com) | None | IP geolocation (country, city, ISP, ASN) | 45 req/min |
| [Feodo Tracker](https://feodotracker.abuse.ch) | None | Botnet C&C server IPs | Unlimited (static file) |
| [URLhaus](https://urlhaus.abuse.ch) | None | Malware distribution URLs | Unlimited (static file) |

All sources are **free** and require **no API key**.

## Project Structure

```
cyberwatch/
├── index.html            # Interactive SOC dashboard (HTML/CSS/JS/Canvas)
├── server.py             # Python backend — real threat data aggregation & API
├── threat_intel.py       # Python threat intelligence engine & report generator
├── attack_analyzer.rs    # Rust high-performance network traffic analyzer
└── README.md
```

## Extending

### Add More Threat Feeds

Edit `server.py` to add new data fetchers. Example for AbuseIPDB (requires free API key):

```python
def fetch_abuseipdb(api_key):
    raw = fetch_url(
        "https://api.abuseipdb.com/api/v2/blacklist?limit=50",
        headers={"Key": api_key, "Accept": "application/json"}
    )
    # Process and cache results...
```

### Feed the Rust Analyzer Real Data

The Rust analyzer can be extended to read from stdin or network sockets:

```rust
// Read JSON events from stdin
let stdin = std::io::stdin();
for line in stdin.lock().lines() {
    let event: NetworkEvent = serde_json::from_str(&line?)?;
    let result = analyzer.analyze_event(&event);
    println!("{:?}", result);
}
```

### Deploy as a Service

```bash
# Run with systemd, Docker, or screen
screen -S cyberwatch python3 server.py

# Or with Docker
docker run -p 8080:8080 -v $(pwd):/app python:3.11 python3 /app/server.py
```

## License

MIT License. Free for personal and commercial use.

## Acknowledgments

- [SANS Internet Storm Center](https://isc.sans.edu) — DShield threat data
- [abuse.ch](https://abuse.ch) — Feodo Tracker & URLhaus
- [ip-api.com](http://ip-api.com) — IP geolocation
- [Chart.js](https://www.chartjs.org) — Analytics charts
- [MITRE ATT&CK](https://attack.mitre.org) — Technique taxonomy
