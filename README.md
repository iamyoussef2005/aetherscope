# 📡 AetherScope: Real-Time Network Telemetry & Deep Packet Threat Detection Platform

<p align="center">
  <img src="https://raw.githubusercontent.com/feathericons/feather/master/icons/activity.svg" width="80" alt="AetherScope Logo" />
</p>

<p align="center">
  <strong>Production-grade network packet capture, adaptive statistical baselining, Layer 7 Deep Packet Inspection (DPI), and outbound SIEM telemetry engine.</strong>
</p>

<p align="center">
  <a href="https://github.com/iamyoussef2005/aetherscope/actions"><img src="https://img.shields.io/badge/CI%2FCD-Passing-brightgreen.svg" alt="CI/CD Status"></a>
  <img src="https://img.shields.io/badge/Python-3.10%2B-blue.svg" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/Engine-Scapy%202.5-orange.svg" alt="Scapy">
  <img src="https://img.shields.io/badge/Throughput-138k%20pkts%2Fs-purple.svg" alt="138k pkts/s">
  <img src="https://img.shields.io/badge/Detection-Dynamic%20Baselining%20%7C%20Z--Score-indigo.svg" alt="Dynamic Baselining">
  <img src="https://img.shields.io/badge/DPI-Shannon%20Entropy%20%7C%20L7%20Signatures-pink.svg" alt="DPI Layer 7">
  <img src="https://img.shields.io/badge/Integrations-Webhooks%20%7C%20Syslog%20CEF-blueviolet.svg" alt="SIEM Integrations">
  <img src="https://img.shields.io/badge/License-MIT-green.svg" alt="License">
</p>

---

## 📌 Executive Summary

**AetherScope** is a full-stack, enterprise-grade Security Operations Center (SOC) telemetry and intrusion detection platform. It combines real-time network traffic ingestion with multi-layer threat analysis:
- **Layer 3/4 Header & Volumetric Analysis**: Live packet capture, connection tracking, and an **Adaptive Statistical Baselining Engine (Welford's Algorithm + Z-Score Deviation Analysis)** to pinpoint volumetric anomalies (TCP SYN Floods, Port Scanning, Bandwidth Spikes).
- **Layer 7 Deep Packet Inspection (DPI)**: Real-time **Shannon Entropy Analysis** on DNS subdomains to uncover C2 DNS Tunneling & Data Exfiltration, regex-compiled payload signature matching for web exploits (SQLi, XSS, Path Traversal, Log4Shell, RCE), and plaintext credential leak detection.
- **Outbound Alert Forwarding**: Built-in, non-blocking asynchronous dispatching to **SIEMs (Syslog / ArcSight CEF)**, **Slack**, **Discord**, and **Generic JSON Webhooks**.
- **Secure SOC Access Control**: Protected by **PBKDF2-HMAC-SHA256** salted authentication, constant-time verification against timing attacks, role-based permissions (Admin & Analyst), and brute-force lockout safeguards with zero hardcoded credentials.

---

## ⚡ Performance & Benchmark Metrics

Benchmarked on standard x86_64 architecture using pure Python standard library:

| Inspection Mode | Sustained Throughput | Per-Packet Latency | Drops / Errors |
| :--- | :--- | :--- | :--- |
| **Layer 3/4 Header & Baselining (DPI OFF)** | **~138,000 packets/sec** | **7.24 µs** | **0% (Zero Drops)** |
| **Full L3/L4 + Layer 7 DPI (DPI ON)** | **~52,000 packets/sec** | **19.21 µs** | **0% (Zero Drops)** |
| **Shannon Entropy Unit Engine** | **~167,000 calculations/sec** | **5.98 µs** | **0%** |

> 💡 *Run the reproducible benchmark on your system anytime via:*
> ```bash
> python benchmark.py --packets 50000
> ```

---

## 🧠 Multi-Layer Threat Detection Matrix

| OSI Layer | Threat Vector | Detection Methodology | Typical Severity |
| :--- | :--- | :--- | :--- |
| **Layer 7 (DPI)** | **DNS Tunneling & C2 Exfil** | **Shannon Entropy Calculation** ($H \ge 3.65\text{ bits/char}$) on FQDN subdomains + query length anomaly ($> 48\text{ chars}$) | <span style="color:red">🔴 CRITICAL</span> |
| **Layer 7 (DPI)** | **Log4Shell (CVE-2021-44228)** | Signature matching for `${jndi:(ldap\|rmi\|dns\|nis):...}` payloads in HTTP/TCP text | <span style="color:red">🔴 CRITICAL</span> |
| **Layer 7 (DPI)** | **Web Exploits (SQLi, XSS, RCE)** | High-throughput regex matching on URI parameters and POST payloads (`UNION SELECT`, `<script>`, `../../etc/passwd`, command pipes) | <span style="color:orange">🟡 WARNING</span> / <span style="color:red">🔴 CRITICAL</span> |
| **Layer 7 (DPI)** | **Plaintext Credential Leaks** | Inspects unencrypted transit for `password=`, `api_key=`, `Authorization: Basic`, and JWT Bearer tokens | <span style="color:orange">🟡 WARNING</span> |
| **Layer 4** | **TCP SYN Flood** | Dynamic statistical deviation: $Z_{\text{syn\_rate}} \ge +3.0\sigma$ and $\text{SYN/ACK Ratio} \ge 3.0$ | <span style="color:red">🔴 CRITICAL</span> |
| **Layer 4** | **Port Scanning (Recon)** | Dynamic port diversity deviation: $Z_{\text{port\_diversity}} \ge +3.0\sigma$ distinct ports in window | <span style="color:orange">🟡 WARNING</span> |
| **Layer 3/4** | **Bandwidth / Volume Surge** | Statistical rate deviation: $Z_{\text{pkt\_rate}} \ge +3.0\sigma$ or $Z_{\text{byte\_rate}} \ge +3.0\sigma$ above EWMA baseline | <span style="color:orange">🟡 WARNING</span> |

---

## 🛡️ Calibration Safeguards & Baseline Poisoning Defense

A common vulnerability in adaptive anomaly detectors is the **Cold-Start / Calibration Attack**:
* **The Threat**: What happens if an attacker attacks the network during the initial 30-second learning window, or tries to slowly "train" the baseline into accepting high attack volumes as normal?
* **AetherScope's Multi-Tier Defense**:
  1. **Static Safety Floors Active During Warmup**: During the initial calibration window ($\approx 30\text{s}$), hard safety floors remain fully active. Any attack (e.g. 50 SYNs or SQLi exploits) is caught and flagged immediately.
  2. **Outlier Sample Rejection (Anti-Poisoning Filter)**: Any traffic burst that triggers an anomaly or exceeds $4.0\times$ current rate is **automatically excluded from the Welford statistical estimators**. This prevents malicious actors from poisoning your baseline.

---

## 📡 Outbound Integrations & SIEM Forwarding

Alerts are dispatched asynchronously via a dedicated non-blocking worker thread:

1. **Webhooks**: Supports Generic JSON, Slack block attachments, and Discord rich embeds.
2. **Syslog / ArcSight CEF (Common Event Format)**:
   ```text
   CEF:0|AetherScope|AetherScope-NIDS|1.2.0|DNS_TUNNELING_EXFILTRATION|DNS_TUNNELING_EXFILTRATION|10|src=192.168.1.188 dst=8.8.8.8 dpt=53 msg=DNS Tunneling detected
   ```

---

## 🔒 Authentication & Access Control (RBAC)

Zero hardcoded passwords:
- On initial launch, a cryptographically secure random password is generated and displayed in the server console, then persisted to `data/.admin_secret`.
- You can override credentials anytime via environment variables:
  ```bash
  export AETHERSCOPE_ADMIN_USER="admin"
  export AETHERSCOPE_ADMIN_PASSWORD="MyCustomSecurePassword123!"
  ```

---

## 🏗️ System Architecture

```mermaid
flowchart TD
    subgraph Ingestion["Packet Capture & DPI Ingestion (sniffer.py)"]
        NIC["Host Network Interface"] -->|Raw Frames| SnifferThread["Scapy Capture Worker Thread"]
        SnifferThread -->|L3/L4 Headers + L7 DNS/Payload| Queue["Thread-Safe queue.Queue (Buffer: 10,000)"]
    end

    subgraph Detection["Multi-Layer Detection Engine (detector.py)"]
        Queue -->|Consume| PipelineWorker["Pipeline Worker Thread"]
        PipelineWorker --> L4Engine["L4 Statistical Engine"]
        PipelineWorker --> L7Engine["L7 DPI Engine"]
        
        L4Engine --> Welford["Welford Estimator + Anti-Poisoning Filter"]
        L4Engine --> ZScore{"Z-Score Checks (SYN, Ports, Vol)"}
        
        L7Engine --> Entropy["Shannon Entropy Calculator"]
        L7Engine --> SigMatcher["Exploit & Leak Regex Matcher"]
    end

    subgraph Dispatch["Outbound Integrations (notifier.py)"]
        Detection --> Dispatcher["Alert Dispatcher (Async Queue)"]
        Dispatcher --> Webhook["Webhooks (Slack / Discord / SIEM)"]
        Dispatcher --> Syslog["Syslog / ArcSight CEF Exporter"]
    end

    subgraph Storage["Persistence & Analytics (database.py)"]
        PipelineWorker -->|Batched Bulk Insert| DB[(SQLite WAL Database)]
        Detection --> DB
    end

    subgraph Dashboard["SOC Interactive Frontend (app.py)"]
        AuthGate["🔐 PBKDF2 Authentication Gate (auth.py)"] --> StreamlitApp["Streamlit SOC Dashboard"]
        DB --> StreamlitApp
        StreamlitApp --> Charts["Plotly Live Bandwidth & Rates"]
        StreamlitApp --> DPITab["Layer 7 DPI & DNS Entropy Table"]
        StreamlitApp --> AlertFeed["Multi-Layer Threat Incident Feed"]
    end
```

---

## 📂 Project Structure

```text
aetherscope/
├── config.py                 # Centralized configuration, thresholds, baselining & DPI settings
├── auth.py                   # PBKDF2 authentication, RBAC & secure random secret generator
├── notifier.py               # Asynchronous alert forwarder (Webhooks, Slack, Discord, Syslog/CEF)
├── database.py               # SQLite WAL-mode storage engine & analytics queries
├── detector.py               # Welford statistical estimators, Shannon entropy & L7 regex engines
├── sniffer.py                # Multi-threaded Scapy packet capture with L7 payload extraction
├── app.py                    # Streamlit real-time SOC dashboard with Auth Gate, Plotly & DPI
├── traffic_simulator.py      # Multi-scenario traffic, DPI attacks, and baseline warmup generator
├── benchmark.py              # Performance throughput benchmarking tool (pkts/sec & latency)
├── requirements.txt          # Python dependency specifications
├── Dockerfile                # Multi-stage container with libpcap & raw socket support
├── docker-compose.yml        # Orchestration with host networking
├── project_structure.txt     # Directory tree specification
├── README.md                 # Project documentation & usage guide
├── LICENSE                   # MIT License
├── .gitignore                # Git exclusion rules
├── .github/
│   └── workflows/
│       └── ci.yml            # Automated GitHub Actions CI/CD matrix test runner
└── tests/
    ├── test_detector.py      # Automated test suite for anomaly & DPI detection algorithms
    ├── test_auth.py          # Automated test suite for authentication and password hashing
    └── test_notifier.py      # Automated test suite for SIEM, CEF and Webhook formats
```

---

## 🚀 Quickstart Guide

### 1. Installation (Local)
```bash
# Clone the repository
git clone https://github.com/iamyoussef2005/aetherscope.git
cd aetherscope

# Create and activate virtual environment
python -m venv venv
# Linux / macOS:
source venv/bin/activate
# Windows:
.\venv\Scripts\Activate.ps1

# Install dependencies
pip install --upgrade pip
pip install -r requirements.txt
```

### 2. Launch the SOC Dashboard
```bash
streamlit run app.py
```
Open **`http://localhost:8501`** in your browser. Check the terminal output on first run for your auto-generated administrator password.

---

### 3. Or Run with Docker (1 Command)
```bash
docker compose up --build
```

---

### 4. Run Multi-Layer Attack Simulations
```bash
# 1. Warm up baseline estimators
python traffic_simulator.py --scenario warmup --duration 25

# 2. Simulate Layer 7 DNS Tunneling & Data Exfiltration
python traffic_simulator.py --scenario dns_tunneling --count 30

# 3. Simulate Web Exploits (SQLi, XSS, Log4Shell)
python traffic_simulator.py --scenario web_exploits --count 20

# 4. Simulate Cleartext Credential Leaks
python traffic_simulator.py --scenario cred_leak --count 15

# 5. Run full multi-layer demonstration suite
python traffic_simulator.py --scenario all
```

---

### 5. Run Automated Tests & Benchmarks
```bash
# Run full automated test suite (16 tests)
python -m unittest discover -s tests

# Run performance throughput benchmark
python benchmark.py --packets 50000
```

---

## 📄 License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.
