# 📡 AetherScope: Real-Time Network Telemetry & Deep Packet Threat Detection Platform

<p align="center">
  <img src="https://raw.githubusercontent.com/feathericons/feather/master/icons/activity.svg" width="80" alt="AetherScope Logo" />
</p>

<p align="center">
  <strong>Production-grade network packet capture, adaptive statistical baselining, Layer 7 Deep Packet Inspection (DPI), offline PCAP/demo replay, and outbound SIEM telemetry engine.</strong>
</p>

<p align="center">
  <a href="https://github.com/iamyoussef2005/aetherscope/actions"><img src="https://img.shields.io/badge/CI%2FCD-Passing-brightgreen.svg" alt="CI/CD Status"></a>
  <img src="https://img.shields.io/badge/Python-3.10%2B-blue.svg" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/Engine-Scapy%202.5%2B-orange.svg" alt="Scapy">
  <img src="https://img.shields.io/badge/Throughput-176k%20pkts%2Fs-purple.svg" alt="176k pkts/s">
  <img src="https://img.shields.io/badge/Detection-Dynamic%20Baselining%20%7C%20Z--Score-indigo.svg" alt="Dynamic Baselining">
  <img src="https://img.shields.io/badge/DPI-Shannon%20Entropy%20%7C%20L7%20Signatures-pink.svg" alt="DPI Layer 7">
  <img src="https://img.shields.io/badge/Integrations-Webhooks%20%7C%20Syslog%20CEF%20%2F%20RFC5424-blueviolet.svg" alt="SIEM Integrations">
  <img src="https://img.shields.io/badge/License-MIT-green.svg" alt="License">
</p>

---

## 📌 Executive Summary

**AetherScope** (`v2.0.0`) is a modular Security Operations Center (SOC) telemetry and intrusion detection platform combining live packet capture, zero-privilege offline PCAP/demo replay, and multi-layer threat analysis:

- **Layer 3/4 Header & Volumetric Analysis**: Live Scapy capture, offline `.pcap`/`.pcapng` ingestion, and an **Adaptive Statistical Baselining Engine (Welford's Algorithm + EWMA + Z-Score Deviation Analysis)** to pinpoint TCP SYN Floods, Port Scanning, ICMP Floods, ARP Spoofing (`L2_ARP_CONFLICT`), and Bandwidth Spikes.
- **Layer 7 Deep Packet Inspection (DPI) & Anti-Evasion**: Real-time **Shannon Entropy Analysis** on DNS subdomains (`extract_dns_subdomain`) to uncover C2 DNS Tunneling & Data Exfiltration while avoiding false positives on long low-entropy CDN/AWS domains, plus regex-compiled signatures for web exploits (SQLi, XSS, Path Traversal, Command Injection, Log4Shell) with **URL-decoding normalization** and **bounded TCP stream reassembly**, cleartext credential/API token/JWT leak detection, and trusted IP/CIDR + DNS domain allowlists.
- **Zero-Root Offline PCAP & Demo Replay**: Built-in **Offline PCAP Upload & Demo Replay** directly inside the Streamlit SOC dashboard (with an `"All Time"` lookback option for historical PCAPs, CSV/JSON forensics export, and a ready-to-test [`samples/aetherscope_demo.pcap`](samples/aetherscope_demo.pcap)) plus `traffic_simulator.py --offline`, allowing full evaluation without `root` or `CAP_NET_RAW`.
- **Outbound Alert Forwarding**: Non-blocking asynchronous dispatching (`AlertDispatcher`) to **SIEMs (Syslog / ArcSight CEF & RFC-5424)**, **Slack**, **Discord**, and **Generic JSON Webhooks** with scheme + **SSRF protection** (blocking localhost, private, and cloud metadata IPs by default).
- **Pure-Python Authentication & Strict RBAC**: **PBKDF2-HMAC-SHA256** salted hashing, constant-time `hmac.compare_digest` verification, thread-safe server-side brute-force lockout per username, and strict role separation between **SOC Administrator** and **Security Analyst**.

---

## 🖼️ SOC Dashboard Preview

| Live Telemetry, KPIs & Protocol Breakdown | Threat Detection Feed & CSV/JSON Export | Layer 7 DPI & DNS Tunneling Inspector |
| :---: | :---: | :---: |
| ![SOC Overview](docs/images/soc_overview.png) | ![Threat Feed](docs/images/threat_feed.png) | ![DNS Forensics](docs/images/dns_forensics.png) |

---

## ⚡ Performance & Benchmark Metrics

Measured with `python benchmark.py --packets 50000` inside `.venv` (Python 3.14.4, pure-Python detection engine with anti-evasion normalization & TCP stream reassembly, zero packet drops):

| Inspection Mode | Sustained Throughput | Per-Packet Latency | Elapsed Time (50k pkts) | Baseline / Alerts |
| :--- | :--- | :--- | :--- | :--- |
| **Layer 3/4 Header & Baselining (DPI OFF)** | **176,510 packets/sec** | **5.67 µs** | **0.283 s** | 33 samples (`ACTIVE_DEFENSE`), 2 ICMP flood alerts |
| **Full L3/L4 + Layer 7 DPI (DPI ON)** | **78,499 packets/sec** | **12.74 µs** | **0.637 s** | 33 samples (`ACTIVE_DEFENSE`), 2,074 alerts |
| **Shannon Entropy Unit Engine** | **396,371 calculations/sec** | **2.52 µs** | — | 100,000 unit evaluations |

> 💡 *Run the reproducible benchmark on your system anytime via:*
> ```bash
> python benchmark.py --packets 50000
> ```

---

## 🧠 Multi-Layer Threat Detection Matrix

| OSI Layer | Threat Vector | Detection Methodology | Typical Severity |
| :--- | :--- | :--- | :--- |
| **Layer 7 (DPI)** | **DNS Tunneling & C2 Exfil** | **Shannon Entropy** ($H \ge 3.65\text{ bits/char}$) on extracted subdomains (`extract_dns_subdomain`) + query/label length heuristics (suppresses low-entropy CDN/AWS domains) | 🔴 CRITICAL / 🟡 WARNING |
| **Layer 7 (DPI)** | **Log4Shell (CVE-2021-44228) & RCE** | Signature matching for `${jndi:(ldap\|rmi\|dns\|nis\|iiop):...}` and OS command injection pipes (`; whoami`, `\| cat /etc/`) | 🔴 CRITICAL |
| **Layer 7 (DPI)** | **Web Exploits (SQLi, XSS, Traversal)** | High-throughput regex matching on raw, URL-decoded (`_normalize_payload`), and TCP stream-reassembled payloads (`UNION SELECT`, `<script>`, `../../../../etc/passwd`) | 🟡 WARNING |
| **Layer 7 (DPI)** | **Plaintext Credential & Token Leaks** | Inspects unencrypted transit for `password=`, `api_key=`, `Authorization: Basic`, and `Bearer` JWT tokens (redacted in alerts) | 🟡 WARNING |
| **Layer 2/3** | **ARP Spoofing** | Tracks IP-to-MAC bindings (`arp_table`) and flags conflicting MAC claims within `arp_spoof_window_seconds` | 🔴 CRITICAL |
| **Layer 3** | **ICMP Flood** | Evaluates per-source ICMP packet count & rate (`icmp_flood_min_count`, `icmp_rate_per_sec_threshold`) in sliding window | 🔴 CRITICAL / 🟡 WARNING |
| **Layer 4** | **TCP SYN Flood** | Dynamic Z-Score deviation ($Z_{\text{syn\_rate}} \ge +3.0\sigma$) + SYN/ACK ratio ($\ge 3.0$) with static safety floors during warmup | 🔴 CRITICAL / 🟡 WARNING |
| **Layer 4** | **Port Scanning (Recon)** | Dynamic port diversity deviation ($Z_{\text{port\_diversity}} \ge +3.0\sigma$) across distinct destination ports in sliding window | 🔴 CRITICAL / 🟡 WARNING |
| **Layer 3/4** | **Bandwidth / Volume Surge** | Packet and byte rate Z-Score deviation ($Z \ge +3.0\sigma$) above learned EWMA baseline | 🔴 CRITICAL / 🟡 WARNING |

---

## 🛡️ Calibration Safeguards & Baseline Poisoning Defense

- **Historical & Live Timestamp Anchoring**: `AnomalyDetector` anchors `init_timestamp`, `last_periodic_eval_time`, and `last_cleanup_time` to the first ingested packet's timestamp, enabling accurate baselining on both live traffic and historical PCAP replays.
- **Static Safety Floors During Warmup**: During the initial calibration period (default `30.0s` / `10` samples), static thresholds catch SYN floods, port scans, and DPI threats immediately.
- **Anti-Poisoning Outlier Rejection**: Bursts exceeding $4.0\times$ the learned mean packet rate (with `>= volume_spike_min_packets`) are excluded from `OnlineWelfordEstimator` updates so attackers cannot skew normal baselines.

---

## 📡 Outbound Integrations & SIEM Forwarding

Alerts are queued and dispatched asynchronously via `AlertDispatcher`:

1. **Webhooks (`http://` / `https://` validated with SSRF protection via `is_valid_webhook_url`)**: Generic JSON, Slack block attachments, and Discord rich embeds. Blocks `localhost`, private/loopback, and cloud metadata (`169.254.169.254`) targets by default unless `AETHERSCOPE_ALLOW_PRIVATE_WEBHOOKS=true`.
2. **Syslog (`UDP` or `TCP`, `CEF` or `RFC5424`)**:
   - **ArcSight CEF**:
     ```text
     CEF:0|AetherScope|AetherScope-NIDS|2.0.0|DNS_TUNNELING_EXFILTRATION|DNS_TUNNELING_EXFILTRATION|10|src=192.168.1.188 dst=8.8.8.8 dpt=53 msg=...
     ```
   - **Syslog RFC-5424**:
     ```text
     <130>1 2023-11-14T22:13:20Z host AetherScope 1234 WEB_EXPLOIT_SQL_INJECTION [aetherscope@32473 severity="CRITICAL" src="10.1.2.3" dst="10.0.0.1" dpt="443"] ...
     ```

---

## 🔒 Authentication & Role-Based Access Control (RBAC)

AetherScope separates authentication logic (`aetherscope/auth.py`) from the Streamlit gate (`aetherscope/auth_ui.py`):

- **Zero Hardcoded Passwords**: On initial startup, if `AETHERSCOPE_ADMIN_PASSWORD` / `AETHERSCOPE_ANALYST_PASSWORD` are unset, cryptographically random passwords are generated, printed once to `stderr`, and persisted with `0600` permissions to `data/.admin_secret` and `data/.analyst_secret`. Plaintext secrets are never kept in `_user_store`.
- **PBKDF2-HMAC-SHA256 & Lockout**: 100,000-iteration salted PBKDF2 hashes verified with `hmac.compare_digest`, paired with thread-safe per-username brute-force lockout (`AETHERSCOPE_MAX_LOGIN_ATTEMPTS=5`, `AETHERSCOPE_LOCKOUT_SECONDS=30`).
- **Role Permissions**:
  - **SOC Administrator (`admin`)**: Full access — can start/stop live capture, purge the database (`CLEAR DB`), recalibrate baselines, adjust Z-score/DPI thresholds and IP/domain allowlists, configure and test Webhook/Syslog integrations, and run Offline PCAP / Demo Replay.
  - **Security Analyst (`analyst`)**: Read-only operations mode — can view live telemetry, filter packets/alerts by severity, type, or IP, export CSV/JSON forensics, and inspect Layer 7 DPI & DNS tables, while capture controls, offline ingestion, threshold tuning, database purge, and SIEM settings remain locked.

To configure credentials or settings via environment variables, copy [`.env.example`](.env.example) to `.env`:
```bash
cp .env.example .env
```

---

## 📂 Project Structure

```text
aetherscope/
├── aetherscope/
│   ├── __init__.py           # Package metadata (__version__ = "2.0.0"), zero import side effects
│   ├── config.py             # Centralized AETHERSCOPE_* dataclasses & ensure_runtime_dirs()
│   ├── auth.py               # Pure-Python PBKDF2 authentication, RBAC & server-side lockout
│   ├── auth_ui.py            # Streamlit login gate, session helpers & logout UI
│   ├── notifier.py           # Async alert forwarder (Webhooks, Slack, Discord, Syslog CEF/RFC5424)
│   ├── database.py           # SQLite WAL-mode storage engine, analytics queries & pruning
│   ├── detector.py           # Welford statistical estimators, Shannon entropy & L7 regex DPI
│   └── sniffer.py            # Live Scapy pipeline, offline ingest_pcap() & run_demo_replay()
├── app.py                    # Streamlit real-time SOC dashboard with RBAC, Plotly & PCAP/Demo UI
├── traffic_simulator.py      # Multi-scenario Scapy + --offline traffic & attack simulator
├── benchmark.py              # Performance throughput benchmarking tool (pkts/sec & latency)
├── pyproject.toml            # Package definition, dev extras, pytest/ruff/mypy configuration
├── requirements.txt          # Runtime Python dependency specifications
├── .env.example              # Documented AETHERSCOPE_* environment variables template
├── Dockerfile                # Multi-stage non-root runtime container with libpcap support
├── docker-compose.yml        # Container orchestration with host networking & capability caps
├── .dockerignore             # Docker build context exclusions
├── .gitignore                # Git exclusion rules
├── project_structure.txt     # Directory tree specification
├── README.md                 # Project documentation & usage guide
├── LICENSE                   # MIT License
├── .github/
│   └── workflows/
│       └── ci.yml            # GitHub Actions CI/CD (ruff, mypy, pytest, benchmark, Docker)
├── docs/
│   └── images/               # SOC dashboard screenshots embedded in README
├── samples/
│   ├── aetherscope_demo.pcap # Ready-to-upload multi-layer attack PCAP (215 packets)
│   └── generate_sample_pcap.py # Reproducible Scapy generator for the sample PCAP
└── tests/
    ├── test_app_ui.py        # Streamlit AppTest UI & RBAC integration tests
    ├── test_auth.py          # Auth, PBKDF2, secret persistence & brute-force lockout tests
    ├── test_detector.py      # Anomaly detection, anti-evasion DPI, ARP/ICMP & allowlist tests
    ├── test_notifier.py      # CEF, RFC-5424, Webhook payloads, severity & SSRF protection tests
    └── test_sniffer.py       # Synthetic Scapy parsing, PCAP replay, demo replay & pruning tests
```

---

## 🚀 Quickstart Guide

### 1. Local Installation
```bash
git clone https://github.com/iamyoussef2005/aetherscope.git
cd aetherscope

python3 -m venv .venv
source .venv/bin/activate

pip install --upgrade pip
pip install -e ".[dev]"
# Or runtime-only: pip install -r requirements.txt
```

### 2. Launch the SOC Dashboard
```bash
streamlit run app.py
```
Open **`http://localhost:8501`**. Check the server console output on first launch for the generated `admin` and `analyst` passwords (also persisted in `data/.admin_secret` and `data/.analyst_secret`).

### 3. Offline PCAP Analysis & Demo Replay (No Root Required)
You can exercise the full multi-layer detection engine and dashboard without raw socket privileges or `sudo`:

- **Inside the Dashboard**: Expand **"📦 Offline PCAP Upload & Demo Replay (No Root Required)"** at the top of the SOC view to either:
  - Upload [`samples/aetherscope_demo.pcap`](samples/aetherscope_demo.pcap) (or any `.pcap`/`.pcapng` file) and click **🔬 Analyze Uploaded PCAP** (`ingest_pcap` — automatically switches Lookback to **All Time** for historical captures), or
  - Select a scenario (`all`, `normal`, `warmup`, `port_scan`, `syn_flood`, `arp_spoofing`, `icmp_flood`, `dns_tunneling`, `web_exploits`, `cred_leak`, `volume_spike`) and run a one-click **Demo Replay** (`run_demo_replay`).
- **From the CLI (Offline Mode)**:
  ```bash
  # Replay all multi-layer scenarios directly into detector & SQLite DB without root
  python traffic_simulator.py --offline --scenario all

  # Or target a specific scenario
  python traffic_simulator.py --offline --scenario dns_tunneling
  ```

### 4. Live Packet Capture & Scapy Traffic Simulation (Optional Root / `CAP_NET_RAW`)
For live NIC sniffing, run as a user with `CAP_NET_RAW`/`CAP_NET_ADMIN` or use Docker:
```bash
docker compose up --build
```
To inject live Scapy packets on the loopback/host interface:
```bash
python traffic_simulator.py --scenario all
```

### 5. Automated Quality Checks, Tests & Benchmark
```bash
# Lint & formatting checks
ruff check .

# Static type checking
mypy aetherscope

# Full automated test suite (32 tests including Streamlit UI & RBAC)
pytest -v

# Performance throughput benchmark (50,000 packets)
python benchmark.py --packets 50000
```

---

## 📄 License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.
