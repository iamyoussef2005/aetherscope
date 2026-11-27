"""
AetherScope: Configuration Module
=================================
Centralized configuration management for thresholds, dynamic statistical
baselining, Layer 7 Deep Packet Inspection (DPI), outbound alert dispatchers
(Webhooks, Syslog/CEF/RFC-5424), authentication, and logging settings.
"""

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional


def _parse_csv_env(var_name: str) -> List[str]:
    """Parses a comma-separated environment variable into stripped non-empty strings."""
    raw = os.getenv(var_name, "")
    return [item.strip() for item in raw.split(",") if item.strip()]

# Repository root directory (parent of the `aetherscope` package)
BASE_DIR: Path = Path(__file__).resolve().parent.parent
DATA_DIR: Path = BASE_DIR / "data"
LOG_DIR: Path = BASE_DIR / "logs"


@dataclass
class DatabaseConfig:
    """Database connection and batching configuration."""

    db_path: Path = field(
        default_factory=lambda: Path(
            os.getenv("AETHERSCOPE_DB_PATH", str(DATA_DIR / "aetherscope.db"))
        )
    )
    batch_insert_size: int = int(os.getenv("AETHERSCOPE_BATCH_SIZE", "100"))
    flush_interval_seconds: float = float(
        os.getenv("AETHERSCOPE_FLUSH_INTERVAL", "1.0")
    )
    retention_period_hours: int = int(
        os.getenv("AETHERSCOPE_RETENTION_HOURS", "24")
    )
    enable_wal_mode: bool = True


@dataclass
class SnifferConfig:
    """Packet sniffer parameters and buffer management."""

    interface: Optional[str] = os.getenv("AETHERSCOPE_INTERFACE", None)
    bpf_filter: Optional[str] = os.getenv("AETHERSCOPE_BPF_FILTER", None)
    promiscuous: bool = os.getenv("AETHERSCOPE_PROMISCUOUS", "true").lower() in (
        "1",
        "true",
        "yes",
    )
    packet_queue_maxsize: int = int(os.getenv("AETHERSCOPE_QUEUE_SIZE", "10000"))
    store_payload: bool = True  # Enable for Layer 7 DPI inspection


@dataclass
class AuthConfig:
    """
    SOC Dashboard Authentication & Role-Based Access Control (RBAC).
    Secures telemetry, packet streams, and sniffer controls.
    Credentials are NEVER hardcoded: if not supplied via environment,
    a cryptographically secure random password is generated on initial run.
    """

    auth_enabled: bool = os.getenv(
        "AETHERSCOPE_AUTH_ENABLED", "true"
    ).lower() in ("1", "true", "yes")
    admin_username: str = os.getenv("AETHERSCOPE_ADMIN_USER", "admin")
    admin_password: Optional[str] = os.getenv("AETHERSCOPE_ADMIN_PASSWORD", None)
    analyst_username: str = os.getenv("AETHERSCOPE_ANALYST_USER", "analyst")
    analyst_password: Optional[str] = os.getenv("AETHERSCOPE_ANALYST_PASSWORD", None)
    max_failed_logins: int = int(os.getenv("AETHERSCOPE_MAX_LOGIN_ATTEMPTS", "5"))
    lockout_seconds: int = int(os.getenv("AETHERSCOPE_LOCKOUT_SECONDS", "30"))


@dataclass
class NotifierConfig:
    """
    Outbound Alert Integration & SIEM Export (Webhooks, Slack, Discord, Syslog/CEF/RFC-5424).
    Dispatches alerts asynchronously without blocking packet capture pipeline.
    """

    webhook_enabled: bool = os.getenv(
        "AETHERSCOPE_WEBHOOK_ENABLED", "false"
    ).lower() in ("1", "true", "yes")
    webhook_url: Optional[str] = os.getenv("AETHERSCOPE_WEBHOOK_URL", None)
    webhook_format: str = os.getenv("AETHERSCOPE_WEBHOOK_FORMAT", "generic")  # generic, slack, discord

    syslog_enabled: bool = os.getenv(
        "AETHERSCOPE_SYSLOG_ENABLED", "false"
    ).lower() in ("1", "true", "yes")
    syslog_host: str = os.getenv("AETHERSCOPE_SYSLOG_HOST", "127.0.0.1")
    syslog_port: int = int(os.getenv("AETHERSCOPE_SYSLOG_PORT", "514"))
    syslog_protocol: str = os.getenv("AETHERSCOPE_SYSLOG_PROTO", "UDP").upper()
    syslog_format: str = os.getenv("AETHERSCOPE_SYSLOG_FORMAT", "CEF")  # CEF or RFC5424
    min_alert_severity: str = os.getenv("AETHERSCOPE_NOTIFY_MIN_SEV", "WARNING")  # INFO, WARNING, CRITICAL
    allow_private_webhooks: bool = os.getenv(
        "AETHERSCOPE_ALLOW_PRIVATE_WEBHOOKS", "false"
    ).lower() in ("1", "true", "yes")


@dataclass
class BaselineConfig:
    """
    Dynamic Network Behavior Baselining & Statistical Profiling Configuration.
    Enables unsupervised online statistical learning using Welford's algorithm
    and adaptive Z-Score deviation analysis with baseline poisoning defense.
    """

    dynamic_mode_enabled: bool = os.getenv(
        "AETHERSCOPE_DYNAMIC_MODE", "true"
    ).lower() in ("1", "true", "yes")
    learning_period_seconds: float = float(
        os.getenv("AETHERSCOPE_LEARNING_PERIOD", "30.0")
    )
    min_learning_samples: int = int(
        os.getenv("AETHERSCOPE_MIN_SAMPLES", "10")
    )
    zscore_warning_threshold: float = float(
        os.getenv("AETHERSCOPE_ZSCORE_WARNING", "3.0")
    )
    zscore_critical_threshold: float = float(
        os.getenv("AETHERSCOPE_ZSCORE_CRITICAL", "5.0")
    )
    ewma_decay_alpha: float = float(
        os.getenv("AETHERSCOPE_BASELINE_DECAY", "0.05")
    )
    reject_poisoned_samples: bool = True


@dataclass
class DPIConfig:
    """
    Deep Packet Inspection (DPI) & Layer 7 Payload Analysis Configuration.
    Enables Shannon entropy analysis for DNS tunneling/exfiltration,
    cleartext credential leak detection, and web exploit signature matching.
    """

    dpi_enabled: bool = os.getenv(
        "AETHERSCOPE_DPI_ENABLED", "true"
    ).lower() in ("1", "true", "yes")
    dns_entropy_threshold: float = float(
        os.getenv("AETHERSCOPE_DNS_ENTROPY_THRESH", "3.65")
    )
    dns_query_len_threshold: int = int(
        os.getenv("AETHERSCOPE_DNS_LEN_THRESH", "48")
    )
    dns_single_label_threshold: int = int(
        os.getenv("AETHERSCOPE_DNS_LABEL_THRESH", "26")
    )
    max_payload_inspect_bytes: int = int(
        os.getenv("AETHERSCOPE_MAX_INSPECT_BYTES", "2048")
    )
    enable_exploit_signatures: bool = os.getenv(
        "AETHERSCOPE_EXPLOIT_SIGS", "true"
    ).lower() in ("1", "true", "yes")
    enable_credential_leak_detection: bool = os.getenv(
        "AETHERSCOPE_CRED_LEAKS", "true"
    ).lower() in ("1", "true", "yes")
    tcp_stream_reassembly_enabled: bool = os.getenv(
        "AETHERSCOPE_STREAM_REASSEMBLY", "true"
    ).lower() in ("1", "true", "yes")
    tcp_stream_max_flows: int = int(os.getenv("AETHERSCOPE_STREAM_MAX_FLOWS", "1024"))
    tcp_stream_max_bytes: int = int(os.getenv("AETHERSCOPE_STREAM_MAX_BYTES", "4096"))
    allowlist_domains: List[str] = field(
        default_factory=lambda: _parse_csv_env("AETHERSCOPE_ALLOWLIST_DOMAINS")
    )


@dataclass
class AnomalyThresholds:
    """
    Detection thresholds and safety boundaries for network anomalies.
    In dynamic mode, these act as minimum floor baselines to protect
    against zero-variance scenarios and cold-start calibration attacks.
    """

    # Global sliding window parameters
    sliding_window_seconds: float = float(
        os.getenv("AETHERSCOPE_WINDOW_SECONDS", "10.0")
    )
    cleanup_interval_seconds: float = float(
        os.getenv("AETHERSCOPE_CLEANUP_INTERVAL", "5.0")
    )
    alert_cooldown_seconds: float = float(
        os.getenv("AETHERSCOPE_ALERT_COOLDOWN", "12.0")
    )

    # 1. TCP SYN Flood Safety Floors & Ratios
    syn_flood_min_syn_count: int = int(
        os.getenv("AETHERSCOPE_SYN_FLOOD_MIN_COUNT", "25")
    )
    syn_ack_ratio_threshold: float = float(
        os.getenv("AETHERSCOPE_SYN_ACK_RATIO", "3.0")
    )
    syn_rate_per_sec_threshold: float = float(
        os.getenv("AETHERSCOPE_SYN_RATE_THRESHOLD", "15.0")
    )

    # 2. Port Scanning Safety Floors
    port_scan_distinct_ports_threshold: int = int(
        os.getenv("AETHERSCOPE_PORT_SCAN_THRESHOLD", "10")
    )
    port_scan_window_seconds: float = float(
        os.getenv("AETHERSCOPE_PORT_SCAN_WINDOW", "8.0")
    )

    # 3. Bandwidth / Volume Spike Safety Multipliers
    volume_spike_multiplier: float = float(
        os.getenv("AETHERSCOPE_VOLUME_SPIKE_MULTIPLIER", "3.0")
    )
    volume_spike_min_packets: int = int(
        os.getenv("AETHERSCOPE_VOLUME_MIN_PACKETS", "30")
    )
    ewma_alpha: float = float(os.getenv("AETHERSCOPE_EWMA_ALPHA", "0.20"))

    # 4. ICMP Flood & ARP Spoofing Safety Thresholds
    icmp_flood_min_count: int = int(
        os.getenv("AETHERSCOPE_ICMP_FLOOD_MIN_COUNT", "25")
    )
    icmp_rate_per_sec_threshold: float = float(
        os.getenv("AETHERSCOPE_ICMP_RATE_THRESHOLD", "3.0")
    )
    arp_spoof_window_seconds: float = float(
        os.getenv("AETHERSCOPE_ARP_SPOOF_WINDOW", "300.0")
    )

    # 5. Trusted Source IP Allowlist
    allowlist_ips: List[str] = field(
        default_factory=lambda: _parse_csv_env("AETHERSCOPE_ALLOWLIST_IPS")
    )


@dataclass
class DashboardConfig:
    """Streamlit frontend refresh rate and display limits."""

    refresh_interval_seconds: int = int(
        os.getenv("AETHERSCOPE_REFRESH_INTERVAL", "2")
    )
    max_recent_packets_display: int = 150
    max_recent_alerts_display: int = 100
    metrics_history_window_seconds: int = 300  # 5 minutes


@dataclass
class AetherScopeConfig:
    """Master application configuration aggregate."""

    db: DatabaseConfig = field(default_factory=DatabaseConfig)
    sniffer: SnifferConfig = field(default_factory=SnifferConfig)
    auth: AuthConfig = field(default_factory=AuthConfig)
    notifier: NotifierConfig = field(default_factory=NotifierConfig)
    baseline: BaselineConfig = field(default_factory=BaselineConfig)
    dpi: DPIConfig = field(default_factory=DPIConfig)
    thresholds: AnomalyThresholds = field(default_factory=AnomalyThresholds)
    dashboard: DashboardConfig = field(default_factory=DashboardConfig)
    log_level: str = os.getenv("AETHERSCOPE_LOG_LEVEL", "INFO")


def ensure_runtime_dirs(cfg: Optional[AetherScopeConfig] = None) -> None:
    """Create runtime data and log directories if they do not already exist."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    if cfg is not None:
        cfg.db.db_path.parent.mkdir(parents=True, exist_ok=True)


# Global default configuration data object (no filesystem side effects on import)
config: AetherScopeConfig = AetherScopeConfig()
