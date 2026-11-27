"""
AetherScope: Real-Time Network Traffic Analyzer & Anomaly Detector
==================================================================
Production Streamlit Frontend & Interactive SOC Security Dashboard.
Features PBKDF2 Session Authentication & Strict RBAC, Plotly real-time telemetry,
Dynamic Statistical Baselining, Layer 7 Deep Packet Inspection (DPI),
DNS tunneling entropy analysis, offline PCAP/Demo replay, and live forensics.
"""

import datetime
import html
import json
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

try:
    from streamlit_autorefresh import st_autorefresh

    AUTOREFRESH_AVAILABLE = True
except ImportError:
    AUTOREFRESH_AVAILABLE = False

from aetherscope import __version__
from aetherscope.auth import SecurityAuthenticator
from aetherscope.auth_ui import get_current_user, logout, render_login_gate
from aetherscope.config import DATA_DIR, AetherScopeConfig, config, ensure_runtime_dirs
from aetherscope.database import DatabaseManager
from aetherscope.detector import (
    AnomalyDetector,
    calculate_shannon_entropy,
    extract_dns_subdomain,
)
from aetherscope.notifier import AlertDispatcher, is_valid_webhook_url
from aetherscope.sniffer import (
    SCAPY_AVAILABLE,
    VALID_DEMO_SCENARIOS,
    PacketPipeline,
    ingest_pcap,
    run_demo_replay,
)

# =============================================================================
# Page Setup & Theme Styling
# =============================================================================

st.set_page_config(
    page_title="AetherScope | Network Traffic & Anomaly SOC",
    page_icon="📡",
    layout="wide",
    initial_sidebar_state="expanded",
)


@st.cache_resource
def init_soc_services() -> Tuple[
    AetherScopeConfig,
    SecurityAuthenticator,
    DatabaseManager,
    AlertDispatcher,
    AnomalyDetector,
    PacketPipeline,
]:
    """
    Initializes core AetherScope services once per Streamlit server process:
    ensures runtime directories exist, starts the alert dispatcher, and wires
    AnomalyDetector -> AlertDispatcher -> PacketPipeline.
    """
    app_cfg = config
    ensure_runtime_dirs(app_cfg)
    authenticator = SecurityAuthenticator(
        auth_config=app_cfg.auth,
        data_dir=DATA_DIR,
    )
    db = DatabaseManager(db_path=app_cfg.db.db_path)
    notifier = AlertDispatcher(notifier_config=app_cfg.notifier)
    notifier.start()
    detector = AnomalyDetector(
        thresholds=app_cfg.thresholds,
        baseline_cfg=app_cfg.baseline,
        dpi_cfg=app_cfg.dpi,
        on_alert=notifier.dispatch_alert,
    )
    pipeline = PacketPipeline(
        detector=detector,
        db=db,
        app_config=app_cfg,
    )
    return app_cfg, authenticator, db, notifier, detector, pipeline


app_cfg, authenticator, db, notifier, detector, pipeline = init_soc_services()

# Custom SOC Dark Theme & High-Tech Cyber Styling
st.markdown(
    """
    <style>
    /* Global Page Customization */
    .stApp {
        background-color: #0b0f19;
        color: #e2e8f0;
        font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
    }

    /* Metrics Header Cards */
    .metric-card {
        background: linear-gradient(135deg, #131b2e 0%, #1e293b 100%);
        border: 1px solid #334155;
        border-radius: 10px;
        padding: 14px 18px;
        box-shadow: 0 4px 12px rgba(0, 0, 0, 0.4);
        margin-bottom: 12px;
        transition: transform 0.2s ease, border-color 0.2s ease;
    }
    .metric-card:hover {
        border-color: #38bdf8;
        transform: translateY(-2px);
    }
    .metric-title {
        color: #94a3b8;
        font-size: 0.82rem;
        text-transform: uppercase;
        font-weight: 600;
        letter-spacing: 0.05em;
        margin-bottom: 4px;
    }
    .metric-value {
        font-size: 1.65rem;
        font-weight: 700;
        color: #f8fafc;
        line-height: 1.2;
    }
    .metric-sub {
        font-size: 0.75rem;
        color: #64748b;
        margin-top: 4px;
    }

    /* Baselining Banner Card */
    .baseline-card {
        background: linear-gradient(135deg, #0f172a 0%, #1e1b4b 100%);
        border: 1px solid #6366f1;
        border-radius: 10px;
        padding: 14px 20px;
        margin-bottom: 18px;
        box-shadow: 0 0 15px rgba(99, 102, 241, 0.15);
    }

    /* Severity Badges */
    .badge-critical {
        background-color: rgba(239, 68, 68, 0.2);
        color: #f87171;
        border: 1px solid #ef4444;
        padding: 3px 8px;
        border-radius: 6px;
        font-weight: 600;
        font-size: 0.75rem;
        display: inline-block;
    }
    .badge-warning {
        background-color: rgba(245, 158, 11, 0.2);
        color: #fbbf24;
        border: 1px solid #f59e0b;
        padding: 3px 8px;
        border-radius: 6px;
        font-weight: 600;
        font-size: 0.75rem;
        display: inline-block;
    }
    .badge-info {
        background-color: rgba(59, 130, 246, 0.2);
        color: #60a5fa;
        border: 1px solid #3b82f6;
        padding: 3px 8px;
        border-radius: 6px;
        font-weight: 600;
        font-size: 0.75rem;
        display: inline-block;
    }
    .badge-dynamic {
        background-color: rgba(168, 85, 247, 0.2);
        color: #c084fc;
        border: 1px solid #a855f7;
        padding: 3px 8px;
        border-radius: 6px;
        font-weight: 600;
        font-size: 0.75rem;
        display: inline-block;
    }
    .badge-dpi {
        background-color: rgba(236, 72, 153, 0.2);
        color: #f472b6;
        border: 1px solid #ec4899;
        padding: 3px 8px;
        border-radius: 6px;
        font-weight: 600;
        font-size: 0.75rem;
        display: inline-block;
    }

    /* Status Dot */
    .status-dot-active {
        height: 10px;
        width: 10px;
        background-color: #22c55e;
        border-radius: 50%;
        display: inline-block;
        box-shadow: 0 0 8px #22c55e;
        margin-right: 6px;
    }
    .status-dot-stopped {
        height: 10px;
        width: 10px;
        background-color: #ef4444;
        border-radius: 50%;
        display: inline-block;
        margin-right: 6px;
    }
    </style>
    """,
    unsafe_allow_html=True,
)

# =============================================================================
# Security Access Gate (Authentication & Server-Side Lockout Enforcement)
# =============================================================================

if not render_login_gate(authenticator):
    st.stop()

current_user: Dict[str, Any] = get_current_user()
is_admin: bool = current_user.get("is_admin") is True

# =============================================================================
# Sidebar Controls & RBAC-Protected Configuration
# =============================================================================

with st.sidebar:
    st.image(
        "https://raw.githubusercontent.com/feathericons/feather/master/icons/activity.svg",
        width=40,
    )
    st.title("AetherScope Control")
    st.caption("Live Packet Sniffing & Threat Detection")

    # User Profile & Logout Widget
    safe_username = html.escape(str(current_user["username"]))
    safe_role = html.escape(str(current_user["role"]))
    role_badge_color = "#38bdf8" if is_admin else "#94a3b8"
    st.markdown(
        f"""
        <div style="background: #131b2e; padding: 10px 14px; border-radius: 8px; margin-bottom: 12px; border-left: 3px solid {role_badge_color};">
            <div style="font-size: 0.75rem; color: #94a3b8; text-transform: uppercase;">Authenticated Session</div>
            <div style="font-size: 0.95rem; font-weight: 700; color: #f8fafc;">👤 {safe_username}</div>
            <div style="font-size: 0.75rem; color: {role_badge_color};">{safe_role}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    if st.button("🚪 LOGOUT", use_container_width=True):
        logout()

    if not is_admin:
        st.info(
            "🔒 **Read-Only Analyst Mode**: Monitoring, filtering, and forensics are "
            "enabled. Capture controls, threshold tuning, database purge, and SIEM "
            "settings require **SOC Administrator** privileges."
        )

    st.divider()

    # Capture Engine Control
    st.subheader("📡 Capture Engine")
    interfaces = pipeline.get_available_interfaces()
    if not interfaces:
        interfaces = ["Default / Loopback"]

    selected_iface = st.selectbox(
        "Capture Interface",
        options=interfaces,
        index=0,
        disabled=not is_admin,
        help="Select network adapter for packet capture",
    )
    actual_iface: Optional[str] = (
        None if selected_iface == "Default / Loopback" else selected_iface
    )

    bpf_filter = st.text_input(
        "BPF Filter (Optional)",
        value="",
        placeholder="e.g. tcp or udp port 80",
        disabled=not is_admin,
        help="Berkeley Packet Filter string syntax",
    )

    col_btn1, col_btn2 = st.columns(2)
    with col_btn1:
        if not pipeline.is_active:
            if st.button(
                "▶️ START",
                type="primary",
                use_container_width=True,
                disabled=not is_admin,
            ):
                if is_admin:
                    success = pipeline.start(
                        interface=actual_iface,
                        bpf_filter=bpf_filter.strip() if bpf_filter.strip() else None,
                    )
                    if success:
                        st.toast("Capture pipeline initiated!", icon="🚀")
                        st.rerun()
                    else:
                        st.error(
                            "Failed to start sniffer. Run with elevated privileges or use Offline PCAP / Demo Replay."
                        )
        else:
            if st.button(
                "⏹️ STOP",
                type="secondary",
                use_container_width=True,
                disabled=not is_admin,
            ):
                if is_admin:
                    pipeline.stop()
                    st.toast("Capture pipeline stopped.", icon="🛑")
                    st.rerun()

    with col_btn2:
        if st.button(
            "🗑️ CLEAR DB",
            use_container_width=True,
            disabled=not is_admin,
        ):
            if is_admin:
                db.clear_database()
                detector.reset()
                st.session_state.pop("last_ingestion_summary", None)
                st.toast("Database & sliding window baselines reset.", icon="🧹")
                st.rerun()
            else:
                st.error(
                    "Permission denied: SOC Administrator role required to purge database."
                )

    # Capture Status Banner
    if pipeline.is_active:
        safe_iface = html.escape(str(pipeline.active_interface or "DEFAULT"))
        st.markdown(
            f'<div><span class="status-dot-active"></span><strong>STATUS: CAPTURING</strong> '
            f"<code>({safe_iface})</code></div>",
            unsafe_allow_html=True,
        )
    else:
        st.markdown(
            '<div><span class="status-dot-stopped"></span><strong>STATUS: IDLE</strong></div>',
            unsafe_allow_html=True,
        )

    # Live Pipeline Health Metrics
    st.caption("Pipeline Health")
    ph_col1, ph_col2, ph_col3 = st.columns(3)
    ph_col1.metric("Captured", f"{pipeline.total_captured:,}")
    ph_col2.metric("Dropped", f"{pipeline.total_dropped:,}")
    ph_col3.metric("Alerts", f"{pipeline.alerts_generated:,}")

    st.divider()

    # Dynamic Baselining & Statistical Profiling Tuning
    st.subheader("🧠 Dynamic Statistical Baselining")
    enable_dynamic = st.toggle(
        "Enable Adaptive Baselining",
        value=app_cfg.baseline.dynamic_mode_enabled,
        disabled=not is_admin,
        help="Continuously learns normal network behavior using Welford's algorithm and Z-scores",
    )
    if is_admin:
        app_cfg.baseline.dynamic_mode_enabled = enable_dynamic

    with st.expander("🔬 Statistical Sensitivity (Z-Score)"):
        z_warn = st.slider(
            "Warning Threshold (Z-Score)",
            min_value=2.0,
            max_value=5.0,
            value=float(app_cfg.baseline.zscore_warning_threshold),
            step=0.5,
            disabled=not is_admin,
            help="Number of standard deviations above baseline to trigger Warning",
        )
        z_crit = st.slider(
            "Critical Threshold (Z-Score)",
            min_value=3.5,
            max_value=8.0,
            value=float(app_cfg.baseline.zscore_critical_threshold),
            step=0.5,
            disabled=not is_admin,
            help="Number of standard deviations above baseline to trigger Critical Alert",
        )
        learn_secs = st.slider(
            "Calibration Warmup (Seconds)",
            min_value=10,
            max_value=120,
            value=int(app_cfg.baseline.learning_period_seconds),
            step=10,
            disabled=not is_admin,
        )
        if is_admin:
            app_cfg.baseline.zscore_warning_threshold = z_warn
            app_cfg.baseline.zscore_critical_threshold = z_crit
            app_cfg.baseline.learning_period_seconds = float(learn_secs)

        if st.button(
            "🔄 Recalibrate Baseline",
            use_container_width=True,
            disabled=not is_admin,
        ):
            if is_admin:
                detector.reset()
                st.toast("Baseline estimators reset. Recalibration started.", icon="🧠")
                st.rerun()

    st.divider()

    # Layer 7 Deep Packet Inspection (DPI) Settings
    st.subheader("🔬 Deep Packet Inspection (DPI)")
    enable_dpi = st.toggle(
        "Enable Layer 7 DPI Engine",
        value=app_cfg.dpi.dpi_enabled,
        disabled=not is_admin,
        help="Inspects DNS query entropy, web exploit signatures, and cleartext credentials",
    )
    if is_admin:
        app_cfg.dpi.dpi_enabled = enable_dpi

    with st.expander("🛡️ DPI & Payload Threat Rules"):
        entropy_th = st.slider(
            "DNS Tunneling Entropy Threshold",
            min_value=3.0,
            max_value=4.5,
            value=float(app_cfg.dpi.dns_entropy_threshold),
            step=0.05,
            disabled=not is_admin,
            help="Shannon entropy (bits/char) for DNS subdomain tunneling detection",
        )
        exploit_sigs = st.checkbox(
            "Web Exploits (SQLi, XSS, RCE, Log4j)",
            value=app_cfg.dpi.enable_exploit_signatures,
            disabled=not is_admin,
        )
        cred_leaks = st.checkbox(
            "Cleartext Credential & Token Leaks",
            value=app_cfg.dpi.enable_credential_leak_detection,
            disabled=not is_admin,
        )
        stream_reassembly = st.checkbox(
            "TCP Stream Reassembly (Anti-Segmentation)",
            value=app_cfg.dpi.tcp_stream_reassembly_enabled,
            disabled=not is_admin,
        )
        allow_ips_str = st.text_input(
            "Trusted Source IPs / CIDRs (CSV)",
            value=", ".join(app_cfg.thresholds.allowlist_ips),
            placeholder="e.g. 10.0.0.5, 192.168.10.0/24",
            disabled=not is_admin,
        )
        allow_domains_str = st.text_input(
            "Trusted DNS Domains (CSV)",
            value=", ".join(app_cfg.dpi.allowlist_domains),
            placeholder="e.g. amazonaws.com, internal.corp",
            disabled=not is_admin,
        )
        if is_admin:
            app_cfg.dpi.dns_entropy_threshold = entropy_th
            app_cfg.dpi.enable_exploit_signatures = exploit_sigs
            app_cfg.dpi.enable_credential_leak_detection = cred_leaks
            app_cfg.dpi.tcp_stream_reassembly_enabled = stream_reassembly
            app_cfg.thresholds.allowlist_ips = [
                item.strip() for item in allow_ips_str.split(",") if item.strip()
            ]
            app_cfg.dpi.allowlist_domains = [
                item.strip() for item in allow_domains_str.split(",") if item.strip()
            ]

    st.divider()

    # Outbound Alert & SIEM Integrations
    st.subheader("📡 SIEM & Alert Forwarding")
    enable_webhook = st.toggle(
        "Enable Webhook Alerts",
        value=app_cfg.notifier.webhook_enabled,
        disabled=not is_admin,
        help="Forward alerts to Slack, Discord, or Generic SIEM endpoint",
    )

    with st.expander("🔗 Webhook & Syslog/CEF Settings"):
        wh_url = st.text_input(
            "Webhook URL",
            value=app_cfg.notifier.webhook_url or "",
            placeholder="https://hooks.slack.com/... or SIEM URL",
            disabled=not is_admin,
        )
        fmt_options = ["generic", "slack", "discord"]
        current_wh_fmt = app_cfg.notifier.webhook_format.lower()
        wh_fmt_idx = (
            fmt_options.index(current_wh_fmt)
            if current_wh_fmt in fmt_options
            else 0
        )
        wh_fmt = st.selectbox(
            "Webhook Format",
            options=fmt_options,
            index=wh_fmt_idx,
            disabled=not is_admin,
        )

        if is_admin:
            trimmed_wh_url = wh_url.strip()
            if wh_fmt is not None:
                app_cfg.notifier.webhook_format = wh_fmt
            if trimmed_wh_url:
                if is_valid_webhook_url(
                    trimmed_wh_url,
                    allow_private=app_cfg.notifier.allow_private_webhooks,
                ):
                    app_cfg.notifier.webhook_url = trimmed_wh_url
                    app_cfg.notifier.webhook_enabled = enable_webhook
                else:
                    app_cfg.notifier.webhook_enabled = False
                    st.warning(
                        "Invalid or blocked Webhook URL: must use http:// or https:// and a public host "
                        "(private/localhost targets are blocked for SSRF protection unless "
                        "AETHERSCOPE_ALLOW_PRIVATE_WEBHOOKS=true)."
                    )
            else:
                app_cfg.notifier.webhook_url = None
                app_cfg.notifier.webhook_enabled = False
                if enable_webhook:
                    st.warning(
                        "Provide a valid http:// or https:// Webhook URL before enabling webhook alerts."
                    )

        enable_syslog = st.checkbox(
            "Enable Syslog (CEF / RFC-5424)",
            value=app_cfg.notifier.syslog_enabled,
            disabled=not is_admin,
        )
        syslog_formats = ["CEF", "RFC5424"]
        current_sys_fmt = app_cfg.notifier.syslog_format.upper()
        sys_fmt_idx = (
            syslog_formats.index(current_sys_fmt)
            if current_sys_fmt in syslog_formats
            else 0
        )
        if is_admin:
            app_cfg.notifier.syslog_enabled = enable_syslog

        if enable_syslog:
            sys_host = st.text_input(
                "Syslog Host",
                value=app_cfg.notifier.syslog_host,
                disabled=not is_admin,
            )
            sys_port = st.number_input(
                "Syslog Port",
                value=int(app_cfg.notifier.syslog_port),
                min_value=1,
                max_value=65535,
                disabled=not is_admin,
            )
            sys_fmt = st.selectbox(
                "Syslog Format",
                options=syslog_formats,
                index=sys_fmt_idx,
                disabled=not is_admin,
            )
            if is_admin:
                app_cfg.notifier.syslog_host = sys_host.strip() or "127.0.0.1"
                app_cfg.notifier.syslog_port = int(sys_port)
                if sys_fmt is not None:
                    app_cfg.notifier.syslog_format = sys_fmt

        if st.button(
            "🔔 Send Test Notification",
            use_container_width=True,
            disabled=not is_admin,
        ):
            if is_admin:
                if not (
                    app_cfg.notifier.webhook_enabled
                    or app_cfg.notifier.syslog_enabled
                ):
                    st.warning(
                        "Enable a valid Webhook or Syslog channel before sending a test notification."
                    )
                elif app_cfg.notifier.webhook_enabled and not is_valid_webhook_url(
                    app_cfg.notifier.webhook_url,
                    allow_private=app_cfg.notifier.allow_private_webhooks,
                ):
                    st.warning("Cannot send test webhook: Webhook URL is invalid or blocked.")
                else:
                    test_alert = {
                        "alert_type": "TEST_SECURITY_ALERT",
                        "severity": "CRITICAL",
                        "source_ip": "127.0.0.1",
                        "target_ip": "192.168.1.1",
                        "target_port": 443,
                        "description": "Manual test notification dispatched from AetherScope SOC console.",
                        "timestamp": datetime.datetime.now(
                            datetime.timezone.utc
                        ).timestamp(),
                        "details": {
                            "test": True,
                            "initiated_by": current_user["username"],
                        },
                    }
                    notifier.dispatch_alert(test_alert)
                    st.toast(
                        "Test notification dispatched to outbound channels!",
                        icon="📡",
                    )

    st.divider()

    # Telemetry Settings (available to both Admin and Analyst)
    st.subheader("⚙️ Analysis Settings")
    lookback_options: Dict[str, Optional[int]] = {
        "1 Minute": 60,
        "5 Minutes": 300,
        "15 Minutes": 900,
        "30 Minutes": 1800,
        "1 Hour": 3600,
        "All Time": None,
    }
    lookback_selection = st.selectbox(
        "Analytics Lookback Window",
        options=list(lookback_options.keys()),
        index=1,
        key="lookback_window_select",
    )
    lookback_label: str = (
        lookback_selection if lookback_selection is not None else "5 Minutes"
    )
    lookback_seconds: Optional[int] = lookback_options.get(lookback_label, 300)

    refresh_rate = st.slider(
        "Auto-Refresh (Seconds)",
        min_value=1,
        max_value=10,
        value=int(app_cfg.dashboard.refresh_interval_seconds),
    )

# Setup automated UI refresh
if AUTOREFRESH_AVAILABLE:
    st_autorefresh(interval=refresh_rate * 1000, key="aetherscope_auto_refresh")

# =============================================================================
# Dashboard Main Body
# =============================================================================

utc_now = datetime.datetime.now(datetime.timezone.utc)

# Header Title
col_header, col_time = st.columns([3, 1])
with col_header:
    st.title("📡 AetherScope Security Operations Center")
    st.caption(
        "Live Packet Sniffing, Threat Analysis & Network Anomaly Detection Engine"
    )
with col_time:
    st.markdown(
        f"<div style='text-align: right; padding-top: 15px; color: #94a3b8; font-size: 0.9rem;'>"
        f"🕒 UTC: <code>{utc_now.strftime('%H:%M:%S')}</code><br>"
        f"🔄 Refreshing every <strong>{refresh_rate}s</strong></div>",
        unsafe_allow_html=True,
    )

# =============================================================================
# Dynamic Statistical Baselining Status Widget
# =============================================================================

b_status = detector.get_baseline_status()

if b_status["dynamic_mode_enabled"]:
    is_calibrated = b_status["state"] == "ACTIVE_DEFENSE"
    status_icon = "🛡️" if is_calibrated else "🧠"
    status_title = (
        "ADAPTIVE DEFENSE ACTIVE (Dynamic Baselining Calibrated)"
        if is_calibrated
        else f"LEARNING NORMAL NETWORK BEHAVIOR ({b_status['progress_pct']}%)"
    )
    status_color = "#22c55e" if is_calibrated else "#6366f1"

    st.markdown(
        f"""
        <div class="baseline-card">
            <div style="display: flex; justify-content: space-between; align-items: center;">
                <div>
                    <span style="font-weight: 700; color: {status_color}; font-size: 0.95rem;">
                        {status_icon} BASELINE STATE: {status_title}
                    </span>
                    <div style="color: #94a3b8; font-size: 0.8rem; margin-top: 4px;">
                        Online Profiler: Welford EWMA (α={app_cfg.baseline.ewma_decay_alpha}) |
                        Z-Score Triggers: Warning ≥ <strong>+{b_status['zscore_warning_threshold']}σ</strong>,
                        Critical ≥ <strong>+{b_status['zscore_critical_threshold']}σ</strong> |
                        DPI Engine: <strong>{'ENABLED' if b_status['dpi_enabled'] else 'DISABLED'}</strong>
                    </div>
                </div>
                <div style="text-align: right; font-size: 0.85rem; color: #cbd5e1;">
                    Learned Rate: <strong>{b_status['learned_packet_rate_mean']} ± {b_status['learned_packet_rate_std']} pkts/s</strong><br>
                    Learned BW: <strong>{b_status['learned_bandwidth_kbps_mean']} ± {b_status['learned_bandwidth_kbps_std']} Kbps</strong>
                </div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    if not is_calibrated:
        st.progress(min(max(float(b_status["progress_pct"]) / 100.0, 0.0), 1.0))

# Fetch KPI Summaries
summary = db.get_summary_stats(seconds=lookback_seconds)

# =============================================================================
# Top KPI Metric Cards (6 Columns)
# =============================================================================

kpi1, kpi2, kpi3, kpi4, kpi5, kpi6 = st.columns(6)

with kpi1:
    st.markdown(
        f"""
        <div class="metric-card">
            <div class="metric-title">Captured Packets</div>
            <div class="metric-value">{summary['total_packets']:,}</div>
            <div class="metric-sub">Lookback: {lookback_label}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

with kpi2:
    st.markdown(
        f"""
        <div class="metric-card">
            <div class="metric-title">Live Bandwidth</div>
            <div class="metric-value">{summary['current_bandwidth_kbps']} <span style='font-size: 0.9rem; color: #38bdf8;'>Kbps</span></div>
            <div class="metric-sub">{summary['current_bandwidth_mbps']} Mbps</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

with kpi3:
    critical_cnt = summary["critical_alerts"]
    badge_style = "color: #ef4444;" if critical_cnt > 0 else "color: #22c55e;"
    st.markdown(
        f"""
        <div class="metric-card">
            <div class="metric-title">Total Alerts</div>
            <div class="metric-value" style="{badge_style}">{summary['total_alerts']}</div>
            <div class="metric-sub">{critical_cnt} Critical | {summary['warning_alerts']} Warn</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

with kpi4:
    dpi_cnt = summary.get("dpi_threats", 0)
    dpi_style = "color: #ec4899;" if dpi_cnt > 0 else "color: #94a3b8;"
    st.markdown(
        f"""
        <div class="metric-card">
            <div class="metric-title">DPI Threats</div>
            <div class="metric-value" style="{dpi_style}">{dpi_cnt}</div>
            <div class="metric-sub">DNS Tunnel / Exploits</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

with kpi5:
    total_mb = round(summary["total_bytes"] / (1024 * 1024), 2)
    st.markdown(
        f"""
        <div class="metric-card">
            <div class="metric-title">Data Volume</div>
            <div class="metric-value">{total_mb} <span style='font-size: 0.9rem; color: #a855f7;'>MB</span></div>
            <div class="metric-sub">{summary['total_bytes']:,} Bytes</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

with kpi6:
    st.markdown(
        f"""
        <div class="metric-card">
            <div class="metric-title">Endpoints</div>
            <div class="metric-value">{summary['unique_sources']} <span style='font-size: 0.9rem; color: #94a3b8;'>/ {summary['unique_destinations']}</span></div>
            <div class="metric-sub">Sources / Dests</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

# =============================================================================
# Offline PCAP Upload & Demo Replay Workflow (No Root Required)
# =============================================================================

with st.expander(
    "📦 Offline PCAP Upload & Demo Replay (No Root Required)",
    expanded=(summary["total_packets"] == 0),
):
    if not is_admin:
        st.info(
            "🔒 **SOC Administrator** privileges are required to ingest PCAP files or trigger Demo Replay."
        )

    col_pcap, col_demo = st.columns(2)

    with col_pcap:
        st.markdown("#### 📁 Offline PCAP / PCAPNG Ingestion")
        uploaded_pcap = st.file_uploader(
            "Upload packet capture file",
            type=["pcap", "pcapng"],
            disabled=not is_admin,
            help="Analyzes captured frames offline using Scapy PcapReader without raw sockets.",
        )
        if not SCAPY_AVAILABLE:
            st.warning(
                "Scapy is unavailable in this environment; PCAP parsing requires Scapy."
            )
        elif uploaded_pcap is not None:
            if st.button(
                "🔬 Analyze Uploaded PCAP",
                type="primary",
                use_container_width=True,
                disabled=not is_admin,
            ):
                if is_admin:
                    suffix = Path(uploaded_pcap.name).suffix or ".pcap"
                    progress_bar = st.progress(0.0, text="Parsing PCAP file...")
                    tmp_path: Optional[Path] = None
                    try:
                        with tempfile.NamedTemporaryFile(
                            delete=False, suffix=suffix
                        ) as tmp_file:
                            tmp_file.write(uploaded_pcap.getbuffer())
                            tmp_path = Path(tmp_file.name)

                        def _pcap_progress(pkts: int, alts: int) -> None:
                            progress_bar.progress(
                                0.6,
                                text=f"Processed {pkts:,} packets ({alts} alerts)...",
                            )

                        result = ingest_pcap(
                            tmp_path,
                            detector=detector,
                            db=db,
                            progress_callback=_pcap_progress,
                        )
                        progress_bar.progress(1.0, text="PCAP analysis complete.")
                        st.session_state["last_ingestion_summary"] = {
                            "mode": "PCAP",
                            "label": uploaded_pcap.name,
                            **result,
                        }
                        # Ensure historical PCAP timestamps are immediately visible
                        st.session_state["lookback_window_select"] = "All Time"
                        st.toast(
                            f"Ingested {result['packets_ingested']:,} packets from {uploaded_pcap.name}.",
                            icon="📦",
                        )
                        st.rerun()
                    except Exception as exc:
                        st.error(f"Failed to ingest PCAP '{uploaded_pcap.name}': {exc}")
                    finally:
                        if tmp_path is not None and tmp_path.exists():
                            tmp_path.unlink(missing_ok=True)

    with col_demo:
        st.markdown("#### 🎯 One-Click Demo Replay Scenarios")
        scenario_choice = st.selectbox(
            "Replay Scenario",
            options=list(VALID_DEMO_SCENARIOS),
            index=0,
            disabled=not is_admin,
            help="Generates synthetic multi-layer traffic and attacks directly into the engine.",
        )
        btn_col1, btn_col2 = st.columns(2)
        run_selected = btn_col1.button(
            "▶️ Run Selected Scenario",
            type="primary",
            use_container_width=True,
            disabled=not is_admin,
        )
        run_full_demo = btn_col2.button(
            "🚀 Full Multi-Attack Demo",
            use_container_width=True,
            disabled=not is_admin,
        )

        target_scenario: Optional[str] = None
        if is_admin and run_full_demo:
            target_scenario = "all"
        elif is_admin and run_selected:
            target_scenario = scenario_choice

        if target_scenario is not None:
            replay_bar = st.progress(
                0.0, text=f"Running demo scenario '{target_scenario}'..."
            )
            try:

                def _demo_progress(pkts: int, alts: int) -> None:
                    replay_bar.progress(
                        0.7,
                        text=f"Replayed {pkts:,} packets ({alts} alerts)...",
                    )

                replay_res = run_demo_replay(
                    detector=detector,
                    db=db,
                    scenario=target_scenario,
                    progress_callback=_demo_progress,
                )
                replay_bar.progress(1.0, text="Demo replay complete.")
                st.session_state["last_ingestion_summary"] = {
                    "mode": "DEMO",
                    "label": target_scenario,
                    **replay_res,
                }
                st.toast(
                    f"Demo '{target_scenario}': {replay_res['packets_ingested']} packets, "
                    f"{replay_res['alerts_generated']} alerts.",
                    icon="🎯",
                )
                st.rerun()
            except Exception as exc:
                st.error(f"Demo replay failed: {exc}")

    last_summary = st.session_state.get("last_ingestion_summary")
    if isinstance(last_summary, dict):
        alert_types = last_summary.get("alert_types") or {}
        breakdown = (
            ", ".join(f"{k}: {v}" for k, v in sorted(alert_types.items()))
            if alert_types
            else "None"
        )
        st.success(
            f"Last {last_summary.get('mode', 'INGEST')} run (`{last_summary.get('label')}`): "
            f"**{last_summary.get('packets_ingested', 0):,}** packets ingested, "
            f"**{last_summary.get('alerts_generated', 0)}** alerts generated in "
            f"**{last_summary.get('duration_seconds', 0)}s** | Breakdown: {breakdown}"
        )

# =============================================================================
# Real-Time Visualizations (Bandwidth Over Time & Protocol Breakdown)
# =============================================================================

col_chart1, col_chart2 = st.columns([2, 1])

with col_chart1:
    st.markdown("### 📈 Live Bandwidth & Packet Flow Rate")
    history_metrics = db.get_traffic_history(seconds=lookback_seconds)

    if history_metrics:
        df_hist = pd.DataFrame(history_metrics)
        df_hist["datetime"] = pd.to_datetime(
            df_hist["timestamp"], unit="s", utc=True
        )

        fig_traffic = go.Figure()
        fig_traffic.add_trace(
            go.Scatter(
                x=df_hist["datetime"],
                y=df_hist["bandwidth_kbps"],
                name="Bandwidth (Kbps)",
                mode="lines",
                line=dict(color="#38bdf8", width=2.5),
                fill="tozeroy",
                fillcolor="rgba(56, 189, 248, 0.15)",
                yaxis="y1",
            )
        )
        fig_traffic.add_trace(
            go.Scatter(
                x=df_hist["datetime"],
                y=df_hist["packet_count"],
                name="Packets / Sec",
                mode="lines+markers",
                marker=dict(size=4, color="#a855f7"),
                line=dict(color="#a855f7", width=1.5, dash="dot"),
                yaxis="y2",
            )
        )

        fig_traffic.update_layout(
            template="plotly_dark",
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(19, 27, 46, 0.6)",
            height=320,
            margin=dict(l=20, r=20, t=30, b=20),
            legend=dict(
                orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1
            ),
            xaxis=dict(showgrid=True, gridcolor="#1e293b", title=""),
            yaxis=dict(
                title=dict(text="Bandwidth (Kbps)", font=dict(color="#38bdf8")),
                showgrid=True,
                gridcolor="#1e293b",
            ),
            yaxis2=dict(
                title=dict(text="Packets / Sec", font=dict(color="#a855f7")),
                overlaying="y",
                side="right",
                showgrid=False,
            ),
            hovermode="x unified",
        )
        st.plotly_chart(fig_traffic, use_container_width=True)
    else:
        st.info(
            "Awaiting traffic metrics... Start the sniffer or run an Offline PCAP / Demo Replay."
        )

with col_chart2:
    st.markdown("### 🍩 Protocol Distribution")
    proto_data = db.get_protocol_distribution(seconds=lookback_seconds)

    if proto_data:
        df_proto = pd.DataFrame(proto_data)
        color_palette = [
            "#38bdf8",
            "#818cf8",
            "#c084fc",
            "#f472b6",
            "#34d399",
            "#fbbf24",
        ]
        fig_proto = px.pie(
            df_proto,
            values="count",
            names="protocol",
            hole=0.55,
            color_discrete_sequence=color_palette,
        )
        fig_proto.update_layout(
            template="plotly_dark",
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            height=320,
            margin=dict(l=10, r=10, t=20, b=20),
            legend=dict(
                orientation="h", yanchor="bottom", y=-0.2, xanchor="center", x=0.5
            ),
        )
        fig_proto.update_traces(
            textposition="inside",
            textinfo="percent+label",
            marker=dict(line=dict(color="#0f172a", width=2)),
        )
        st.plotly_chart(fig_proto, use_container_width=True)
    else:
        st.info("No protocol data available for this timeframe.")

# =============================================================================
# Security Threat Alert Feed
# =============================================================================

st.markdown("### 🚨 Threat Detection & Incident Feed")

alert_types_list = ["ALL"] + db.get_distinct_alert_types()
col_flt1, col_flt2, col_flt3, col_exp1, col_exp2 = st.columns([1, 1.3, 1.5, 0.9, 0.9])
with col_flt1:
    sev_filter = st.selectbox(
        "Filter by Severity",
        options=["ALL", "CRITICAL", "WARNING", "INFO"],
        index=0,
    )
with col_flt2:
    type_filter = st.selectbox(
        "Filter by Alert Type",
        options=alert_types_list,
        index=0,
    )
with col_flt3:
    ip_search = st.text_input(
        "Search Source / Target IP",
        value="",
        placeholder="e.g. 192.168.1.",
    )

alerts = db.get_recent_alerts(
    limit=100,
    severity=sev_filter,
    alert_type=type_filter,
    source_ip_query=ip_search,
)

with col_exp1:
    st.markdown("<div style='height: 28px;'></div>", unsafe_allow_html=True)
    alerts_csv = pd.DataFrame(alerts).to_csv(index=False) if alerts else ""
    st.download_button(
        "📥 Alerts CSV",
        data=alerts_csv,
        file_name="aetherscope_alerts.csv",
        mime="text/csv",
        disabled=not alerts,
        use_container_width=True,
    )
with col_exp2:
    st.markdown("<div style='height: 28px;'></div>", unsafe_allow_html=True)
    alerts_json = json.dumps(alerts, indent=2) if alerts else "[]"
    st.download_button(
        "📥 Alerts JSON",
        data=alerts_json,
        file_name="aetherscope_alerts.json",
        mime="application/json",
        disabled=not alerts,
        use_container_width=True,
    )

if alerts:
    for a in alerts:
        sev = str(a["severity"]).upper()
        badge_cls = (
            "badge-critical"
            if sev == "CRITICAL"
            else ("badge-warning" if sev == "WARNING" else "badge-info")
        )
        icon = "🔥" if sev == "CRITICAL" else ("⚠️" if sev == "WARNING" else "ℹ️")
        ts_str = datetime.datetime.fromtimestamp(
            a["timestamp"], tz=datetime.timezone.utc
        ).strftime("%Y-%m-%d %H:%M:%S UTC")

        det_dict: Dict[str, Any] = {}
        if a.get("details_json"):
            try:
                det_dict = json.loads(a["details_json"])
            except Exception:
                det_dict = {}

        det_mode = str(det_dict.get("detection_mode", "STATIC"))
        z_score_val = det_dict.get("z_score_deviation")

        if "DPI" in det_mode:
            mode_badge = "<span class='badge-dpi'>🔬 DPI / L7</span>"
        elif z_score_val is not None:
            mode_badge = f"<span class='badge-dynamic'>🧠 DYNAMIC (+{html.escape(str(z_score_val))}σ)</span>"
        else:
            mode_badge = "<span class='badge-info'>⚙️ STATIC</span>"

        safe_desc = html.escape(str(a["description"]))
        safe_target_ip = html.escape(str(a.get("target_ip") or "N/A"))
        safe_target_port = html.escape(str(a.get("target_port") or "N/A"))

        with st.expander(
            f"{icon} [{sev}] {a['alert_type']} — Source: {a['source_ip']} ({ts_str})",
            expanded=(sev == "CRITICAL"),
        ):
            st.markdown(
                f"""
                <div style="background-color: #131b2e; padding: 12px; border-radius: 8px; border-left: 4px solid {'#ef4444' if sev == 'CRITICAL' else '#f59e0b'}; margin-bottom: 8px;">
                    <strong>Description:</strong> {safe_desc}<br>
                    <strong>Target IP:</strong> <code>{safe_target_ip}</code> |
                    <strong>Target Port:</strong> <code>{safe_target_port}</code> |
                    <strong>Severity:</strong> <span class="{badge_cls}">{sev}</span> |
                    <strong>Engine:</strong> {mode_badge}
                </div>
                """,
                unsafe_allow_html=True,
            )
            if det_dict:
                st.json(det_dict)
            elif a.get("details_json"):
                st.text(a["details_json"])
else:
    st.success(
        "✅ All clear. No security anomalies detected in the current lookback window."
    )

# =============================================================================
# Network Forensics: Top Talkers, Deep Packet Inspection (DPI) & Live Stream
# =============================================================================

tab1, tab2, tab3 = st.tabs(
    [
        "📊 Top Network Talkers",
        "🔬 Layer 7 DPI & DNS Forensics",
        "🔍 Live Packet Inspection",
    ]
)

with tab1:
    talkers = db.get_top_talkers(seconds=lookback_seconds, limit=8)
    col_src, col_dst = st.columns(2)

    with col_src:
        st.markdown("#### Top Source Endpoints")
        if talkers["top_sources"]:
            df_src = pd.DataFrame(talkers["top_sources"])
            fig_src = px.bar(
                df_src,
                x="packet_count",
                y="src_ip",
                orientation="h",
                color="packet_count",
                color_continuous_scale="Blues",
                labels={"packet_count": "Packets", "src_ip": "Source IP"},
            )
            fig_src.update_layout(
                template="plotly_dark",
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(19, 27, 46, 0.6)",
                height=260,
                margin=dict(l=10, r=10, t=10, b=10),
                coloraxis_showscale=False,
                yaxis=dict(autorange="reversed"),
            )
            st.plotly_chart(fig_src, use_container_width=True)
        else:
            st.caption("No source traffic recorded.")

    with col_dst:
        st.markdown("#### Top Destination Endpoints")
        if talkers["top_destinations"]:
            df_dst = pd.DataFrame(talkers["top_destinations"])
            fig_dst = px.bar(
                df_dst,
                x="packet_count",
                y="dst_ip",
                orientation="h",
                color="packet_count",
                color_continuous_scale="Purples",
                labels={"packet_count": "Packets", "dst_ip": "Destination IP"},
            )
            fig_dst.update_layout(
                template="plotly_dark",
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(19, 27, 46, 0.6)",
                height=260,
                margin=dict(l=10, r=10, t=10, b=10),
                coloraxis_showscale=False,
                yaxis=dict(autorange="reversed"),
            )
            st.plotly_chart(fig_dst, use_container_width=True)
        else:
            st.caption("No destination traffic recorded.")

with tab2:
    st.markdown("#### 🌐 Layer 7 DNS Queries & Tunneling Entropy Inspector")
    dns_queries = db.get_recent_dns_queries(limit=60)
    if dns_queries:
        dns_data: List[Dict[str, Any]] = []
        for q in dns_queries:
            domain = str(q["dns_query"])
            subdomain = extract_dns_subdomain(domain)
            entropy_val = calculate_shannon_entropy(subdomain)
            clean_dom = domain.lower().strip().rstrip(".")
            labels = [lbl for lbl in clean_dom.split(".") if lbl]
            max_label_len = max((len(lbl) for lbl in labels), default=0)

            is_high_entropy = entropy_val >= app_cfg.dpi.dns_entropy_threshold
            is_long_query = len(clean_dom) >= app_cfg.dpi.dns_query_len_threshold
            is_long_label = max_label_len >= app_cfg.dpi.dns_single_label_threshold
            is_tunnel_risk = (is_high_entropy and (is_long_query or is_long_label)) or (
                len(clean_dom) >= 64 and entropy_val >= 3.35
            )

            if is_tunnel_risk:
                risk = "🔴 HIGH (Tunneling Risk)"
            elif is_high_entropy:
                risk = "🟡 ELEVATED (High Entropy)"
            else:
                risk = "🟢 NORMAL"

            dns_data.append(
                {
                    "Time (UTC)": datetime.datetime.fromtimestamp(
                        q["timestamp"], tz=datetime.timezone.utc
                    ).strftime("%H:%M:%S"),
                    "Source IP": q["src_ip"],
                    "DNS Query FQDN": domain,
                    "Subdomain": subdomain,
                    "Length": len(domain),
                    "Entropy (bits)": round(entropy_val, 2),
                    "Classification": risk,
                }
            )
        df_dns = pd.DataFrame(dns_data)
        st.dataframe(df_dns, use_container_width=True, height=280, hide_index=True)
        st.download_button(
            "📥 Export DNS Forensics (CSV)",
            data=df_dns.to_csv(index=False),
            file_name="aetherscope_dns_forensics.csv",
            mime="text/csv",
        )
    else:
        st.info(
            "No DNS queries captured yet. Run a Demo Replay, upload a PCAP, or capture live DNS flows."
        )

with tab3:
    st.markdown("#### Raw Captured Packet Feed (Layers 3, 4 & 7)")
    col_p1, _ = st.columns([1, 3])
    with col_p1:
        proto_sel = st.selectbox(
            "Filter Protocol",
            options=["ALL", "TCP", "UDP", "ICMP", "ARP"],
            index=0,
            key="raw_proto_filter",
        )

    packets = db.get_recent_packets(limit=80, protocol=proto_sel)
    if packets:
        df_pkts = pd.DataFrame(packets)
        df_pkts["time"] = df_pkts["timestamp"].apply(
            lambda ts: datetime.datetime.fromtimestamp(
                ts, tz=datetime.timezone.utc
            ).strftime("%H:%M:%S.%f")[:-3]
        )
        display_cols = [
            "time",
            "protocol",
            "src_ip",
            "src_port",
            "dst_ip",
            "dst_port",
            "length",
            "tcp_flags",
            "dns_query",
            "payload_snippet",
        ]
        st.dataframe(
            df_pkts[display_cols],
            use_container_width=True,
            height=300,
            hide_index=True,
        )
    else:
        st.info("No packets captured matching the selected filter.")

# Footer
st.markdown("---")
st.markdown(
    f"<div style='text-align: center; color: #64748b; font-size: 0.8rem;'>"
    f"AetherScope v{html.escape(__version__)} — Open Source Network Security, Statistical Anomaly & Layer 7 DPI Engine | "
    f"Protected by PBKDF2-HMAC-SHA256 Authentication | Powered by Scapy, SQLite & Streamlit"
    f"</div>",
    unsafe_allow_html=True,
)
