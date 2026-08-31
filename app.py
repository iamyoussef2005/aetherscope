"""
AetherScope: Real-Time Network Traffic Analyzer & Anomaly Detector
==================================================================
Production Streamlit Frontend & Interactive SOC Security Dashboard.
Features PBKDF2 Session Authentication & RBAC, Plotly real-time telemetry,
Dynamic Statistical Baselining, Layer 7 Deep Packet Inspection (DPI),
DNS tunneling entropy analysis, and live network threat forensics.
"""

import datetime
import json
import time
from typing import Any, Dict, List

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

try:
    from streamlit_autorefresh import st_autorefresh
    AUTOREFRESH_AVAILABLE = True
except ImportError:
    AUTOREFRESH_AVAILABLE = False

from auth import auth
from config import config
from database import db
from detector import calculate_shannon_entropy, detector
from sniffer import pipeline

# =============================================================================
# Page Setup & Theme Styling
# =============================================================================

st.set_page_config(
    page_title="AetherScope | Network Traffic & Anomaly SOC",
    page_icon="📡",
    layout="wide",
    initial_sidebar_state="expanded",
)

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
# Security Access Gate (Authentication & Lockout Enforcement)
# =============================================================================

if not auth.render_login_gate():
    st.stop()

current_user = auth.get_current_user()

# =============================================================================
# Sidebar Controls & Interface Setup
# =============================================================================

with st.sidebar:
    st.image(
        "https://raw.githubusercontent.com/feathericons/feather/master/icons/activity.svg",
        width=40,
    )
    st.title("AetherScope Control")
    st.caption("Live Packet Sniffing & Threat Detection")

    # User Profile & Logout Widget
    st.markdown(
        f"""
        <div style="background: #131b2e; padding: 10px 14px; border-radius: 8px; margin-bottom: 12px; border-left: 3px solid #38bdf8;">
            <div style="font-size: 0.75rem; color: #94a3b8; text-transform: uppercase;">Authenticated Session</div>
            <div style="font-size: 0.95rem; font-weight: 700; color: #f8fafc;">👤 {current_user['username']}</div>
            <div style="font-size: 0.75rem; color: #38bdf8;">{current_user['role']}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    if st.button("🚪 LOGOUT", use_container_width=True):
        auth.logout()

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
        help="Select network adapter for packet capture",
    )
    actual_iface = None if selected_iface == "Default / Loopback" else selected_iface

    bpf_filter = st.text_input(
        "BPF Filter (Optional)",
        value="",
        placeholder="e.g. tcp or udp port 80",
        help="Berkeley Packet Filter string syntax",
    )

    col_btn1, col_btn2 = st.columns(2)
    with col_btn1:
        if not pipeline.is_active:
            if st.button("▶️ START", type="primary", use_container_width=True):
                success = pipeline.start(
                    interface=actual_iface,
                    bpf_filter=bpf_filter if bpf_filter.strip() else None,
                )
                if success:
                    st.toast("Capture pipeline initiated!", icon="🚀")
                    st.rerun()
                else:
                    st.error("Failed to start sniffer. Run with elevated privileges.")
        else:
            if st.button("⏹️ STOP", type="secondary", use_container_width=True):
                pipeline.stop()
                st.toast("Capture pipeline stopped.", icon="🛑")
                st.rerun()

    with col_btn2:
        if st.button("🗑️ CLEAR DB", use_container_width=True):
            if current_user.get("is_admin", False):
                db.clear_database()
                detector.reset()
                st.toast("Database & sliding window baselines reset.", icon="🧹")
                st.rerun()
            else:
                st.error("Permission denied: Administrator role required to purge database.")

    # Capture Status Banner
    if pipeline.is_active:
        st.markdown(
            f'<div><span class="status-dot-active"></span><strong>STATUS: CAPTURING</strong> '
            f'<code>({pipeline.active_interface or "DEFAULT"})</code></div>',
            unsafe_allow_html=True,
        )
    else:
        st.markdown(
            '<div><span class="status-dot-stopped"></span><strong>STATUS: IDLE</strong></div>',
            unsafe_allow_html=True,
        )

    st.divider()

    # Dynamic Baselining & AI Profiling Tuning
    st.subheader("🧠 Dynamic Statistical Baselining")
    enable_dynamic = st.toggle(
        "Enable Adaptive Baselining",
        value=config.baseline.dynamic_mode_enabled,
        help="Continuously learns normal network behavior using Welford's algorithm and Z-scores",
    )
    config.baseline.dynamic_mode_enabled = enable_dynamic

    with st.expander("🔬 Statistical Sensitivity (Z-Score)"):
        z_warn = st.slider(
            "Warning Threshold (Z-Score)",
            min_value=2.0,
            max_value=5.0,
            value=float(config.baseline.zscore_warning_threshold),
            step=0.5,
            help="Number of standard deviations above baseline to trigger Warning",
        )
        z_crit = st.slider(
            "Critical Threshold (Z-Score)",
            min_value=3.5,
            max_value=8.0,
            value=float(config.baseline.zscore_critical_threshold),
            step=0.5,
            help="Number of standard deviations above baseline to trigger Critical Alert",
        )
        learn_secs = st.slider(
            "Calibration Warmup (Seconds)",
            min_value=10,
            max_value=120,
            value=int(config.baseline.learning_period_seconds),
            step=10,
        )
        config.baseline.zscore_warning_threshold = z_warn
        config.baseline.zscore_critical_threshold = z_crit
        config.baseline.learning_period_seconds = float(learn_secs)

        if st.button("🔄 Recalibrate Baseline", use_container_width=True):
            detector.reset()
            st.toast("Baseline estimators reset. Recalibration started.", icon="🧠")
            st.rerun()

    st.divider()

    # Layer 7 Deep Packet Inspection (DPI) Settings
    st.subheader("🔬 Deep Packet Inspection (DPI)")
    enable_dpi = st.toggle(
        "Enable Layer 7 DPI Engine",
        value=config.dpi.dpi_enabled,
        help="Inspects DNS query entropy, web exploit signatures, and cleartext credentials",
    )
    config.dpi.dpi_enabled = enable_dpi

    with st.expander("🛡️ DPI & Payload Threat Rules"):
        entropy_th = st.slider(
            "DNS Tunneling Entropy Threshold",
            min_value=3.0,
            max_value=4.5,
            value=float(config.dpi.dns_entropy_threshold),
            step=0.05,
            help="Shannon entropy (bits/char) for DNS subdomain tunneling detection",
        )
        config.dpi.dns_entropy_threshold = entropy_th
        config.dpi.enable_exploit_signatures = st.checkbox(
            "Web Exploits (SQLi, XSS, RCE, Log4j)",
            value=config.dpi.enable_exploit_signatures,
        )
        config.dpi.enable_credential_leak_detection = st.checkbox(
            "Cleartext Credential & Token Leaks",
            value=config.dpi.enable_credential_leak_detection,
        )

    st.divider()

    # Outbound Alert & SIEM Integrations
    st.subheader("📡 SIEM & Alert Forwarding")
    enable_webhook = st.toggle(
        "Enable Webhook Alerts",
        value=config.notifier.webhook_enabled,
        help="Forward alerts to Slack, Discord, or Generic SIEM endpoint",
    )
    config.notifier.webhook_enabled = enable_webhook

    with st.expander("🔗 Webhook & Syslog/CEF Settings"):
        wh_url = st.text_input(
            "Webhook URL",
            value=config.notifier.webhook_url or "",
            placeholder="https://hooks.slack.com/... or SIEM URL",
        )
        wh_fmt = st.selectbox(
            "Webhook Format",
            options=["generic", "slack", "discord"],
            index=["generic", "slack", "discord"].index(config.notifier.webhook_format),
        )
        config.notifier.webhook_url = wh_url.strip() if wh_url.strip() else None
        config.notifier.webhook_format = wh_fmt

        enable_syslog = st.checkbox(
            "Enable Syslog (CEF / RFC-5424)",
            value=config.notifier.syslog_enabled,
        )
        config.notifier.syslog_enabled = enable_syslog

        if enable_syslog:
            sys_host = st.text_input("Syslog Host", value=config.notifier.syslog_host)
            sys_port = st.number_input("Syslog Port", value=config.notifier.syslog_port, min_value=1, max_value=65535)
            config.notifier.syslog_host = sys_host
            config.notifier.syslog_port = int(sys_port)

        if st.button("🔔 Send Test Notification", use_container_width=True):
            test_alert = {
                "alert_type": "TEST_SECURITY_ALERT",
                "severity": "CRITICAL",
                "source_ip": "127.0.0.1",
                "target_ip": "192.168.1.1",
                "target_port": 443,
                "description": "Manual test notification dispatched from AetherScope SOC console.",
                "timestamp": time.time(),
                "details": {"test": True, "initiated_by": current_user["username"]},
            }
            from notifier import notifier
            notifier.dispatch_alert(test_alert)
            st.toast("Test notification dispatched to outbound channels!", icon="📡")

    st.divider()

    # Telemetry Settings
    st.subheader("⚙️ Analysis Settings")
    lookback_options = {
        "1 Minute": 60,
        "5 Minutes": 300,
        "15 Minutes": 900,
        "30 Minutes": 1800,
        "1 Hour": 3600,
    }
    lookback_label = st.selectbox(
        "Analytics Lookback Window",
        options=list(lookback_options.keys()),
        index=1,
    )
    lookback_seconds = lookback_options[lookback_label]

    refresh_rate = st.slider("Auto-Refresh (Seconds)", min_value=1, max_value=10, value=2)


# Setup automated UI refresh
if AUTOREFRESH_AVAILABLE:
    st_autorefresh(interval=refresh_rate * 1000, key="aetherscope_auto_refresh")

# =============================================================================
# Dashboard Main Body
# =============================================================================

# Header Title
col_header, col_time = st.columns([3, 1])
with col_header:
    st.title("📡 AetherScope Security Operations Center")
    st.caption("Live Packet Sniffing, Threat Analysis & Network Anomaly Detection Engine")
with col_time:
    st.markdown(
        f"<div style='text-align: right; padding-top: 15px; color: #94a3b8; font-size: 0.9rem;'>"
        f"🕒 UTC: <code>{datetime.datetime.utcnow().strftime('%H:%M:%S')}</code><br>"
        f"🔄 Refreshing every <strong>{refresh_rate}s</strong></div>",
        unsafe_allow_html=True,
    )

# =============================================================================
# Dynamic Statistical Baselining Status Widget
# =============================================================================

b_status = detector.get_baseline_status()

if b_status["dynamic_mode_enabled"]:
    is_active = b_status["state"] == "ACTIVE_DEFENSE"
    status_icon = "🛡️" if is_active else "🧠"
    status_title = (
        "ADAPTIVE DEFENSE ACTIVE (Dynamic Baselining Calibrated)"
        if is_active
        else f"LEARNING NORMAL NETWORK BEHAVIOR ({b_status['progress_pct']}%)"
    )
    status_color = "#22c55e" if is_active else "#6366f1"

    st.markdown(
        f"""
        <div class="baseline-card">
            <div style="display: flex; justify-content: space-between; align-items: center;">
                <div>
                    <span style="font-weight: 700; color: {status_color}; font-size: 0.95rem;">
                        {status_icon} BASELINE STATE: {status_title}
                    </span>
                    <div style="color: #94a3b8; font-size: 0.8rem; margin-top: 4px;">
                        Online Profiler: Welford EWMA (α={config.baseline.ewma_decay_alpha}) | 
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
    if not is_active:
        st.progress(b_status["progress_pct"] / 100.0)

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
    critical_cnt = summary['critical_alerts']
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
    dpi_cnt = summary.get('dpi_threats', 0)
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
    total_mb = round(summary['total_bytes'] / (1024 * 1024), 2)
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
# Real-Time Visualizations (Bandwidth Over Time & Protocol Breakdown)
# =============================================================================

col_chart1, col_chart2 = st.columns([2, 1])

with col_chart1:
    st.markdown("### 📈 Live Bandwidth & Packet Flow Rate")
    history_metrics = db.get_traffic_history(seconds=lookback_seconds)

    if history_metrics:
        df_hist = pd.DataFrame(history_metrics)
        df_hist["datetime"] = pd.to_datetime(df_hist["timestamp"], unit="s")

        fig_traffic = go.Figure()
        # Area chart for Bandwidth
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
        # Line chart for Packet Count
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
            legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1),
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
        st.info("Awaiting traffic metrics... Start the sniffer to generate live telemetry.")

with col_chart2:
    st.markdown("### 🍩 Protocol Distribution")
    proto_data = db.get_protocol_distribution(seconds=lookback_seconds)

    if proto_data:
        df_proto = pd.DataFrame(proto_data)
        color_palette = ["#38bdf8", "#818cf8", "#c084fc", "#f472b6", "#34d399", "#fbbf24"]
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
            legend=dict(orientation="h", yanchor="bottom", y=-0.2, xanchor="center", x=0.5),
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

col_flt1, col_flt2 = st.columns([1, 3])
with col_flt1:
    sev_filter = st.selectbox(
        "Filter by Severity",
        options=["ALL", "CRITICAL", "WARNING", "INFO"],
        index=0,
    )

alerts = db.get_recent_alerts(limit=50, severity=sev_filter)

if alerts:
    for a in alerts:
        sev = a["severity"].upper()
        badge_cls = (
            "badge-critical"
            if sev == "CRITICAL"
            else ("badge-warning" if sev == "WARNING" else "badge-info")
        )
        icon = "🔥" if sev == "CRITICAL" else ("⚠️" if sev == "WARNING" else "ℹ️")
        ts_str = datetime.datetime.fromtimestamp(a["timestamp"]).strftime("%Y-%m-%d %H:%M:%S")

        # Parse details to extract detection mode and Z-score
        det_dict = {}
        if a.get("details_json"):
            try:
                det_dict = json.loads(a["details_json"])
            except Exception:
                pass

        det_mode = det_dict.get("detection_mode", "STATIC")
        z_score_val = det_dict.get("z_score_deviation")

        if "DPI" in det_mode:
            mode_badge = "<span class='badge-dpi'>🔬 DPI / L7</span>"
        elif z_score_val is not None:
            mode_badge = f"<span class='badge-dynamic'>🧠 DYNAMIC (+{z_score_val}σ)</span>"
        else:
            mode_badge = "<span class='badge-info'>⚙️ STATIC</span>"

        with st.expander(
            f"{icon} [{sev}] {a['alert_type']} — Source: {a['source_ip']} ({ts_str})",
            expanded=(sev == "CRITICAL"),
        ):
            st.markdown(
                f"""
                <div style="background-color: #131b2e; padding: 12px; border-radius: 8px; border-left: 4px solid {'#ef4444' if sev == 'CRITICAL' else '#f59e0b'}; margin-bottom: 8px;">
                    <strong>Description:</strong> {a['description']}<br>
                    <strong>Target IP:</strong> <code>{a.get('target_ip') or 'N/A'}</code> | 
                    <strong>Target Port:</strong> <code>{a.get('target_port') or 'N/A'}</code> | 
                    <strong>Severity:</strong> <span class="{badge_cls}">{sev}</span> | 
                    <strong>Engine:</strong> {mode_badge}
                </div>
                """,
                unsafe_allow_html=True,
            )
            # Display detailed forensic payload
            if det_dict:
                st.json(det_dict)
            elif a.get("details_json"):
                st.text(a["details_json"])
else:
    st.success("✅ All clear. No security anomalies detected in the current lookback window.")

# =============================================================================
# Network Forensics: Top Talkers, Deep Packet Inspection (DPI) & Live Stream
# =============================================================================

tab1, tab2, tab3 = st.tabs([
    "📊 Top Network Talkers",
    "🔬 Layer 7 DPI & DNS Forensics",
    "🔍 Live Packet Inspection",
])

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
        dns_data = []
        for q in dns_queries:
            domain = q["dns_query"]
            entropy_val = calculate_shannon_entropy(domain)
            risk = "🔴 HIGH (Tunneling Risk)" if entropy_val >= config.dpi.dns_entropy_threshold or len(domain) > 50 else "🟢 NORMAL"
            dns_data.append({
                "Time": datetime.datetime.fromtimestamp(q["timestamp"]).strftime("%H:%M:%S"),
                "Source IP": q["src_ip"],
                "DNS Query FQDN": domain,
                "Length": len(domain),
                "Entropy (bits)": round(entropy_val, 2),
                "Classification": risk,
            })
        df_dns = pd.DataFrame(dns_data)
        st.dataframe(df_dns, use_container_width=True, height=280, hide_index=True)
    else:
        st.info("No DNS queries captured yet. Use the simulator or browse the web to inspect DNS flows.")

with tab3:
    st.markdown("#### Raw Captured Packet Feed (Layers 3, 4 & 7)")
    col_p1, col_p2 = st.columns([1, 3])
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
            lambda ts: datetime.datetime.fromtimestamp(ts).strftime("%H:%M:%S.%f")[:-3]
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
    "<div style='text-align: center; color: #64748b; font-size: 0.8rem;'>"
    "AetherScope v1.2.0 — Open Source Network Security, Statistical Anomaly & Layer 7 DPI Engine | "
    "Protected by PBKDF2-HMAC-SHA256 Authentication | Powered by Scapy, SQLite & Streamlit"
    "</div>",
    unsafe_allow_html=True,
)
