"""
AetherScope: Outbound Alert Forwarder & SIEM Integration Engine
===============================================================
Asynchronous alert dispatching subsystem supporting:
1. Webhooks (Generic JSON, Slack incoming webhooks, Discord embeds) with URL validation
2. Syslog / CEF (Common Event Format) & RFC-5424 streaming for SIEMs (Splunk, Wazuh, QRadar)
3. Non-blocking queue worker with explicit lifecycle management (start / shutdown)
"""

import datetime
import ipaddress
import json
import logging
import os
import queue
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Optional

from aetherscope import __version__
from aetherscope.config import NotifierConfig, config

logger = logging.getLogger("AetherScope.Notifier")


def _is_disallowed_ip(ip_str: str) -> bool:
    """Returns True if the IP belongs to loopback, private, link-local, multicast, or reserved ranges."""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def _resolves_to_disallowed_ip(hostname: str) -> bool:
    """Checks DNS resolution of a hostname against disallowed internal/metadata IP ranges."""
    clean_host = hostname.strip().rstrip(".").lower()
    if clean_host == "localhost" or clean_host.endswith(".localhost"):
        return True
    try:
        ipaddress.ip_address(clean_host)
        return _is_disallowed_ip(clean_host)
    except ValueError:
        pass

    try:
        addr_info = socket.getaddrinfo(clean_host, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return False

    for entry in addr_info:
        sockaddr = entry[4]
        if sockaddr:
            resolved_ip = str(sockaddr[0]).split("%")[0]
            if _is_disallowed_ip(resolved_ip):
                return True
    return False


def is_valid_webhook_url(url: Optional[str], allow_private: bool = False) -> bool:
    """
    Validates that a webhook URL uses only http/https schemes, has a valid host,
    and (unless allow_private=True) does not target localhost or private/metadata IP ranges.
    """
    if not url or not isinstance(url, str):
        return False
    stripped = url.strip()
    if not stripped or any(ch.isspace() for ch in stripped):
        return False
    try:
        parsed = urllib.parse.urlparse(stripped)
    except ValueError:
        return False
    if parsed.scheme.lower() not in ("http", "https") or not (parsed.netloc and parsed.hostname):
        return False

    if not allow_private:
        hostname = parsed.hostname.strip().rstrip(".").lower()
        if hostname == "localhost" or hostname.endswith(".localhost"):
            return False
        try:
            ipaddress.ip_address(hostname)
            if _is_disallowed_ip(hostname):
                return False
        except ValueError:
            pass

    return True


class AlertDispatcher:
    """Dispatches detected security anomalies to external channels asynchronously."""

    def __init__(self, notifier_config: Optional[NotifierConfig] = None) -> None:
        self._notifier_config: Optional[NotifierConfig] = notifier_config
        self.queue: queue.Queue[Dict[str, Any]] = queue.Queue(maxsize=5000)
        self.stop_event: threading.Event = threading.Event()
        self.worker_thread: Optional[threading.Thread] = None
        self._lock: threading.Lock = threading.Lock()

    @property
    def notifier_config(self) -> NotifierConfig:
        """Returns the active NotifierConfig instance."""
        return self._notifier_config if self._notifier_config is not None else config.notifier

    def start(self) -> None:
        """Starts the background dispatch worker thread if not already running."""
        with self._lock:
            if self.worker_thread is not None and self.worker_thread.is_alive():
                return
            self.stop_event.clear()
            self.worker_thread = threading.Thread(
                target=self._worker_loop,
                name="AetherScope-AlertNotifier",
                daemon=True,
            )
            self.worker_thread.start()

    def dispatch_alert(self, alert_dict: Dict[str, Any]) -> None:
        """Enqueues an alert for outbound transmission, lazily starting the worker if needed."""
        cfg = self.notifier_config
        if not (cfg.webhook_enabled or cfg.syslog_enabled):
            return

        sev_rank = {"INFO": 1, "WARNING": 2, "CRITICAL": 3}
        min_rank = sev_rank.get(cfg.min_alert_severity.upper(), 2)
        alert_rank = sev_rank.get(str(alert_dict.get("severity", "WARNING")).upper(), 2)

        if alert_rank >= min_rank:
            self.start()
            try:
                self.queue.put_nowait(alert_dict)
            except queue.Full:
                logger.warning("Alert dispatch queue full; dropping notification.")

    def _worker_loop(self) -> None:
        """Consumes alerts and forwards them to configured endpoints."""
        while not self.stop_event.is_set():
            try:
                alert = self.queue.get(timeout=0.5)
            except queue.Empty:
                continue

            try:
                cfg = self.notifier_config
                if cfg.webhook_enabled and cfg.webhook_url:
                    self._send_webhook(alert)

                if cfg.syslog_enabled:
                    self._send_syslog(alert)
            except Exception as e:
                logger.error("Error during alert dispatch: %s", e)
            finally:
                self.queue.task_done()

    # =========================================================================
    # Webhook Formatter & Transceiver
    # =========================================================================

    def _send_webhook(self, alert: Dict[str, Any]) -> None:
        """Sends HTTP POST to configured webhook endpoint after URL & SSRF validation."""
        cfg = self.notifier_config
        url = cfg.webhook_url
        if not is_valid_webhook_url(url, allow_private=cfg.allow_private_webhooks):
            logger.warning("Rejected invalid or disallowed webhook URL: %r", url)
            return

        assert url is not None
        target_url = url.strip()
        if not cfg.allow_private_webhooks:
            parsed = urllib.parse.urlparse(target_url)
            if parsed.hostname and _resolves_to_disallowed_ip(parsed.hostname):
                logger.warning("Blocked SSRF webhook target resolving to private/local IP: %r", target_url)
                return
        fmt = cfg.webhook_format.lower()
        payload_data = self._format_webhook_payload(alert, fmt)

        headers = {
            "Content-Type": "application/json",
            "User-Agent": f"AetherScope-NIDS/{__version__}",
        }

        req = urllib.request.Request(
            target_url,
            data=json.dumps(payload_data).encode("utf-8"),
            headers=headers,
            method="POST",
        )

        try:
            with urllib.request.urlopen(req, timeout=4.0) as resp:
                if resp.status in (200, 204):
                    logger.info("Webhook alert dispatched to %s [%s]", target_url, resp.status)
                else:
                    logger.warning("Webhook returned unexpected status: %s", resp.status)
        except Exception as e:
            logger.warning("Failed to post webhook alert to %s: %s", target_url, e)

    def _format_webhook_payload(self, alert: Dict[str, Any], fmt: str) -> Dict[str, Any]:
        """Formats the alert dictionary according to target service requirements."""
        sev = str(alert.get("severity", "WARNING")).upper()
        color_hex = 15158332 if sev == "CRITICAL" else 16753920  # Red or Orange
        ts_iso = time.strftime(
            "%Y-%m-%dT%H:%M:%SZ",
            time.gmtime(float(alert.get("timestamp", time.time()))),
        )

        if fmt == "slack":
            return {
                "text": f"*[AetherScope {sev}] {alert.get('alert_type')}*",
                "attachments": [
                    {
                        "color": "#ef4444" if sev == "CRITICAL" else "#f59e0b",
                        "fields": [
                            {
                                "title": "Description",
                                "value": alert.get("description", ""),
                                "short": False,
                            },
                            {
                                "title": "Source IP",
                                "value": alert.get("source_ip", "N/A"),
                                "short": True,
                            },
                            {
                                "title": "Target IP:Port",
                                "value": f"{alert.get('target_ip') or 'N/A'}:{alert.get('target_port') or 'N/A'}",
                                "short": True,
                            },
                            {"title": "Severity", "value": sev, "short": True},
                            {"title": "Time (UTC)", "value": ts_iso, "short": True},
                        ],
                    }
                ],
            }

        if fmt == "discord":
            return {
                "username": "AetherScope SOC",
                "embeds": [
                    {
                        "title": f"[{sev}] {alert.get('alert_type')}",
                        "description": alert.get("description", ""),
                        "color": color_hex,
                        "fields": [
                            {
                                "name": "Source IP",
                                "value": f"`{alert.get('source_ip', 'N/A')}`",
                                "inline": True,
                            },
                            {
                                "name": "Target",
                                "value": f"`{alert.get('target_ip') or 'N/A'}:{alert.get('target_port') or 'N/A'}`",
                                "inline": True,
                            },
                            {"name": "Severity", "value": sev, "inline": True},
                        ],
                        "footer": {"text": "AetherScope Real-Time NIDS"},
                        "timestamp": ts_iso,
                    }
                ],
            }

        # Generic SIEM / JSON format
        return {
            "source": "AetherScope",
            "version": __version__,
            "event_type": "SECURITY_ALERT",
            "alert": alert,
        }

    # =========================================================================
    # Syslog (CEF & RFC-5424) Exporter
    # =========================================================================

    def _send_syslog(self, alert: Dict[str, Any]) -> None:
        """Transmits alert formatted as CEF or RFC-5424 over UDP/TCP."""
        cfg = self.notifier_config
        host = cfg.syslog_host
        port = cfg.syslog_port
        proto = cfg.syslog_protocol.upper()
        fmt = cfg.syslog_format.strip().upper()

        message = self.format_rfc5424(alert) if fmt == "RFC5424" else self.format_cef(alert)
        payload = f"{message}\n".encode("utf-8")

        try:
            if proto == "TCP":
                with socket.create_connection((host, port), timeout=3.0) as sock:
                    sock.sendall(payload)
            else:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                    sock.sendto(payload, (host, port))
            logger.info("Syslog/%s event transmitted to %s:%s", fmt, host, port)
        except Exception as e:
            logger.warning("Failed sending syslog to %s:%s: %s", host, port, e)

    @staticmethod
    def format_cef(alert: Dict[str, Any]) -> str:
        """
        Formats security incident into ArcSight Common Event Format (CEF):
        CEF:Version|Device Vendor|Device Product|Device Version|Device Event Class ID|Name|Severity|Extension
        """
        sev = str(alert.get("severity", "WARNING")).upper()
        cef_sev = "10" if sev == "CRITICAL" else ("6" if sev == "WARNING" else "3")
        alert_type = str(alert.get("alert_type", "UNKNOWN_ANOMALY"))
        desc = str(alert.get("description", "")).replace("|", r"\|")
        src = alert.get("source_ip", "0.0.0.0")
        dst = alert.get("target_ip") or "0.0.0.0"
        dpt = alert.get("target_port") or ""

        ext = f"src={src} dst={dst}"
        if dpt:
            ext += f" dpt={dpt}"
        ext += f" msg={desc}"

        return f"CEF:0|AetherScope|AetherScope-NIDS|{__version__}|{alert_type}|{alert_type}|{cef_sev}|{ext}"

    @staticmethod
    def format_rfc5424(alert: Dict[str, Any]) -> str:
        """
        Formats security incident as an RFC-5424 syslog message:
        <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA MSG
        """
        sev = str(alert.get("severity", "WARNING")).upper()
        # Facility 16 (local0); Severity: 2=Critical, 4=Warning, 6=Informational
        rfc_sev = 2 if sev == "CRITICAL" else (4 if sev == "WARNING" else 6)
        pri = 16 * 8 + rfc_sev

        ts_val = float(alert.get("timestamp", time.time()))
        timestamp = datetime.datetime.fromtimestamp(
            ts_val, tz=datetime.timezone.utc
        ).strftime("%Y-%m-%dT%H:%M:%SZ")

        hostname = (socket.gethostname() or "-").split()[0]
        app_name = "AetherScope"
        proc_id = str(os.getpid())
        msg_id = str(alert.get("alert_type", "UNKNOWN_ANOMALY")).replace(" ", "_") or "-"

        def _escape_sd(val: Any) -> str:
            return (
                str(val)
                .replace("\\", r"\\")
                .replace('"', r'\"')
                .replace("]", r"\]")
            )

        src = _escape_sd(alert.get("source_ip", "0.0.0.0"))
        dst = _escape_sd(alert.get("target_ip") or "0.0.0.0")
        dpt = alert.get("target_port")
        sd_parts = [f'severity="{_escape_sd(sev)}"', f'src="{src}"', f'dst="{dst}"']
        if dpt is not None and dpt != "":
            sd_parts.append(f'dpt="{_escape_sd(dpt)}"')
        structured_data = f"[aetherscope@32473 {' '.join(sd_parts)}]"

        msg = str(alert.get("description", ""))
        return (
            f"<{pri}>1 {timestamp} {hostname} {app_name} {proc_id} {msg_id} "
            f"{structured_data} {msg}"
        )

    def shutdown(self) -> None:
        """Cleanly shuts down the dispatcher worker thread."""
        self.stop_event.set()
        with self._lock:
            thread = self.worker_thread
            self.worker_thread = None
        if thread is not None and thread.is_alive():
            thread.join(timeout=2.0)
