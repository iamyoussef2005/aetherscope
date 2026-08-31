"""
AetherScope: Outbound Alert Forwarder & SIEM Integration Engine
===============================================================
Asynchronous alert dispatching subsystem supporting:
1. Webhooks (Generic JSON, Slack incoming webhooks, Discord embeds)
2. Syslog / CEF (Common Event Format) RFC-5424 streaming for SIEMs (Splunk, Wazuh, QRadar)
3. Non-blocking queue worker ensuring zero latency impact on packet capture
"""

import json
import logging
import queue
import socket
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional

from config import config

logger = logging.getLogger("AetherScope.Notifier")


class AlertDispatcher:
    """Dispatches detected security anomalies to external channels asynchronously."""

    def __init__(self):
        self.queue: queue.Queue = queue.Queue(maxsize=5000)
        self.stop_event = threading.Event()
        self.worker_thread: Optional[threading.Thread] = None
        self._start_worker()

    def _start_worker(self) -> None:
        """Launches the background dispatch worker thread."""
        self.worker_thread = threading.Thread(
            target=self._worker_loop,
            name="AetherScope-AlertNotifier",
            daemon=True,
        )
        self.worker_thread.start()

    def dispatch_alert(self, alert_dict: Dict[str, Any]) -> None:
        """Enqueues an alert for outbound transmission."""
        if not (config.notifier.webhook_enabled or config.notifier.syslog_enabled):
            return

        sev_rank = {"INFO": 1, "WARNING": 2, "CRITICAL": 3}
        min_rank = sev_rank.get(config.notifier.min_alert_severity.upper(), 2)
        alert_rank = sev_rank.get(alert_dict.get("severity", "WARNING").upper(), 2)

        if alert_rank >= min_rank:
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
                if config.notifier.webhook_enabled and config.notifier.webhook_url:
                    self._send_webhook(alert)

                if config.notifier.syslog_enabled:
                    self._send_syslog(alert)
            except Exception as e:
                logger.error(f"Error during alert dispatch: {e}")
            finally:
                self.queue.task_done()

    # =========================================================================
    # Webhook Formatter & Transceiver
    # =========================================================================

    def _send_webhook(self, alert: Dict[str, Any]) -> None:
        """Sends HTTP POST to configured webhook endpoint."""
        url = config.notifier.webhook_url
        if not url:
            return

        fmt = config.notifier.webhook_format.lower()
        payload_data = self._format_webhook_payload(alert, fmt)

        headers = {
            "Content-Type": "application/json",
            "User-Agent": "AetherScope-NIDS/1.2.0",
        }

        req = urllib.request.Request(
            url,
            data=json.dumps(payload_data).encode("utf-8"),
            headers=headers,
            method="POST",
        )

        try:
            with urllib.request.urlopen(req, timeout=4.0) as resp:
                if resp.status in (200, 204):
                    logger.info(f"Webhook alert dispatched to {url} [{resp.status}]")
                else:
                    logger.warning(f"Webhook returned unexpected status: {resp.status}")
        except Exception as e:
            logger.warning(f"Failed to post webhook alert to {url}: {e}")

    def _format_webhook_payload(self, alert: Dict[str, Any], fmt: str) -> Dict[str, Any]:
        """Formats the alert dictionary according to target service requirements."""
        sev = alert.get("severity", "WARNING").upper()
        color_hex = 15158332 if sev == "CRITICAL" else 16753920  # Red or Orange
        ts_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(alert.get("timestamp", time.time())))

        if fmt == "slack":
            return {
                "text": f"*[AetherScope {sev}] {alert.get('alert_type')}*",
                "attachments": [
                    {
                        "color": "#ef4444" if sev == "CRITICAL" else "#f59e0b",
                        "fields": [
                            {"title": "Description", "value": alert.get("description", ""), "short": False},
                            {"title": "Source IP", "value": alert.get("source_ip", "N/A"), "short": True},
                            {"title": "Target IP:Port", "value": f"{alert.get('target_ip') or 'N/A'}:{alert.get('target_port') or 'N/A'}", "short": True},
                            {"title": "Severity", "value": sev, "short": True},
                            {"title": "Time (UTC)", "value": ts_iso, "short": True},
                        ],
                    }
                ],
            }

        elif fmt == "discord":
            return {
                "username": "AetherScope SOC",
                "embeds": [
                    {
                        "title": f"[{sev}] {alert.get('alert_type')}",
                        "description": alert.get("description", ""),
                        "color": color_hex,
                        "fields": [
                            {"name": "Source IP", "value": f"`{alert.get('source_ip', 'N/A')}`", "inline": True},
                            {"name": "Target", "value": f"`{alert.get('target_ip') or 'N/A'}:{alert.get('target_port') or 'N/A'}`", "inline": True},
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
            "version": "1.2.0",
            "event_type": "SECURITY_ALERT",
            "alert": alert,
        }

    # =========================================================================
    # Syslog & Common Event Format (CEF) Exporter
    # =========================================================================

    def _send_syslog(self, alert: Dict[str, Any]) -> None:
        """Transmits alert formatted as CEF or RFC-5424 over UDP/TCP."""
        host = config.notifier.syslog_host
        port = config.notifier.syslog_port
        proto = config.notifier.syslog_protocol

        cef_msg = self.format_cef(alert)
        payload = f"{cef_msg}\n".encode("utf-8")

        try:
            if proto == "TCP":
                with socket.create_connection((host, port), timeout=3.0) as sock:
                    sock.sendall(payload)
            else:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                    sock.sendto(payload, (host, port))
            logger.info(f"Syslog/CEF event transmitted to {host}:{port}")
        except Exception as e:
            logger.warning(f"Failed sending syslog to {host}:{port}: {e}")

    @staticmethod
    def format_cef(alert: Dict[str, Any]) -> str:
        """
        Formats security incident into ArcSight Common Event Format (CEF):
        CEF:Version|Device Vendor|Device Product|Device Version|Device Event Class ID|Name|Severity|Extension
        """
        sev = alert.get("severity", "WARNING").upper()
        cef_sev = "10" if sev == "CRITICAL" else ("6" if sev == "WARNING" else "3")
        alert_type = alert.get("alert_type", "UNKNOWN_ANOMALY")
        desc = alert.get("description", "").replace("|", r"\|")
        src = alert.get("source_ip", "0.0.0.0")
        dst = alert.get("target_ip") or "0.0.0.0"
        dpt = alert.get("target_port") or ""

        ext = f"src={src} dst={dst}"
        if dpt:
            ext += f" dpt={dpt}"
        ext += f" msg={desc}"

        return f"CEF:0|AetherScope|AetherScope-NIDS|1.2.0|{alert_type}|{alert_type}|{cef_sev}|{ext}"

    def shutdown(self) -> None:
        """Cleanly shuts down the dispatcher worker."""
        self.stop_event.set()
        if self.worker_thread:
            self.worker_thread.join(timeout=2.0)


# Global singleton dispatcher instance
notifier = AlertDispatcher()
