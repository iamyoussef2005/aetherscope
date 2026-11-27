"""
AetherScope: Notifier & SIEM Integration Test Suite
===================================================
Unit tests for CEF & RFC-5424 syslog formatting, Webhook payload builders,
severity threshold filtering, URL scheme validation, and clean shutdown.
Compatible with both pytest and python -m unittest.
"""

import time
import unittest
from unittest.mock import patch

from aetherscope import __version__
from aetherscope.config import NotifierConfig
from aetherscope.notifier import AlertDispatcher, is_valid_webhook_url


class TestAlertDispatcher(unittest.TestCase):
    """Tests alert forwarding, SIEM formatting, filtering, and URL validation."""

    def setUp(self) -> None:
        self.cfg = NotifierConfig(
            webhook_enabled=False,
            webhook_url=None,
            webhook_format="generic",
            syslog_enabled=False,
            syslog_host="127.0.0.1",
            syslog_port=514,
            syslog_protocol="UDP",
            syslog_format="CEF",
            min_alert_severity="WARNING",
        )
        self.dispatcher = AlertDispatcher(notifier_config=self.cfg)

    def tearDown(self) -> None:
        self.dispatcher.shutdown()

    def test_cef_format_generation(self) -> None:
        """Verifies ArcSight Common Event Format (CEF) string conformity."""
        sample_alert = {
            "alert_type": "DNS_TUNNELING_EXFILTRATION",
            "severity": "CRITICAL",
            "source_ip": "192.168.1.188",
            "target_ip": "8.8.8.8",
            "target_port": 53,
            "description": "DNS Tunneling detected with Shannon Entropy 3.98",
            "timestamp": time.time(),
        }

        cef_str = self.dispatcher.format_cef(sample_alert)
        self.assertTrue(cef_str.startswith(f"CEF:0|AetherScope|AetherScope-NIDS|{__version__}|"))
        self.assertIn("DNS_TUNNELING_EXFILTRATION", cef_str)
        self.assertIn("src=192.168.1.188", cef_str)
        self.assertIn("dst=8.8.8.8", cef_str)
        self.assertIn("dpt=53", cef_str)
        self.assertIn("|10|", cef_str)  # Critical severity 10

    def test_rfc5424_format_generation(self) -> None:
        """Verifies RFC-5424 syslog header, structured data, and escaping."""
        ts = 1_700_000_000.0
        sample_alert = {
            "alert_type": "WEB_EXPLOIT_SQL_INJECTION",
            "severity": "CRITICAL",
            "source_ip": "10.1.2.3",
            "target_ip": "10.0.0.1",
            "target_port": 443,
            "description": 'SQLi payload with "quotes" and ] bracket',
            "timestamp": ts,
        }

        msg = self.dispatcher.format_rfc5424(sample_alert)
        # PRI for local0 (16) * 8 + Critical (2) = 130
        self.assertTrue(msg.startswith("<130>1 2023-11-14T22:13:20Z "))
        self.assertIn(" AetherScope ", msg)
        self.assertIn(" WEB_EXPLOIT_SQL_INJECTION ", msg)
        self.assertIn('[aetherscope@32473 severity="CRITICAL" src="10.1.2.3" dst="10.0.0.1" dpt="443"]', msg)
        self.assertIn('SQLi payload with "quotes" and ] bracket', msg)

    def test_webhook_slack_formatting(self) -> None:
        """Verifies Slack block format structure."""
        sample_alert = {
            "alert_type": "TCP_SYN_FLOOD",
            "severity": "WARNING",
            "source_ip": "10.0.0.99",
            "target_ip": "10.0.0.1",
            "target_port": 80,
            "description": "SYN Flood surge detected",
            "timestamp": time.time(),
        }

        slack_payload = self.dispatcher._format_webhook_payload(sample_alert, "slack")
        self.assertIn("attachments", slack_payload)
        self.assertEqual(len(slack_payload["attachments"]), 1)
        fields = slack_payload["attachments"][0]["fields"]
        titles = [f["title"] for f in fields]
        self.assertIn("Source IP", titles)
        self.assertIn("Severity", titles)

    def test_webhook_discord_formatting(self) -> None:
        """Verifies Discord embed payload structure."""
        sample_alert = {
            "alert_type": "WEB_EXPLOIT_SQL_INJECTION",
            "severity": "CRITICAL",
            "source_ip": "172.16.0.40",
            "target_ip": "172.16.0.1",
            "target_port": 443,
            "description": "SQLi attempt",
            "timestamp": time.time(),
        }

        discord_payload = self.dispatcher._format_webhook_payload(sample_alert, "discord")
        self.assertIn("embeds", discord_payload)
        self.assertEqual(len(discord_payload["embeds"]), 1)
        self.assertEqual(discord_payload["embeds"][0]["color"], 15158332)  # Red color for critical

    def test_severity_threshold_filtering(self) -> None:
        """Verifies alerts below min_alert_severity are ignored and qualifying ones enqueue."""
        cfg = NotifierConfig(
            webhook_enabled=True,
            webhook_url="https://hooks.example.com/soc",
            min_alert_severity="WARNING",
        )
        dispatcher = AlertDispatcher(notifier_config=cfg)
        try:
            with patch.object(dispatcher, "start") as mock_start:
                dispatcher.dispatch_alert({"alert_type": "INFO_EVENT", "severity": "INFO"})
                self.assertEqual(dispatcher.queue.qsize(), 0)
                mock_start.assert_not_called()

                dispatcher.dispatch_alert({"alert_type": "PORT_SCAN", "severity": "WARNING"})
                self.assertEqual(dispatcher.queue.qsize(), 1)
                mock_start.assert_called_once()

                dispatcher.dispatch_alert({"alert_type": "TCP_SYN_FLOOD", "severity": "CRITICAL"})
                self.assertEqual(dispatcher.queue.qsize(), 2)
        finally:
            dispatcher.shutdown()

    def test_invalid_webhook_url_rejection_and_ssrf_protection(self) -> None:
        """Verifies scheme validation and SSRF protection against localhost/private/metadata IPs."""
        self.assertTrue(is_valid_webhook_url("https://hooks.slack.com/services/T00/B00/XXX"))
        self.assertFalse(is_valid_webhook_url("http://localhost:9000/webhook"))
        self.assertTrue(is_valid_webhook_url("http://localhost:9000/webhook", allow_private=True))

        invalid_urls = [
            None,
            "",
            "   ",
            "file:///etc/passwd",
            "ftp://example.com/upload",
            "javascript:alert(1)",
            "https://",
            "not-a-url",
            "https://example.com/has space",
            "http://127.0.0.1:8080/hook",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.5/internal",
            "http://192.168.1.50/hook",
        ]
        for bad_url in invalid_urls:
            self.assertFalse(is_valid_webhook_url(bad_url), f"Expected rejection for {bad_url!r}")

        # Ensure _send_webhook refuses to open invalid or SSRF-resolving URLs
        self.cfg.webhook_enabled = True
        self.cfg.webhook_url = "file:///etc/passwd"
        with patch("aetherscope.notifier.urllib.request.urlopen") as mock_urlopen:
            self.dispatcher._send_webhook({"alert_type": "TEST", "severity": "CRITICAL"})
            mock_urlopen.assert_not_called()

        self.cfg.webhook_url = "https://internal-alias.example.com/hook"
        with patch(
            "aetherscope.notifier.socket.getaddrinfo",
            return_value=[(2, 1, 6, "", ("169.254.169.254", 0))],
        ), patch("aetherscope.notifier.urllib.request.urlopen") as mock_urlopen:
            self.dispatcher._send_webhook({"alert_type": "TEST", "severity": "CRITICAL"})
            mock_urlopen.assert_not_called()


if __name__ == "__main__":
    unittest.main()
