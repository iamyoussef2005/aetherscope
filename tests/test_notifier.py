"""
AetherScope: Notifier & SIEM Integration Test Suite
===================================================
Unit tests for CEF message generation, Webhook payload builders,
and outbound alert queueing mechanics.
Compatible with both pytest and python -m unittest.
"""

import time
import unittest
from notifier import AlertDispatcher


class TestAlertDispatcher(unittest.TestCase):
    """Tests alert forwarding and SIEM formatting."""

    def setUp(self):
        self.dispatcher = AlertDispatcher()

    def test_cef_format_generation(self):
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
        self.assertTrue(cef_str.startswith("CEF:0|AetherScope|AetherScope-NIDS|1.2.0|"))
        self.assertIn("DNS_TUNNELING_EXFILTRATION", cef_str)
        self.assertIn("src=192.168.1.188", cef_str)
        self.assertIn("dst=8.8.8.8", cef_str)
        self.assertIn("dpt=53", cef_str)
        self.assertIn("10", cef_str)  # Critical severity 10

    def test_webhook_slack_formatting(self):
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

    def test_webhook_discord_formatting(self):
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


if __name__ == "__main__":
    unittest.main()
