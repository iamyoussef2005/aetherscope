"""
AetherScope: Sniffer, PCAP Ingestion & Retention Test Suite
===========================================================
Unit tests for synthetic Scapy packet parsing (`_parse_packet`), offline
PCAP replay (`ingest_pcap`), synthetic multi-layer demo replay (`run_demo_replay`),
and SQLite retention pruning (`DatabaseManager.prune_old_data`).
Compatible with both pytest and python -m unittest.
"""

import shutil
import tempfile
import time
import unittest
from pathlib import Path

from scapy.all import ARP, DNS, DNSQR, ICMP, IP, TCP, UDP, Ether, Raw, wrpcap

from aetherscope.config import AnomalyThresholds, BaselineConfig, DPIConfig
from aetherscope.database import DatabaseManager
from aetherscope.detector import AnomalyDetector
from aetherscope.sniffer import PacketPipeline, ingest_pcap, run_demo_replay


class TestSnifferAndIngestion(unittest.TestCase):
    """Tests packet parsing, offline PCAP ingestion, demo replay, and DB pruning."""

    def setUp(self) -> None:
        self.test_dir = tempfile.mkdtemp()
        self.db_path = Path(self.test_dir) / "test_sniffer.db"
        self.db = DatabaseManager(db_path=self.db_path)
        self.detector = AnomalyDetector(
            thresholds=AnomalyThresholds(
                sliding_window_seconds=5.0,
                cleanup_interval_seconds=1.0,
                alert_cooldown_seconds=2.0,
                syn_flood_min_syn_count=10,
                port_scan_distinct_ports_threshold=5,
                port_scan_window_seconds=5.0,
                volume_spike_min_packets=10,
            ),
            baseline_cfg=BaselineConfig(
                dynamic_mode_enabled=True,
                learning_period_seconds=1.0,
                min_learning_samples=5,
            ),
            dpi_cfg=DPIConfig(dpi_enabled=True),
        )
        self.pipeline = PacketPipeline(detector=self.detector, db=self.db)

    def tearDown(self) -> None:
        self.pipeline.stop()
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_parse_packet_synthetic_scapy(self) -> None:
        """Verifies _parse_packet extracts headers and L7 fields from synthetic Scapy frames."""
        # 1. TCP HTTP payload packet
        tcp_pkt = (
            Ether()
            / IP(src="10.0.0.5", dst="10.0.0.1")
            / TCP(sport=51234, dport=80, flags="PA")
            / Raw(load=b"GET /login HTTP/1.1\r\nHost: target.local\r\n\r\n")
        )
        tcp_pkt.time = 1_700_000_000.0
        parsed_tcp = self.pipeline._parse_packet(tcp_pkt)
        self.assertIsNotNone(parsed_tcp)
        assert parsed_tcp is not None
        self.assertEqual(parsed_tcp["src_ip"], "10.0.0.5")
        self.assertEqual(parsed_tcp["dst_ip"], "10.0.0.1")
        self.assertEqual(parsed_tcp["protocol"], "TCP")
        self.assertEqual(parsed_tcp["src_port"], 51234)
        self.assertEqual(parsed_tcp["dst_port"], 80)
        self.assertIn("P", parsed_tcp["tcp_flags"])
        self.assertIn("A", parsed_tcp["tcp_flags"])
        self.assertIn("GET /login", parsed_tcp["payload_text"])

        # 2. UDP DNS query packet
        dns_pkt = (
            Ether()
            / IP(src="192.168.1.50", dst="8.8.8.8")
            / UDP(sport=53535, dport=53)
            / DNS(rd=1, qd=DNSQR(qname="api.github.com"))
        )
        dns_pkt.time = 1_700_000_001.0
        parsed_dns = self.pipeline._parse_packet(dns_pkt)
        self.assertIsNotNone(parsed_dns)
        assert parsed_dns is not None
        self.assertEqual(parsed_dns["protocol"], "UDP")
        self.assertEqual(parsed_dns["dst_port"], 53)
        self.assertEqual(parsed_dns["dns_query"], "api.github.com")

        # 3. ICMP and ARP packets
        icmp_pkt = Ether() / IP(src="10.0.0.2", dst="10.0.0.1") / ICMP()
        parsed_icmp = self.pipeline._parse_packet(icmp_pkt)
        self.assertIsNotNone(parsed_icmp)
        assert parsed_icmp is not None
        self.assertEqual(parsed_icmp["protocol"], "ICMP")

        arp_pkt = Ether(src="00:11:22:33:44:55") / ARP(
            psrc="10.0.0.9", pdst="10.0.0.1", hwsrc="00:11:22:33:44:55"
        )
        parsed_arp = self.pipeline._parse_packet(arp_pkt)
        self.assertIsNotNone(parsed_arp)
        assert parsed_arp is not None
        self.assertEqual(parsed_arp["protocol"], "ARP")
        self.assertEqual(parsed_arp["src_ip"], "10.0.0.9")
        self.assertEqual(parsed_arp["src_mac"], "00:11:22:33:44:55")

        # 4. Non-IP/non-ARP link frame is ignored
        non_ip = Ether(type=0x88CC) / Raw(load=b"lldp")
        self.assertIsNone(self.pipeline._parse_packet(non_ip))

    def test_ingest_pcap_temp_file(self) -> None:
        """Writes a temporary PCAP and verifies offline ingestion detects threats and persists to DB."""
        pcap_path = Path(self.test_dir) / "sample.pcap"
        base_ts = time.time() - 120.0

        pkts = [
            Ether()
            / IP(src="192.168.1.10", dst="8.8.8.8")
            / UDP(sport=54001, dport=53)
            / DNS(rd=1, qd=DNSQR(qname="a8f3b9c0192e48b1104e7a889b.tunnel.exfil-c2.net")),
            Ether()
            / IP(src="10.0.0.99", dst="192.168.1.1")
            / TCP(sport=45001, dport=80, flags="PA")
            / Raw(load=b"GET /?q=<script>alert(document.cookie)</script> HTTP/1.1\r\n\r\n"),
            Ether() / IP(src="192.168.1.20", dst="192.168.1.1") / ICMP(),
        ]
        for idx, pkt in enumerate(pkts):
            pkt.time = base_ts + idx

        wrpcap(str(pcap_path), pkts)

        progress_updates = []
        result = ingest_pcap(
            pcap_path,
            detector=self.detector,
            db=self.db,
            progress_callback=lambda ingested, alerts: progress_updates.append((ingested, alerts)),
        )

        self.assertEqual(result["packets_read"], 3)
        self.assertEqual(result["packets_ingested"], 3)
        self.assertGreaterEqual(result["alerts_generated"], 2)
        self.assertIn("DNS_TUNNELING_EXFILTRATION", result["alert_types"])
        self.assertIn("WEB_EXPLOIT_CROSS_SITE_SCRIPTING", result["alert_types"])
        self.assertGreaterEqual(len(progress_updates), 1)

        stored_packets = self.db.get_recent_packets(limit=10)
        self.assertEqual(len(stored_packets), 3)
        stored_alerts = self.db.get_recent_alerts(limit=10)
        self.assertGreaterEqual(len(stored_alerts), 2)

        with self.assertRaises(FileNotFoundError):
            ingest_pcap(Path(self.test_dir) / "does_not_exist.pcap", self.detector, self.db)

    def test_run_demo_replay_scenarios(self) -> None:
        """Verifies synthetic demo replay runs without root and persists multi-layer alerts."""
        res = run_demo_replay(self.detector, self.db, scenario="all")

        self.assertEqual(res["scenario"], "all")
        self.assertGreater(res["packets_ingested"], 300)
        self.assertGreater(res["alerts_generated"], 5)
        self.assertIn("PORT_SCAN", res["alert_types"])
        self.assertIn("TCP_SYN_FLOOD", res["alert_types"])
        self.assertIn("DNS_TUNNELING_EXFILTRATION", res["alert_types"])

        summary = self.db.get_summary_stats(seconds=600)
        self.assertEqual(summary["total_packets"], res["packets_ingested"])
        self.assertGreater(summary["total_alerts"], 0)

        with self.assertRaises(ValueError):
            run_demo_replay(self.detector, self.db, scenario="unknown_scenario")

    def test_database_prune_old_data(self) -> None:
        """Verifies DatabaseManager.prune_old_data deletes expired rows and keeps recent ones."""
        now = time.time()
        old_ts = now - 7200.0
        recent_ts = now - 10.0

        self.db.bulk_insert_packets([
            {
                "timestamp": old_ts,
                "src_ip": "10.0.0.1",
                "dst_ip": "10.0.0.2",
                "protocol": "TCP",
                "src_port": 1000,
                "dst_port": 80,
                "length": 64,
            },
            {
                "timestamp": recent_ts,
                "src_ip": "10.0.0.3",
                "dst_ip": "10.0.0.4",
                "protocol": "UDP",
                "src_port": 2000,
                "dst_port": 53,
                "length": 90,
            },
        ])
        self.db.insert_anomaly({
            "timestamp": old_ts,
            "alert_type": "PORT_SCAN",
            "severity": "WARNING",
            "source_ip": "10.0.0.1",
            "description": "Old scan",
        })
        self.db.insert_anomaly({
            "timestamp": recent_ts,
            "alert_type": "TCP_SYN_FLOOD",
            "severity": "CRITICAL",
            "source_ip": "10.0.0.3",
            "description": "Recent flood",
        })
        self.db.insert_metric({
            "timestamp": old_ts,
            "packet_count": 5,
            "byte_count": 500,
            "bandwidth_kbps": 4.0,
        })
        self.db.insert_metric({
            "timestamp": recent_ts,
            "packet_count": 10,
            "byte_count": 1000,
            "bandwidth_kbps": 8.0,
        })

        pruned_pkts, pruned_alerts, pruned_metrics = self.db.prune_old_data(max_age_seconds=3600)
        self.assertEqual((pruned_pkts, pruned_alerts, pruned_metrics), (1, 1, 1))

        remaining_pkts = self.db.get_recent_packets(limit=10)
        remaining_alerts = self.db.get_recent_alerts(limit=10)
        remaining_metrics = self.db.get_traffic_history(seconds=86400)

        self.assertEqual(len(remaining_pkts), 1)
        self.assertEqual(remaining_pkts[0]["src_ip"], "10.0.0.3")
        self.assertEqual(len(remaining_alerts), 1)
        self.assertEqual(remaining_alerts[0]["alert_type"], "TCP_SYN_FLOOD")
        self.assertEqual(len(remaining_metrics), 1)
        self.assertEqual(remaining_metrics[0]["packet_count"], 10)

    def test_all_time_queries_and_alert_filtering(self) -> None:
        """Verifies seconds=None returns historical PCAP data and alert filters work."""
        historical_ts = 1_650_000_000.0
        self.db.bulk_insert_packets([
            {
                "timestamp": historical_ts,
                "src_ip": "10.10.1.5",
                "dst_ip": "10.10.1.1",
                "protocol": "TCP",
                "src_port": 41111,
                "dst_port": 80,
                "length": 150,
            }
        ])
        self.db.insert_anomaly({
            "timestamp": historical_ts,
            "alert_type": "ARP_SPOOFING",
            "severity": "CRITICAL",
            "source_ip": "10.10.1.5",
            "target_ip": "10.10.1.1",
            "description": "Historical ARP conflict",
        })
        self.db.insert_metric({
            "timestamp": historical_ts,
            "packet_count": 1,
            "byte_count": 150,
            "bandwidth_kbps": 1.2,
        })

        # Windowed 300s query excludes historical records; seconds=None includes them
        self.assertEqual(self.db.get_summary_stats(seconds=300)["total_packets"], 0)
        all_summary = self.db.get_summary_stats(seconds=None)
        self.assertEqual(all_summary["total_packets"], 1)
        self.assertEqual(all_summary["total_alerts"], 1)
        self.assertEqual(len(self.db.get_traffic_history(seconds=None)), 1)
        self.assertEqual(len(self.db.get_protocol_distribution(seconds=None)), 1)
        self.assertEqual(len(self.db.get_top_talkers(seconds=None)["top_sources"]), 1)

        # Distinct alert types + IP/type filtering
        self.assertEqual(self.db.get_distinct_alert_types(), ["ARP_SPOOFING"])
        filtered = self.db.get_recent_alerts(
            limit=10,
            severity="CRITICAL",
            alert_type="ARP_SPOOFING",
            source_ip_query="10.10.1.",
        )
        self.assertEqual(len(filtered), 1)
        self.assertEqual(
            self.db.get_recent_alerts(limit=10, source_ip_query="99.99.99."),
            [],
        )


if __name__ == "__main__":
    unittest.main()
