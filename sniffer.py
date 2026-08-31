"""
AetherScope: Network Packet Sniffer & Deep Packet Ingestion Pipeline
====================================================================
Multi-threaded packet ingestion pipeline:
1. Sniffer Thread: Scapy background capture extracting Layer 3/4 headers
   and Layer 7 application payloads (DNS queries, HTTP text, Raw bytes).
2. Packet Queue: Thread-safe queue.Queue buffering parsed frames.
3. Pipeline Worker Thread: Consumes queue, triggers dynamic anomaly
   and DPI detection engines, flushes batches to SQLite, and updates metrics.
"""

import logging
import queue
import threading
import time
from typing import Any, Dict, List, Optional

try:
    from scapy.all import (
        IP,
        IPv6,
        TCP,
        UDP,
        ICMP,
        ARP,
        DNS,
        DNSQR,
        Raw,
        conf,
        get_if_list,
        sniff,
    )
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

from config import config
from database import db
from detector import detector

logger = logging.getLogger("AetherScope.Sniffer")


class PacketPipeline:
    """
    Orchestrates live Scapy packet sniffing, thread-safe queuing,
    dynamic statistical anomaly detection, Layer 7 DPI inspection,
    and batched database writes.
    """

    def __init__(self):
        self.packet_queue: queue.Queue = queue.Queue(
            maxsize=config.sniffer.packet_queue_maxsize
        )
        self.stop_event = threading.Event()
        self.sniffer_thread: Optional[threading.Thread] = None
        self.worker_thread: Optional[threading.Thread] = None
        self.is_active = False

        # Live counters
        self.total_captured = 0
        self.total_dropped = 0
        self.active_interface: Optional[str] = None

    # =========================================================================
    # Header Extraction & Deep Packet Ingestion
    # =========================================================================

    def _parse_packet(self, pkt) -> Optional[Dict[str, Any]]:
        """Extracts Layer 3/4 network headers and Layer 7 application payloads."""
        try:
            timestamp = float(pkt.time) if hasattr(pkt, "time") else time.time()
            pkt_len = len(pkt)
            src_ip = "0.0.0.0"
            dst_ip = "0.0.0.0"
            protocol = "OTHER"
            src_port = None
            dst_port = None
            tcp_flags = ""
            dns_query = None
            dns_qtype = None
            payload_text = ""

            # Layer 3: IP / IPv6 / ARP
            if pkt.haslayer(IP):
                src_ip = pkt[IP].src
                dst_ip = pkt[IP].dst
                proto_num = pkt[IP].proto
                protocol = self._resolve_ip_proto(proto_num)
            elif pkt.haslayer(IPv6):
                src_ip = pkt[IPv6].src
                dst_ip = pkt[IPv6].dst
                protocol = "IPv6"
            elif pkt.haslayer(ARP):
                src_ip = pkt[ARP].psrc
                dst_ip = pkt[ARP].pdst
                protocol = "ARP"
                return {
                    "timestamp": timestamp,
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "protocol": protocol,
                    "src_port": None,
                    "dst_port": None,
                    "length": pkt_len,
                    "tcp_flags": "",
                    "dns_query": None,
                    "dns_qtype": None,
                    "payload_text": "",
                }
            else:
                return None  # Ignore non-routable link-layer frames

            # Layer 4: TCP / UDP / ICMP
            if pkt.haslayer(TCP):
                protocol = "TCP"
                src_port = int(pkt[TCP].sport)
                dst_port = int(pkt[TCP].dport)
                tcp_flags = str(pkt[TCP].flags)
            elif pkt.haslayer(UDP):
                protocol = "UDP"
                src_port = int(pkt[UDP].sport)
                dst_port = int(pkt[UDP].dport)
            elif pkt.haslayer(ICMP):
                protocol = "ICMP"

            # Layer 7: DNS Query Extraction
            if pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
                try:
                    qname = pkt[DNSQR].qname
                    if isinstance(qname, bytes):
                        dns_query = qname.decode("utf-8", errors="ignore").rstrip(".")
                    else:
                        dns_query = str(qname).rstrip(".")
                    dns_qtype = int(pkt[DNSQR].qtype)
                except Exception:
                    pass

            # Layer 7: Raw Application Payload Extraction (HTTP / Exploit text)
            if pkt.haslayer(Raw):
                try:
                    raw_bytes = pkt[Raw].load[: config.dpi.max_payload_inspect_bytes]
                    payload_text = raw_bytes.decode("utf-8", errors="ignore")
                except Exception:
                    pass

            return {
                "timestamp": timestamp,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "protocol": protocol,
                "src_port": src_port,
                "dst_port": dst_port,
                "length": pkt_len,
                "tcp_flags": tcp_flags,
                "dns_query": dns_query,
                "dns_qtype": dns_qtype,
                "payload_text": payload_text,
            }
        except Exception as e:
            logger.debug(f"Packet parsing error: {e}")
            return None

    @staticmethod
    def _resolve_ip_proto(proto_num: int) -> str:
        """Translates IP protocol numbers to common names."""
        mapping = {1: "ICMP", 6: "TCP", 17: "UDP", 2: "IGMP", 47: "GRE", 50: "ESP"}
        return mapping.get(proto_num, f"IP-{proto_num}")

    # =========================================================================
    # Sniffer Execution Loop
    # =========================================================================

    def _packet_callback(self, pkt) -> None:
        """Callback invoked by Scapy for every captured network packet."""
        parsed = self._parse_packet(pkt)
        if not parsed:
            return

        self.total_captured += 1
        try:
            self.packet_queue.put_nowait(parsed)
        except queue.Full:
            self.total_dropped += 1
            logger.warning("Packet queue full! Dropping frame.")

    def _sniff_worker(self, interface: Optional[str], bpf_filter: Optional[str]) -> None:
        """Dedicated thread executing the Scapy sniff loop."""
        logger.info(f"Sniffer thread started on interface: {interface or 'DEFAULT'}")
        conf.sniff_promisc = config.sniffer.promiscuous

        try:
            sniff(
                iface=interface,
                filter=bpf_filter,
                prn=self._packet_callback,
                store=False,
                stop_filter=lambda _: self.stop_event.is_set(),
            )
        except Exception as e:
            logger.error(f"Fatal error in sniffer loop: {e}", exc_info=True)
        finally:
            logger.info("Sniffer capture loop terminated.")

    # =========================================================================
    # Pipeline Processing & DB Ingestion Worker
    # =========================================================================

    def _pipeline_worker(self) -> None:
        """
        Background worker consuming from the packet queue:
        - Runs dynamic statistical anomaly & DPI detection on each packet
        - Batches packets for bulk DB commit
        - Periodically aggregates traffic metrics
        """
        logger.info("Pipeline processing worker started.")
        packet_batch: List[Dict[str, Any]] = []
        last_flush_time = time.time()
        last_metric_time = time.time()

        # Rolling metric accumulators
        metric_packets = 0
        metric_bytes = 0
        metric_syns = 0
        metric_acks = 0

        while not self.stop_event.is_set() or not self.packet_queue.empty():
            try:
                # Wait up to 200ms for a packet
                packet = self.packet_queue.get(timeout=0.2)
                packet_batch.append(packet)

                # Update metric counters
                metric_packets += 1
                metric_bytes += packet.get("length", 0)
                flags = packet.get("tcp_flags", "")
                if "S" in flags and "A" not in flags:
                    metric_syns += 1
                if "A" in flags:
                    metric_acks += 1

                # 1. Anomaly Detection & DPI Trigger
                alerts = detector.process_packet(packet)
                if alerts:
                    db.bulk_insert_anomalies(alerts)

                self.packet_queue.task_done()
            except queue.Empty:
                pass

            now = time.time()

            # 2. Database Packet Batch Flush
            time_to_flush = (now - last_flush_time) >= config.db.flush_interval_seconds
            size_to_flush = len(packet_batch) >= config.db.batch_insert_size

            if (time_to_flush or size_to_flush) and packet_batch:
                try:
                    db.bulk_insert_packets(packet_batch)
                except Exception as e:
                    logger.error(f"Error persisting packet batch: {e}")
                packet_batch.clear()
                last_flush_time = now

            # 3. Periodic Traffic Metric Snapshot (every 1s)
            if (now - last_metric_time) >= 1.0:
                elapsed = now - last_metric_time
                bandwidth_kbps = (metric_bytes * 8.0) / (elapsed * 1000.0)
                try:
                    db.insert_metric(
                        {
                            "timestamp": now,
                            "packet_count": metric_packets,
                            "byte_count": metric_bytes,
                            "bandwidth_kbps": round(bandwidth_kbps, 2),
                            "syn_count": metric_syns,
                            "ack_count": metric_acks,
                            }
                    )
                except Exception as e:
                    logger.error(f"Error recording metric: {e}")

                # Reset metric interval accumulators
                metric_packets = 0
                metric_bytes = 0
                metric_syns = 0
                metric_acks = 0
                last_metric_time = now

        # Flush any remaining packets on shutdown
        if packet_batch:
            try:
                db.bulk_insert_packets(packet_batch)
            except Exception as e:
                logger.error(f"Error during final packet flush: {e}")
            packet_batch.clear()

        logger.info("Pipeline worker shut down cleanly.")

    # =========================================================================
    # Lifecycle Management
    # =========================================================================

    def start(
        self,
        interface: Optional[str] = None,
        bpf_filter: Optional[str] = None,
    ) -> bool:
        """Starts both the Scapy sniffer and the pipeline worker threads."""
        if self.is_active:
            logger.warning("Pipeline is already running.")
            return True

        if not SCAPY_AVAILABLE:
            logger.error("Scapy is not installed. Sniffing cannot start.")
            return False

        self.stop_event.clear()
        self.active_interface = interface or config.sniffer.interface
        bpf = bpf_filter or config.sniffer.bpf_filter

        self.worker_thread = threading.Thread(
            target=self._pipeline_worker,
            name="AetherScope-PipelineWorker",
            daemon=True,
        )
        self.worker_thread.start()

        self.sniffer_thread = threading.Thread(
            target=self._sniff_worker,
            args=(self.active_interface, bpf),
            name="AetherScope-Sniffer",
            daemon=True,
        )
        self.sniffer_thread.start()

        self.is_active = True
        logger.info("AetherScope packet capture and analysis pipeline ACTIVE.")
        return True

    def stop(self) -> None:
        """Gracefully halts capture and pipeline workers."""
        if not self.is_active:
            return

        logger.info("Initiating graceful shutdown of AetherScope pipeline...")
        self.stop_event.set()

        if self.sniffer_thread and self.sniffer_thread.is_alive():
            self.sniffer_thread.join(timeout=2.0)

        if self.worker_thread and self.worker_thread.is_alive():
            self.worker_thread.join(timeout=3.0)

        self.is_active = False
        logger.info("AetherScope pipeline successfully stopped.")

    @staticmethod
    def get_available_interfaces() -> List[str]:
        """Discovers list of network interfaces available on the system."""
        if not SCAPY_AVAILABLE:
            return []
        try:
            return list(get_if_list())
        except Exception as e:
            logger.warning(f"Unable to retrieve interfaces: {e}")
            return []


# Global singleton pipeline instance
pipeline = PacketPipeline()
