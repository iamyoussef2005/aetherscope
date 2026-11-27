"""
AetherScope: Dynamic Statistical Anomaly & Layer 7 DPI Detection Engine
=======================================================================
Enterprise-grade, multi-layered threat detection combining:
1. Online Statistical Profiling (Welford's Algorithm + Adaptive EWMA Variance)
2. Unsupervised Dynamic Baselining & Calibration with Outlier/Poisoning Rejection
3. Dynamic Z-Score Deviation Scoring (Statistical Confidence Intervals)
4. Deep Packet Inspection (DPI):
   - Shannon Entropy Analysis for DNS Tunneling & C2 Data Exfiltration
   - Web Application Exploits (SQLi, XSS, Path Traversal, RCE, Log4Shell)
   - Cleartext Credential & API Token Exfiltration Leakage
5. Hybrid Safety Boundaries & Deduplication Cooldown Cache
6. Callback-based Outbound Alert Dispatching
"""

import collections
import ipaddress
import logging
import math
import re
import threading
import time
import urllib.parse
from collections import defaultdict, deque
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Deque, Dict, List, Optional, Set, Tuple

from aetherscope.config import AnomalyThresholds, BaselineConfig, DPIConfig, config

logger = logging.getLogger("AetherScope.Detector")


class OnlineWelfordEstimator:
    """
    Numerically stable online calculation of Mean, Variance, and Standard
    Deviation using Welford's algorithm coupled with EWMA for non-stationary
    time-series tracking in O(1) time and memory.
    """

    def __init__(self, ewma_alpha: float = 0.05) -> None:
        self.count: int = 0
        self.mean: float = 0.0
        self.M2: float = 0.0
        self.ewma_mean: float = 0.0
        self.ewma_var: float = 0.0
        self.alpha: float = ewma_alpha

    def update(self, value: float) -> None:
        """Incrementally ingests a new observation value."""
        self.count += 1
        delta = value - self.mean
        self.mean += delta / self.count
        delta2 = value - self.mean
        self.M2 += delta * delta2

        # Adaptive EWMA online tracking
        if self.count == 1:
            self.ewma_mean = value
            self.ewma_var = 1.0
        else:
            diff = value - self.ewma_mean
            self.ewma_mean += self.alpha * diff
            self.ewma_var = (1.0 - self.alpha) * (
                self.ewma_var + self.alpha * (diff**2)
            )

    @property
    def variance(self) -> float:
        """Sample variance."""
        return self.M2 / (self.count - 1) if self.count > 1 else 0.0

    @property
    def std_dev(self) -> float:
        """Sample standard deviation with epsilon protection."""
        return math.sqrt(max(self.variance, 1e-6))

    @property
    def adaptive_mean(self) -> float:
        """Returns EWMA mean once stabilized, or standard mean during warmup."""
        return self.ewma_mean if self.count >= 10 else self.mean

    @property
    def adaptive_std_dev(self) -> float:
        """Returns adaptive standard deviation."""
        return (
            math.sqrt(max(self.ewma_var, 1e-6))
            if self.count >= 10
            else self.std_dev
        )

    def z_score(self, value: float) -> float:
        """Computes standard score (Z-Score) indicating distance from mean in sigmas."""
        std = self.adaptive_std_dev
        return (value - self.adaptive_mean) / max(std, 0.05)


def calculate_shannon_entropy(text: str) -> float:
    """Calculates Shannon Entropy in bits per character: H(X) = -sum(P(x) * log2(P(x)))."""
    if not text:
        return 0.0
    length = len(text)
    freqs = collections.Counter(text)
    entropy = 0.0
    for count in freqs.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def extract_dns_subdomain(domain: str) -> str:
    """
    Extracts the subdomain prefix from a DNS query domain, excluding the apex domain
    (e.g., 'a8f3.tunnel.exfil-c2.net' -> 'a8f3.tunnel', 'google.com' -> 'google').
    """
    clean_domain = domain.lower().strip().rstrip(".")
    if not clean_domain:
        return ""
    labels = [lbl for lbl in clean_domain.split(".") if lbl]
    if not labels:
        return ""
    return ".".join(labels[:-2]) if len(labels) > 2 else labels[0]


@dataclass
class AnomalyAlert:
    """Represents a generated security incident or anomaly alert."""

    alert_type: str
    severity: str
    source_ip: str
    target_ip: Optional[str]
    target_port: Optional[int]
    description: str
    timestamp: float = field(default_factory=time.time)
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """Converts alert object to database-compatible dictionary."""
        return asdict(self)


class AnomalyDetector:
    """
    Adaptive Anomaly & Layer 7 Deep Packet Inspection Engine.
    Combines online statistical baselining with Shannon entropy analysis,
    payload exploit signature matching, and baseline poisoning protection.
    """

    def __init__(
        self,
        thresholds: Optional[AnomalyThresholds] = None,
        baseline_cfg: Optional[BaselineConfig] = None,
        dpi_cfg: Optional[DPIConfig] = None,
        on_alert: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> None:
        self.cfg: AnomalyThresholds = thresholds or config.thresholds
        self.base_cfg: BaselineConfig = baseline_cfg or config.baseline
        self.dpi_cfg: DPIConfig = dpi_cfg or config.dpi
        self.on_alert: Optional[Callable[[Dict[str, Any]], None]] = on_alert
        self.lock = threading.Lock()

        # Anchored to the first processed packet timestamp for live + PCAP replay accuracy
        self.init_timestamp: Optional[float] = None
        self.last_cleanup_time: Optional[float] = None
        self.last_periodic_eval_time: Optional[float] = None

        # Statistical Profilers (Online Welford Estimators)
        self.pkt_rate_profiler = OnlineWelfordEstimator(
            ewma_alpha=self.base_cfg.ewma_decay_alpha
        )
        self.byte_rate_profiler = OnlineWelfordEstimator(
            ewma_alpha=self.base_cfg.ewma_decay_alpha
        )
        self.syn_rate_profiler = OnlineWelfordEstimator(
            ewma_alpha=self.base_cfg.ewma_decay_alpha
        )
        self.port_diversity_profiler = OnlineWelfordEstimator(
            ewma_alpha=self.base_cfg.ewma_decay_alpha
        )

        # Sliding window state: IP -> deque of timestamps
        self.ip_syn_events: Dict[str, Deque[float]] = defaultdict(deque)
        self.ip_ack_events: Dict[str, Deque[float]] = defaultdict(deque)
        self.ip_icmp_events: Dict[str, Deque[float]] = defaultdict(deque)

        # Port scanning state: IP -> deque of (timestamp, dst_ip, dst_port)
        self.ip_port_probes: Dict[str, Deque[Tuple[float, str, int]]] = defaultdict(deque)

        # ARP cache for spoofing detection: IP -> (mac_address, last_seen_timestamp)
        self.arp_table: Dict[str, Tuple[str, float]] = {}

        # Bounded LRU TCP stream reassembly buffer:
        # (src_ip, src_port, dst_ip, dst_port) -> (last_seen_timestamp, buffered_text)
        self.tcp_streams: collections.OrderedDict[
            Tuple[str, int, str, int], Tuple[float, str]
        ] = collections.OrderedDict()

        # Volume spike tracking: sliding window of (timestamp, packet_len)
        self.volume_window: Deque[Tuple[float, int]] = deque()

        # Alert deduplication cache: (alert_type, source_ip) -> last_fired_timestamp
        self.alert_cooldown_map: Dict[Tuple[str, str], float] = {}

        # Compiled DPI Exploit Regexes for high-throughput matching
        self._init_dpi_signatures()

    def _init_dpi_signatures(self) -> None:
        """Compiles regex patterns for known application exploits and data leaks."""
        self.exploit_patterns = {
            "SQL_INJECTION": re.compile(
                r"(?i)(\bUNION\b.{1,30}\bSELECT\b|'\s*OR\s*['\"]?[\w\d]+['\"]?\s*=\s*['\"]?[\w\d]+|--\s*$|WAITFOR\s+DELAY|SLEEP\(\d+\)|INFORMATION_SCHEMA|BENCHMARK\(\d+)",
            ),
            "CROSS_SITE_SCRIPTING": re.compile(
                r"(?i)(<script[\s>]|javascript:|onerror\s*=|onload\s*=|alert\(document\.|document\.cookie)",
            ),
            "PATH_TRAVERSAL": re.compile(
                r"(\.\./\.\./|\.\.\\\.\.\\|/etc/passwd|/etc/shadow|C:\\Windows\\system32|win\.ini)",
            ),
            "COMMAND_INJECTION": re.compile(
                r"(?i)(;\s*(whoami|cat\s+/etc/|uname\s+-a|powershell\s+-nop|/bin/sh|/bin/bash)\b|\|\s*(whoami|cat\s+/etc/))",
            ),
            "LOG4SHELL_JNDI": re.compile(
                r"(?i)(\$\{jndi:(ldap|rmi|dns|nis|iiop):)",
            ),
        }

        self.cred_patterns = {
            "CLEARTEXT_PASSWORD": re.compile(
                r"(?i)\b(password|passwd|pwd|auth_pass)=([^&\s;]{4,})",
            ),
            "API_TOKEN_LEAK": re.compile(
                r"(?i)\b(api_key|secret_key|access_token|bearer_token)=([^&\s;]{8,})",
            ),
            "BASIC_AUTH_HEADER": re.compile(
                r"(?i)Authorization:\s*Basic\s+([A-Za-z0-9+/=]{8,})",
            ),
            "JWT_BEARER_TOKEN": re.compile(
                r"(?i)Bearer\s+(eyJ[A-Za-z0-9-_]+\.eyJ[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+)",
            ),
        }

    # =========================================================================
    # Calibration & Dynamic Baseline Status
    # =========================================================================

    def is_calibrated(self, now: Optional[float] = None) -> bool:
        """Determines if the engine has completed its initial baseline learning period."""
        if not self.base_cfg.dynamic_mode_enabled:
            return True
        if self.init_timestamp is None:
            return False
        ts = now if now is not None else time.time()
        elapsed = max(0.0, ts - self.init_timestamp)
        samples_ok = (
            self.pkt_rate_profiler.count >= self.base_cfg.min_learning_samples
        )
        time_ok = elapsed >= self.base_cfg.learning_period_seconds
        return samples_ok and time_ok

    def get_baseline_status(self, now: Optional[float] = None) -> Dict[str, Any]:
        """Provides real-time forensic metadata on learned baseline distributions."""
        ts = now if now is not None else time.time()

        with self.lock:
            if self.init_timestamp is None:
                elapsed = 0.0
                progress = 0.0
                calibrated = not self.base_cfg.dynamic_mode_enabled
            else:
                elapsed = max(0.0, ts - self.init_timestamp)
                target_time = max(self.base_cfg.learning_period_seconds, 1.0)
                progress = min(1.0, elapsed / target_time)
                calibrated = self.is_calibrated(ts)

            return {
                "dynamic_mode_enabled": self.base_cfg.dynamic_mode_enabled,
                "dpi_enabled": self.dpi_cfg.dpi_enabled,
                "state": "ACTIVE_DEFENSE" if calibrated else "LEARNING",
                "progress_pct": round(progress * 100, 1),
                "elapsed_seconds": round(elapsed, 1),
                "learning_target_seconds": self.base_cfg.learning_period_seconds,
                "samples_count": self.pkt_rate_profiler.count,
                # Learned Mean & Standard Deviations
                "learned_packet_rate_mean": round(
                    self.pkt_rate_profiler.adaptive_mean, 2
                ),
                "learned_packet_rate_std": round(
                    self.pkt_rate_profiler.adaptive_std_dev, 2
                ),
                "learned_bandwidth_kbps_mean": round(
                    (self.byte_rate_profiler.adaptive_mean * 8.0) / 1000.0, 2
                ),
                "learned_bandwidth_kbps_std": round(
                    (self.byte_rate_profiler.adaptive_std_dev * 8.0) / 1000.0, 2
                ),
                "learned_syn_rate_mean": round(
                    self.syn_rate_profiler.adaptive_mean, 2
                ),
                "learned_syn_rate_std": round(
                    self.syn_rate_profiler.adaptive_std_dev, 2
                ),
                "learned_port_diversity_mean": round(
                    self.port_diversity_profiler.adaptive_mean, 2
                ),
                "learned_port_diversity_std": round(
                    self.port_diversity_profiler.adaptive_std_dev, 2
                ),
                "zscore_warning_threshold": self.base_cfg.zscore_warning_threshold,
                "zscore_critical_threshold": self.base_cfg.zscore_critical_threshold,
            }

    # =========================================================================
    # Packet Ingestion & Real-Time Processing
    # =========================================================================

    def process_packet(self, packet: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Main entrypoint: analyzes Layer 3/4 headers & Layer 7 payloads,
        updates statistical estimators, evaluates multi-layer anomalies,
        and invokes the registered on_alert callback if provided.
        """
        alerts: List[AnomalyAlert] = []
        raw_ts = packet.get("timestamp")
        now = float(raw_ts) if raw_ts is not None else time.time()
        src_ip = packet.get("src_ip")
        dst_ip = packet.get("dst_ip")
        protocol = str(packet.get("protocol", "")).upper()
        src_port = packet.get("src_port")
        dst_port = packet.get("dst_port")
        length = int(packet.get("length", 0) or 0)
        tcp_flags = str(packet.get("tcp_flags", "") or "")
        src_mac = packet.get("src_mac")
        dns_query = packet.get("dns_query")
        payload_text = str(packet.get("payload_text", "") or "")

        if not src_ip:
            return []

        with self.lock:
            if self.init_timestamp is None:
                self.init_timestamp = now
            if self.last_periodic_eval_time is None:
                self.last_periodic_eval_time = now
            if self.last_cleanup_time is None:
                self.last_cleanup_time = now

            # 1. Update Sliding Volume Window
            self.volume_window.append((now, length))

            is_trusted_ip = self._is_ip_allowlisted(str(src_ip))

            # 2. Layer 2/3: ARP Spoofing Detection
            if not is_trusted_ip and protocol == "ARP" and src_mac:
                arp_alert = self._eval_arp_spoofing(
                    str(src_ip), str(src_mac), dst_ip, now
                )
                if arp_alert:
                    alerts.append(arp_alert)

            # 3. Layer 7 DPI: DNS Tunneling & Exfiltration Analysis
            if not is_trusted_ip and self.dpi_cfg.dpi_enabled and dns_query:
                dns_alert = self._eval_dns_tunneling(
                    str(src_ip), dst_ip, str(dns_query), now
                )
                if dns_alert:
                    alerts.append(dns_alert)

            # 4. Layer 7 DPI: Payload Exploits (with Normalization & TCP Stream Reassembly) & Credential Leaks
            if not is_trusted_ip and self.dpi_cfg.dpi_enabled and payload_text:
                stream_buffer: Optional[str] = None
                if (
                    self.dpi_cfg.tcp_stream_reassembly_enabled
                    and protocol == "TCP"
                    and src_port is not None
                    and dst_port is not None
                ):
                    flow_key = (
                        str(src_ip),
                        int(src_port),
                        str(dst_ip or "0.0.0.0"),
                        int(dst_port),
                    )
                    prev_entry = self.tcp_streams.get(flow_key)
                    prev_buf = prev_entry[1] if prev_entry is not None else ""
                    max_bytes = max(256, self.dpi_cfg.tcp_stream_max_bytes)
                    combined = (prev_buf + payload_text)[-max_bytes:]
                    self.tcp_streams[flow_key] = (now, combined)
                    self.tcp_streams.move_to_end(flow_key)
                    max_flows = max(1, self.dpi_cfg.tcp_stream_max_flows)
                    while len(self.tcp_streams) > max_flows:
                        self.tcp_streams.popitem(last=False)
                    if prev_buf:
                        stream_buffer = combined

                # 4a. Web Exploit Signatures
                if self.dpi_cfg.enable_exploit_signatures:
                    exploit_alert = self._eval_payload_exploits(
                        str(src_ip),
                        dst_ip,
                        dst_port,
                        payload_text,
                        now,
                        stream_payload=stream_buffer,
                    )
                    if exploit_alert:
                        alerts.append(exploit_alert)

                # 4b. Cleartext Credential Leakage
                if self.dpi_cfg.enable_credential_leak_detection:
                    cred_alert = self._eval_credential_leaks(
                        str(src_ip), dst_ip, dst_port, payload_text, now
                    )
                    if cred_alert:
                        alerts.append(cred_alert)

            # 5. Layer 4: TCP Protocol State Analysis
            if not is_trusted_ip and protocol == "TCP":
                is_syn = "S" in tcp_flags and "A" not in tcp_flags
                is_ack = "A" in tcp_flags

                if is_syn:
                    self.ip_syn_events[str(src_ip)].append(now)
                    syn_alert = self._eval_syn_flood(str(src_ip), dst_ip, dst_port, now)
                    if syn_alert:
                        alerts.append(syn_alert)

                if is_ack:
                    self.ip_ack_events[str(src_ip)].append(now)

            # 6. Layer 3: ICMP Flood Analysis
            if not is_trusted_ip and protocol == "ICMP":
                self.ip_icmp_events[str(src_ip)].append(now)
                icmp_alert = self._eval_icmp_flood(str(src_ip), dst_ip, now)
                if icmp_alert:
                    alerts.append(icmp_alert)

            # 7. Layer 4: Port Scan Probing (TCP SYN / UDP)
            if (
                not is_trusted_ip
                and dst_port is not None
                and ((protocol == "TCP" and "S" in tcp_flags) or protocol == "UDP")
            ):
                self.ip_port_probes[str(src_ip)].append(
                    (now, dst_ip or "0.0.0.0", int(dst_port))
                )
                scan_alert = self._eval_port_scan(str(src_ip), now)
                if scan_alert:
                    alerts.append(scan_alert)

            # 8. Periodic Baseline Sampling & Volume Evaluation (every 1.5s)
            if now - self.last_periodic_eval_time >= 1.5:
                self._update_online_baselines(now)
                volume_alert = self._eval_volume_spike(now)
                if volume_alert:
                    alerts.append(volume_alert)
                self.last_periodic_eval_time = now

            # 9. Sliding Window Cleanup
            if now - self.last_cleanup_time >= self.cfg.cleanup_interval_seconds:
                self._prune_stale_data(now)
                self.last_cleanup_time = now

        alert_dicts = [a.to_dict() for a in alerts]
        if self.on_alert is not None:
            for a_dict in alert_dicts:
                try:
                    self.on_alert(a_dict)
                except Exception as exc:
                    logger.warning(f"Alert callback error: {exc}")

        return alert_dicts

    def _is_ip_allowlisted(self, ip: str) -> bool:
        """Checks whether a source IP matches the configured allowlist (exact or CIDR)."""
        allowlist = self.cfg.allowlist_ips
        if not allowlist:
            return False
        if ip in allowlist:
            return True
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        for entry in allowlist:
            cleaned = entry.strip()
            if not cleaned:
                continue
            if "/" in cleaned:
                try:
                    if addr in ipaddress.ip_network(cleaned, strict=False):
                        return True
                except ValueError:
                    continue
        return False

    def _is_domain_allowlisted(self, clean_domain: str) -> bool:
        """Checks whether a normalized DNS domain matches the configured domain allowlist."""
        for entry in self.dpi_cfg.allowlist_domains:
            dom = entry.lower().strip().rstrip(".")
            if dom and (clean_domain == dom or clean_domain.endswith(f".{dom}")):
                return True
        return False

    @staticmethod
    def _normalize_payload(payload: str) -> str:
        """
        Applies bounded URL decoding (up to 2 passes) to counter percent-encoding
        evasion (e.g., %27%20UNION%20SELECT or double-encoded XSS) with a fast-path check.
        """
        if "%" not in payload and "+" not in payload:
            return payload
        normalized = payload
        for _ in range(2):
            decoded = urllib.parse.unquote_plus(normalized)
            if decoded == normalized:
                break
            normalized = decoded
        return normalized

    # =========================================================================
    # DPI Engine: DNS Tunneling & Exfiltration Detection
    # =========================================================================

    def _eval_dns_tunneling(
        self, src_ip: str, dst_ip: Optional[str], dns_query: str, now: float
    ) -> Optional[AnomalyAlert]:
        """
        Detects DNS Tunneling and C2 Data Exfiltration using:
        - Shannon Entropy of FQDN subdomains (high randomness/base64/base32 encoding)
        - FQDN length anomaly combined with entropy or suspicious label characteristics
        """
        clean_domain = dns_query.lower().strip().rstrip(".")
        if not clean_domain or self._is_domain_allowlisted(clean_domain):
            return None
        labels = [lbl for lbl in clean_domain.split(".") if lbl]
        if not labels:
            return None

        subdomain_part = extract_dns_subdomain(clean_domain)
        entropy = calculate_shannon_entropy(subdomain_part)
        max_label_len = max((len(lbl) for lbl in labels), default=0)
        total_len = len(clean_domain)
        sub_labels = labels[:-2] if len(labels) > 2 else labels[:1]

        is_high_entropy = entropy >= self.dpi_cfg.dns_entropy_threshold
        is_long_query = total_len >= self.dpi_cfg.dns_query_len_threshold
        is_long_label = max_label_len >= self.dpi_cfg.dns_single_label_threshold
        has_unhyphenated_long_label = any(
            len(lbl) >= self.dpi_cfg.dns_single_label_threshold and "-" not in lbl
            for lbl in sub_labels
        )

        # Require entropy or suspicious label structure even on >=64 char queries so
        # legitimate low-entropy CDN/AWS hostnames are not falsely flagged by length alone.
        is_tunneling = (is_high_entropy and (is_long_query or is_long_label)) or (
            total_len >= 64
            and (
                (has_unhyphenated_long_label and entropy >= 3.0)
                or (is_long_label and entropy >= 3.35)
                or (len(sub_labels) >= 5 and entropy >= 3.45)
            )
        )

        if is_tunneling:
            dedup_key = ("DNS_TUNNELING", src_ip)
            if self._is_cooling_down(dedup_key, now):
                return None

            self.alert_cooldown_map[dedup_key] = now
            severity = (
                "CRITICAL"
                if entropy >= 4.0 or (is_high_entropy and total_len > 70)
                else "WARNING"
            )

            desc = (
                f"DNS Tunneling / Data Exfiltration detected from {src_ip}: "
                f"Query '{clean_domain[:40]}...' (Entropy: {entropy:.2f} bits, Length: {total_len} chars)"
            )

            logger.warning(f"[DPI ALERT] {desc}")
            return AnomalyAlert(
                alert_type="DNS_TUNNELING_EXFILTRATION",
                severity=severity,
                source_ip=src_ip,
                target_ip=dst_ip,
                target_port=53,
                description=desc,
                timestamp=now,
                details={
                    "detection_mode": "DPI_ENTROPY_ANALYSIS",
                    "dns_query": clean_domain,
                    "subdomain": subdomain_part,
                    "shannon_entropy": round(entropy, 2),
                    "entropy_threshold": self.dpi_cfg.dns_entropy_threshold,
                    "query_length": total_len,
                    "max_label_length": max_label_len,
                },
            )
        return None

    # =========================================================================
    # DPI Engine: Web Application Exploits & Signature Matching
    # =========================================================================

    def _eval_payload_exploits(
        self,
        src_ip: str,
        dst_ip: Optional[str],
        dst_port: Optional[int],
        payload: str,
        now: float,
        stream_payload: Optional[str] = None,
    ) -> Optional[AnomalyAlert]:
        """
        Inspects application payloads (raw, URL-decoded normalized, and optionally
        reassembled TCP stream buffers) for known attack signatures.
        """
        candidates: List[Tuple[str, str]] = [("RAW", payload)]
        normalized = self._normalize_payload(payload)
        if normalized != payload:
            candidates.append(("URL_NORMALIZED", normalized))
        if stream_payload is not None and stream_payload != payload:
            candidates.append(("TCP_STREAM_REASSEMBLED", stream_payload))
            norm_stream = self._normalize_payload(stream_payload)
            if norm_stream != stream_payload:
                candidates.append(("TCP_STREAM_NORMALIZED", norm_stream))

        for inspection_source, text in candidates:
            for attack_name, pattern in self.exploit_patterns.items():
                match = pattern.search(text)
                if match:
                    dedup_key = (f"EXPLOIT_{attack_name}", src_ip)
                    if self._is_cooling_down(dedup_key, now):
                        return None

                    self.alert_cooldown_map[dedup_key] = now
                    matched_snippet = match.group(0)[:60]
                    severity = (
                        "CRITICAL"
                        if attack_name in ("LOG4SHELL_JNDI", "COMMAND_INJECTION")
                        else "WARNING"
                    )

                    desc = (
                        f"Layer 7 Web Exploit attempt detected ({attack_name}) from {src_ip}: "
                        f"Signature match: '{matched_snippet}'"
                    )
                    if inspection_source != "RAW":
                        desc += f" [{inspection_source}]"
                    if dst_ip and dst_port:
                        desc += f" targeting {dst_ip}:{dst_port}"

                    logger.warning(f"[DPI ALERT] {desc}")
                    return AnomalyAlert(
                        alert_type=f"WEB_EXPLOIT_{attack_name}",
                        severity=severity,
                        source_ip=src_ip,
                        target_ip=dst_ip,
                        target_port=dst_port,
                        description=desc,
                        timestamp=now,
                        details={
                            "detection_mode": "DPI_SIGNATURE_MATCH",
                            "inspection_source": inspection_source,
                            "exploit_type": attack_name,
                            "matched_signature": matched_snippet,
                            "payload_sample": text[:120],
                        },
                    )
        return None

    # =========================================================================
    # DPI Engine: Cleartext Credential & Token Leak Detection
    # =========================================================================

    def _eval_credential_leaks(
        self,
        src_ip: str,
        dst_ip: Optional[str],
        dst_port: Optional[int],
        payload: str,
        now: float,
    ) -> Optional[AnomalyAlert]:
        """Detects exposed unencrypted passwords, API keys, or JWT tokens in transit."""
        for leak_type, pattern in self.cred_patterns.items():
            match = pattern.search(payload)
            if match:
                dedup_key = (f"LEAK_{leak_type}", src_ip)
                if self._is_cooling_down(dedup_key, now):
                    return None

                self.alert_cooldown_map[dedup_key] = now
                raw_val = (
                    match.group(2)
                    if match.lastindex and match.lastindex >= 2
                    else match.group(1)
                )
                redacted = (
                    raw_val[:2] + ("*" * (len(raw_val) - 4)) + raw_val[-2:]
                    if len(raw_val) > 4
                    else "***"
                )

                desc = (
                    f"Plaintext Credential / Secret Leak detected in transit ({leak_type}) from {src_ip}: "
                    f"Exposed field token: '{redacted}'"
                )

                logger.warning(f"[DPI ALERT] {desc}")
                return AnomalyAlert(
                    alert_type=f"DATA_LEAK_{leak_type}",
                    severity="WARNING",
                    source_ip=src_ip,
                    target_ip=dst_ip,
                    target_port=dst_port,
                    description=desc,
                    timestamp=now,
                    details={
                        "detection_mode": "DPI_DATA_LEAK_INSPECTION",
                        "leak_category": leak_type,
                        "redacted_token": redacted,
                        "field_identifier": (
                            match.group(1)
                            if match.lastindex and match.lastindex >= 2
                            else leak_type
                        ),
                    },
                )
        return None

    # =========================================================================
    # Online Baseline Training with Poisoning Defense
    # =========================================================================

    def _update_online_baselines(self, now: float) -> None:
        """
        Periodically samples network parameters to update online statistical estimators.
        Applies outlier rejection to protect against baseline poisoning during calibration.
        """
        window_start = now - self.cfg.sliding_window_seconds
        recent_pkts = [
            length for ts, length in self.volume_window if ts >= window_start
        ]
        duration = max(self.cfg.sliding_window_seconds, 1.0)

        pkt_rate = len(recent_pkts) / duration
        byte_rate = sum(recent_pkts) / duration

        # Baseline Poisoning Defense: reject outlier surge samples during training
        current_mean = self.pkt_rate_profiler.adaptive_mean

        if (
            self.base_cfg.reject_poisoned_samples
            and current_mean > 0
            and pkt_rate > (current_mean * 4.0)
            and len(recent_pkts) >= self.cfg.volume_spike_min_packets
        ):
            logger.debug(
                f"Outlier burst ({pkt_rate:.1f} pkts/s) rejected from baseline update."
            )
        else:
            self.pkt_rate_profiler.update(pkt_rate)
            self.byte_rate_profiler.update(byte_rate)

        # Sample normal port diversity
        for probes in list(self.ip_port_probes.values()):
            distinct_cnt = len(
                {port for ts, _, port in probes if ts >= window_start}
            )
            if 0 < distinct_cnt < self.cfg.port_scan_distinct_ports_threshold:
                self.port_diversity_profiler.update(float(distinct_cnt))

        # Sample normal SYN rates
        for syn_q in list(self.ip_syn_events.values()):
            syn_cnt = sum(1 for ts in syn_q if ts >= window_start)
            syn_rate = syn_cnt / duration
            if syn_cnt < self.cfg.syn_flood_min_syn_count:
                self.syn_rate_profiler.update(syn_rate)

    # =========================================================================
    # Detection Rules (Layer 2/3/4 Protocol & Statistical Anomaly Scoring)
    # =========================================================================

    def _eval_arp_spoofing(
        self,
        src_ip: str,
        src_mac: str,
        dst_ip: Optional[str],
        now: float,
    ) -> Optional[AnomalyAlert]:
        """Detects conflicting MAC-to-IP bindings indicative of ARP spoofing/poisoning."""
        normalized_mac = src_mac.strip().lower()
        if not normalized_mac:
            return None

        existing = self.arp_table.get(src_ip)
        self.arp_table[src_ip] = (normalized_mac, now)

        if existing is None:
            return None

        prev_mac, prev_ts = existing
        if prev_mac == normalized_mac:
            return None

        if (now - prev_ts) > self.cfg.arp_spoof_window_seconds:
            return None

        dedup_key = ("ARP_SPOOFING", src_ip)
        if self._is_cooling_down(dedup_key, now):
            return None

        self.alert_cooldown_map[dedup_key] = now
        desc = (
            f"ARP Spoofing / MAC conflict detected for IP {src_ip}: "
            f"MAC changed from {prev_mac} to {normalized_mac}"
        )
        logger.warning(f"[ALERT] {desc}")
        return AnomalyAlert(
            alert_type="ARP_SPOOFING",
            severity="CRITICAL",
            source_ip=src_ip,
            target_ip=dst_ip,
            target_port=None,
            description=desc,
            timestamp=now,
            details={
                "detection_mode": "L2_ARP_CONFLICT",
                "previous_mac": prev_mac,
                "new_mac": normalized_mac,
                "window_seconds": self.cfg.arp_spoof_window_seconds,
            },
        )

    def _eval_icmp_flood(
        self,
        src_ip: str,
        dst_ip: Optional[str],
        now: float,
    ) -> Optional[AnomalyAlert]:
        """Detects high-rate ICMP Echo/Ping floods within the sliding window."""
        window_start = now - self.cfg.sliding_window_seconds
        icmp_queue = self.ip_icmp_events[src_ip]
        icmp_count = sum(1 for ts in icmp_queue if ts >= window_start)
        duration = max(self.cfg.sliding_window_seconds, 1.0)
        icmp_rate = icmp_count / duration

        is_anomaly = (
            icmp_count >= self.cfg.icmp_flood_min_count
            and icmp_rate >= self.cfg.icmp_rate_per_sec_threshold
        )
        if not is_anomaly:
            return None

        dedup_key = ("ICMP_FLOOD", src_ip)
        if self._is_cooling_down(dedup_key, now):
            return None

        self.alert_cooldown_map[dedup_key] = now
        severity = (
            "CRITICAL" if icmp_count >= (self.cfg.icmp_flood_min_count * 2) else "WARNING"
        )
        desc = (
            f"ICMP Flood detected from {src_ip}: {icmp_count} ICMP packets "
            f"({icmp_rate:.1f} pkts/s in {self.cfg.sliding_window_seconds}s)"
        )
        if dst_ip:
            desc += f" targeting {dst_ip}"
        logger.warning(f"[ALERT] {desc}")
        return AnomalyAlert(
            alert_type="ICMP_FLOOD",
            severity=severity,
            source_ip=src_ip,
            target_ip=dst_ip,
            target_port=None,
            description=desc,
            timestamp=now,
            details={
                "detection_mode": "STATIC_THRESHOLD",
                "icmp_count": icmp_count,
                "icmp_rate_per_sec": round(icmp_rate, 2),
                "window_seconds": self.cfg.sliding_window_seconds,
            },
        )

    def _eval_syn_flood(
        self,
        src_ip: str,
        dst_ip: Optional[str],
        dst_port: Optional[int],
        now: float,
    ) -> Optional[AnomalyAlert]:
        """
        Evaluates TCP SYN Flood using dynamic Z-Score confidence deviation
        and fallback safety floors during the calibration warmup window.
        """
        window_start = now - self.cfg.sliding_window_seconds
        syn_queue = self.ip_syn_events[src_ip]
        ack_queue = self.ip_ack_events[src_ip]

        syn_count = sum(1 for ts in syn_queue if ts >= window_start)
        ack_count = sum(1 for ts in ack_queue if ts >= window_start)

        duration = max(self.cfg.sliding_window_seconds, 1.0)
        syn_rate = syn_count / duration
        syn_ack_ratio = syn_count / max(ack_count, 1)

        calibrated = self.is_calibrated(now)
        z_syn = self.syn_rate_profiler.z_score(syn_rate)

        is_dynamic = self.base_cfg.dynamic_mode_enabled and calibrated
        if is_dynamic:
            is_anomaly = (
                z_syn >= self.base_cfg.zscore_warning_threshold
                and syn_count >= 15
                and syn_ack_ratio >= self.cfg.syn_ack_ratio_threshold
            )
        else:
            # During warmup or static mode: enforce static safety floors
            is_anomaly = (
                syn_count >= self.cfg.syn_flood_min_syn_count
                and (
                    syn_ack_ratio >= self.cfg.syn_ack_ratio_threshold
                    or syn_rate >= self.cfg.syn_rate_per_sec_threshold
                )
            )

        if is_anomaly:
            dedup_key = ("TCP_SYN_FLOOD", src_ip)
            if self._is_cooling_down(dedup_key, now):
                return None

            self.alert_cooldown_map[dedup_key] = now
            severity = (
                "CRITICAL"
                if (z_syn >= self.base_cfg.zscore_critical_threshold or syn_count > 50)
                else "WARNING"
            )

            detection_mode = "DYNAMIC_STATISTICAL" if is_dynamic else "STATIC_THRESHOLD"
            desc = (
                f"TCP SYN Flood detected from {src_ip}: {syn_count} SYNs vs {ack_count} ACKs "
                f"(Ratio: {syn_ack_ratio:.1f}, Rate: {syn_rate:.1f} pkts/s"
            )
            if is_dynamic:
                desc += f", Deviation: +{z_syn:.1f}σ above learned baseline"
            desc += ")"

            if dst_ip and dst_port:
                desc += f" targeting {dst_ip}:{dst_port}"

            logger.warning(f"[ALERT] {desc}")
            return AnomalyAlert(
                alert_type="TCP_SYN_FLOOD",
                severity=severity,
                source_ip=src_ip,
                target_ip=dst_ip,
                target_port=dst_port,
                description=desc,
                timestamp=now,
                details={
                    "detection_mode": detection_mode,
                    "syn_count": syn_count,
                    "ack_count": ack_count,
                    "syn_ack_ratio": round(syn_ack_ratio, 2),
                    "syn_rate_per_sec": round(syn_rate, 2),
                    "z_score_deviation": round(z_syn, 2),
                    "learned_mean_syn_rate": round(
                        self.syn_rate_profiler.adaptive_mean, 2
                    ),
                    "window_seconds": self.cfg.sliding_window_seconds,
                },
            )
        return None

    def _eval_port_scan(
        self, src_ip: str, now: float
    ) -> Optional[AnomalyAlert]:
        """Evaluates Port Scanning using dynamic port diversity deviation (Z-Score)."""
        window_start = now - self.cfg.port_scan_window_seconds
        probes_queue = self.ip_port_probes[src_ip]

        recent_ports: Set[int] = set()
        targeted_hosts: Set[str] = set()

        for ts, target_host, port in probes_queue:
            if ts >= window_start:
                recent_ports.add(port)
                targeted_hosts.add(target_host)

        distinct_count = len(recent_ports)
        calibrated = self.is_calibrated(now)
        z_ports = self.port_diversity_profiler.z_score(float(distinct_count))

        is_dynamic = self.base_cfg.dynamic_mode_enabled and calibrated
        if is_dynamic:
            is_anomaly = (
                z_ports >= self.base_cfg.zscore_warning_threshold
                and distinct_count >= 6
            )
        else:
            is_anomaly = (
                distinct_count >= self.cfg.port_scan_distinct_ports_threshold
            )

        if is_anomaly:
            dedup_key = ("PORT_SCAN", src_ip)
            if self._is_cooling_down(dedup_key, now):
                return None

            self.alert_cooldown_map[dedup_key] = now
            severity = (
                "CRITICAL"
                if (
                    z_ports >= self.base_cfg.zscore_critical_threshold
                    or distinct_count >= 20
                )
                else "WARNING"
            )
            primary_target = (
                next(iter(targeted_hosts)) if targeted_hosts else "Multiple"
            )

            sample_ports = sorted(list(recent_ports))[:10]
            ports_summary = ", ".join(map(str, sample_ports))
            if distinct_count > 10:
                ports_summary += f", ... (+{distinct_count - 10} more)"

            detection_mode = "DYNAMIC_STATISTICAL" if is_dynamic else "STATIC_THRESHOLD"
            desc = (
                f"Port Scanning activity detected from {src_ip}: "
                f"probed {distinct_count} distinct ports in {self.cfg.port_scan_window_seconds}s "
                f"(Sample: {ports_summary}"
            )
            if is_dynamic:
                desc += f", Deviation: +{z_ports:.1f}σ above baseline"
            desc += ")"

            logger.warning(f"[ALERT] {desc}")
            return AnomalyAlert(
                alert_type="PORT_SCAN",
                severity=severity,
                source_ip=src_ip,
                target_ip=primary_target,
                target_port=sample_ports[0] if sample_ports else None,
                description=desc,
                timestamp=now,
                details={
                    "detection_mode": detection_mode,
                    "distinct_ports_count": distinct_count,
                    "z_score_deviation": round(z_ports, 2),
                    "learned_mean_port_diversity": round(
                        self.port_diversity_profiler.adaptive_mean, 2
                    ),
                    "probed_ports_sample": sample_ports,
                    "target_hosts": list(targeted_hosts)[:5],
                    "window_seconds": self.cfg.port_scan_window_seconds,
                },
            )
        return None

    def _eval_volume_spike(self, now: float) -> Optional[AnomalyAlert]:
        """Evaluates Volume Surges using adaptive statistical Z-Score and EWMA."""
        window_start = now - self.cfg.sliding_window_seconds
        recent_packets = [
            length for ts, length in self.volume_window if ts >= window_start
        ]
        current_packet_count = len(recent_packets)
        current_byte_count = sum(recent_packets)

        if current_packet_count < self.cfg.volume_spike_min_packets:
            return None

        duration = max(self.cfg.sliding_window_seconds, 1.0)
        current_pkt_rate = current_packet_count / duration
        current_byte_rate = current_byte_count / duration
        current_bw_kbps = (current_byte_rate * 8.0) / 1000.0

        calibrated = self.is_calibrated(now)
        z_pkt = self.pkt_rate_profiler.z_score(current_pkt_rate)
        z_byte = self.byte_rate_profiler.z_score(current_byte_rate)
        max_z = max(z_pkt, z_byte)

        base_pkt = max(self.pkt_rate_profiler.adaptive_mean, 1.0)
        pkt_spike_ratio = current_pkt_rate / base_pkt

        is_dynamic = self.base_cfg.dynamic_mode_enabled and calibrated
        if is_dynamic:
            spike_detected = max_z >= self.base_cfg.zscore_warning_threshold
        else:
            spike_detected = pkt_spike_ratio >= self.cfg.volume_spike_multiplier

        if spike_detected:
            dedup_key = ("BANDWIDTH_SPIKE", "GLOBAL")
            if self._is_cooling_down(dedup_key, now):
                return None

            self.alert_cooldown_map[dedup_key] = now
            severity = (
                "CRITICAL"
                if (max_z >= self.base_cfg.zscore_critical_threshold or pkt_spike_ratio >= 5.0)
                else "WARNING"
            )

            detection_mode = "DYNAMIC_STATISTICAL" if is_dynamic else "STATIC_MULTIPLIER"
            desc = (
                f"Bandwidth/Volume Spike detected! Traffic rate is {pkt_spike_ratio:.1f}x "
                f"above baseline: {current_pkt_rate:.1f} pkts/s ({current_bw_kbps:.1f} Kbps). "
                f"Learned baseline: {base_pkt:.1f} pkts/s"
            )
            if is_dynamic:
                desc += f" (Deviation: +{max_z:.1f}σ)"

            logger.warning(f"[ALERT] {desc}")
            return AnomalyAlert(
                alert_type="BANDWIDTH_SPIKE",
                severity=severity,
                source_ip="NETWORK_WIDE",
                target_ip="BROADCAST",
                target_port=None,
                description=desc,
                timestamp=now,
                details={
                    "detection_mode": detection_mode,
                    "current_packet_rate": round(current_pkt_rate, 2),
                    "baseline_packet_rate": round(base_pkt, 2),
                    "current_bandwidth_kbps": round(current_bw_kbps, 2),
                    "packet_spike_ratio": round(pkt_spike_ratio, 2),
                    "z_score_deviation": round(max_z, 2),
                },
            )
        return None

    # =========================================================================
    # Window Maintenance & Memory Safety
    # =========================================================================

    def _is_cooling_down(self, key: Tuple[str, str], now: float) -> bool:
        """Determines if a duplicate alert is suppressed under active cooldown."""
        last_time = self.alert_cooldown_map.get(key)
        if last_time is None:
            return False
        return (now - last_time) < self.cfg.alert_cooldown_seconds

    def _prune_stale_data(self, now: float) -> None:
        """Prunes expired events from sliding windows to prevent memory leaks."""
        max_window = (
            max(
                self.cfg.sliding_window_seconds,
                self.cfg.port_scan_window_seconds,
            )
            * 2
        )
        cutoff = now - max_window

        # Prune Volume Window
        while self.volume_window and self.volume_window[0][0] < cutoff:
            self.volume_window.popleft()

        # Prune SYN Events
        stale_syn_ips = []
        for ip, q in self.ip_syn_events.items():
            while q and q[0] < cutoff:
                q.popleft()
            if not q:
                stale_syn_ips.append(ip)
        for ip in stale_syn_ips:
            del self.ip_syn_events[ip]

        # Prune ACK Events
        stale_ack_ips = []
        for ip, q in self.ip_ack_events.items():
            while q and q[0] < cutoff:
                q.popleft()
            if not q:
                stale_ack_ips.append(ip)
        for ip in stale_ack_ips:
            del self.ip_ack_events[ip]

        # Prune Port Probes
        stale_probe_ips = []
        for ip, probe_q in self.ip_port_probes.items():
            while probe_q and probe_q[0][0] < cutoff:
                probe_q.popleft()
            if not probe_q:
                stale_probe_ips.append(ip)
        for ip in stale_probe_ips:
            del self.ip_port_probes[ip]

        # Prune ICMP Events
        stale_icmp_ips = []
        for ip, icmp_q in self.ip_icmp_events.items():
            while icmp_q and icmp_q[0] < cutoff:
                icmp_q.popleft()
            if not icmp_q:
                stale_icmp_ips.append(ip)
        for ip in stale_icmp_ips:
            del self.ip_icmp_events[ip]

        # Prune Stale TCP Stream Buffers
        stale_streams = [
            flow_key
            for flow_key, (ts, _) in self.tcp_streams.items()
            if ts < cutoff
        ]
        for flow_key in stale_streams:
            del self.tcp_streams[flow_key]

        # Prune Stale ARP Bindings
        arp_cutoff = now - self.cfg.arp_spoof_window_seconds
        stale_arp_ips = [
            ip for ip, (_, ts) in self.arp_table.items() if ts < arp_cutoff
        ]
        for ip in stale_arp_ips:
            del self.arp_table[ip]

        # Prune Alert Cooldowns
        cooldown_cutoff = now - (self.cfg.alert_cooldown_seconds * 2)
        stale_keys = [
            k for k, ts in self.alert_cooldown_map.items() if ts < cooldown_cutoff
        ]
        for k in stale_keys:
            del self.alert_cooldown_map[k]

    def reset(self) -> None:
        """Resets all internal sliding window states, baseline profilers, and estimators."""
        with self.lock:
            self.init_timestamp = None
            self.last_cleanup_time = None
            self.last_periodic_eval_time = None
            self.pkt_rate_profiler = OnlineWelfordEstimator(
                ewma_alpha=self.base_cfg.ewma_decay_alpha
            )
            self.byte_rate_profiler = OnlineWelfordEstimator(
                ewma_alpha=self.base_cfg.ewma_decay_alpha
            )
            self.syn_rate_profiler = OnlineWelfordEstimator(
                ewma_alpha=self.base_cfg.ewma_decay_alpha
            )
            self.port_diversity_profiler = OnlineWelfordEstimator(
                ewma_alpha=self.base_cfg.ewma_decay_alpha
            )
            self.ip_syn_events.clear()
            self.ip_ack_events.clear()
            self.ip_icmp_events.clear()
            self.ip_port_probes.clear()
            self.arp_table.clear()
            self.tcp_streams.clear()
            self.volume_window.clear()
            self.alert_cooldown_map.clear()
            logger.info("AetherScope anomaly baselines and state tables reset.")
