"""
AetherScope: Database Storage Engine
====================================
High-performance SQLite interface using standard library sqlite3.
Implements Write-Ahead Logging (WAL), batch inserts, Layer 7 DPI metadata storage,
optimized indexing, and aggregate analytical queries for real-time monitoring.
"""

import json
import logging
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Generator, List, Optional, Tuple, Union

from aetherscope.config import config, ensure_runtime_dirs

logger = logging.getLogger("AetherScope.Database")


class DatabaseManager:
    """Manages SQLite schema initialization, connection lifecycle, and queries."""

    def __init__(self, db_path: Optional[Union[str, Path]] = None) -> None:
        self.db_path: Path = Path(db_path) if db_path else config.db.db_path
        ensure_runtime_dirs()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.init_db()

    @contextmanager
    def get_connection(self) -> Generator[sqlite3.Connection, None, None]:
        """Context manager yielding a thread-safe connection with row factory."""
        conn = sqlite3.connect(
            str(self.db_path),
            timeout=30.0,
            check_same_thread=False,
            isolation_level=None,  # Autocommit mode for explicit transaction control
        )
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA synchronous = NORMAL;")
            conn.execute("PRAGMA cache_size = -64000;")  # 64MB cache
            conn.execute("PRAGMA temp_store = MEMORY;")
            yield conn
        finally:
            conn.close()

    def init_db(self) -> None:
        """Initializes WAL mode, database tables, and high-speed analytical indexes."""
        with self.get_connection() as conn:
            if config.db.enable_wal_mode:
                conn.execute("PRAGMA journal_mode = WAL;")

            with conn:
                # 1. Packets Table (with L7 DPI metadata)
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS packets (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp REAL NOT NULL,
                        src_ip TEXT NOT NULL,
                        dst_ip TEXT NOT NULL,
                        protocol TEXT NOT NULL,
                        src_port INTEGER,
                        dst_port INTEGER,
                        length INTEGER NOT NULL,
                        tcp_flags TEXT,
                        dns_query TEXT,
                        payload_snippet TEXT
                    );
                    """
                )

                # 2. Anomalies / Alerts Table
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS anomalies (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp REAL NOT NULL,
                        alert_type TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        source_ip TEXT NOT NULL,
                        target_ip TEXT,
                        target_port INTEGER,
                        description TEXT NOT NULL,
                        details_json TEXT
                    );
                    """
                )

                # 3. Aggregated Traffic Metrics Time-Series
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS traffic_metrics (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp REAL NOT NULL,
                        packet_count INTEGER NOT NULL,
                        byte_count INTEGER NOT NULL,
                        bandwidth_kbps REAL NOT NULL,
                        syn_count INTEGER DEFAULT 0,
                        ack_count INTEGER DEFAULT 0
                    );
                    """
                )

                # Ensure backward-compatible column migration
                existing_cols = {
                    row["name"]
                    for row in conn.execute("PRAGMA table_info(packets);").fetchall()
                }
                if "dns_query" not in existing_cols:
                    conn.execute("ALTER TABLE packets ADD COLUMN dns_query TEXT;")
                if "payload_snippet" not in existing_cols:
                    conn.execute(
                        "ALTER TABLE packets ADD COLUMN payload_snippet TEXT;"
                    )

                # Analytical indexes for fast sub-second querying
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_packets_timestamp ON packets(timestamp);"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_packets_src_ip ON packets(src_ip);"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_packets_protocol ON packets(protocol);"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_packets_dns_query ON packets(dns_query);"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_anomalies_timestamp ON anomalies(timestamp);"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_anomalies_severity ON anomalies(severity);"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_metrics_timestamp ON traffic_metrics(timestamp);"
                )

        logger.info("Database initialized successfully at %s", self.db_path)

    # =========================================================================
    # Data Ingestion Methods (Bulk & Transactional)
    # =========================================================================

    def bulk_insert_packets(self, packets: List[Dict[str, Any]]) -> int:
        """Efficiently inserts a batch of parsed packets in a single transaction."""
        if not packets:
            return 0

        query = """
            INSERT INTO packets (
                timestamp, src_ip, dst_ip, protocol,
                src_port, dst_port, length, tcp_flags,
                dns_query, payload_snippet
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """
        rows = []
        for p in packets:
            raw_payload = p.get("payload_text", "")
            snippet = raw_payload[:120] if raw_payload else None
            rows.append(
                (
                    p.get("timestamp", time.time()),
                    p.get("src_ip", "0.0.0.0"),
                    p.get("dst_ip", "0.0.0.0"),
                    p.get("protocol", "UNKNOWN"),
                    p.get("src_port"),
                    p.get("dst_port"),
                    p.get("length", 0),
                    p.get("tcp_flags", ""),
                    p.get("dns_query"),
                    snippet,
                )
            )

        with self.get_connection() as conn:
            with conn:
                cursor = conn.executemany(query, rows)
                return cursor.rowcount

    def insert_anomaly(self, anomaly: Dict[str, Any]) -> int:
        """Inserts a single detected anomaly event."""
        query = """
            INSERT INTO anomalies (
                timestamp, alert_type, severity, source_ip,
                target_ip, target_port, description, details_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """
        details = anomaly.get("details", {})
        details_str = (
            json.dumps(details)
            if isinstance(details, (dict, list))
            else str(details)
        )

        with self.get_connection() as conn:
            with conn:
                cursor = conn.execute(
                    query,
                    (
                        anomaly.get("timestamp", time.time()),
                        anomaly.get("alert_type", "UNKNOWN_ANOMALY"),
                        anomaly.get("severity", "WARNING"),
                        anomaly.get("source_ip", "0.0.0.0"),
                        anomaly.get("target_ip"),
                        anomaly.get("target_port"),
                        anomaly.get("description", ""),
                        details_str,
                    ),
                )
                return cursor.lastrowid or 0

    def bulk_insert_anomalies(self, anomalies: List[Dict[str, Any]]) -> int:
        """Inserts multiple anomalies in a single transaction."""
        if not anomalies:
            return 0

        query = """
            INSERT INTO anomalies (
                timestamp, alert_type, severity, source_ip,
                target_ip, target_port, description, details_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """
        rows = []
        for a in anomalies:
            details = a.get("details", {})
            details_str = (
                json.dumps(details)
                if isinstance(details, (dict, list))
                else str(details)
            )
            rows.append(
                (
                    a.get("timestamp", time.time()),
                    a.get("alert_type", "UNKNOWN_ANOMALY"),
                    a.get("severity", "WARNING"),
                    a.get("source_ip", "0.0.0.0"),
                    a.get("target_ip"),
                    a.get("target_port"),
                    a.get("description", ""),
                    details_str,
                )
            )

        with self.get_connection() as conn:
            with conn:
                cursor = conn.executemany(query, rows)
                return cursor.rowcount

    def insert_metric(self, metric: Dict[str, Any]) -> int:
        """Inserts an aggregated periodic metric snapshot."""
        query = """
            INSERT INTO traffic_metrics (
                timestamp, packet_count, byte_count, bandwidth_kbps, syn_count, ack_count
            ) VALUES (?, ?, ?, ?, ?, ?)
        """
        with self.get_connection() as conn:
            with conn:
                cursor = conn.execute(
                    query,
                    (
                        metric.get("timestamp", time.time()),
                        metric.get("packet_count", 0),
                        metric.get("byte_count", 0),
                        metric.get("bandwidth_kbps", 0.0),
                        metric.get("syn_count", 0),
                        metric.get("ack_count", 0),
                    ),
                )
                return cursor.lastrowid or 0

    # =========================================================================
    # Query & Analytics Methods
    # =========================================================================

    def get_recent_packets(
        self, limit: int = 100, protocol: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """Fetches the latest captured packets with Layer 7 metadata."""
        with self.get_connection() as conn:
            if protocol and protocol.upper() != "ALL":
                cursor = conn.execute(
                    """
                    SELECT id, timestamp, src_ip, dst_ip, protocol, src_port, dst_port, length, tcp_flags, dns_query, payload_snippet
                    FROM packets
                    WHERE protocol = ?
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    (protocol.upper(), limit),
                )
            else:
                cursor = conn.execute(
                    """
                    SELECT id, timestamp, src_ip, dst_ip, protocol, src_port, dst_port, length, tcp_flags, dns_query, payload_snippet
                    FROM packets
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    (limit,),
                )
            return [dict(row) for row in cursor.fetchall()]

    def get_recent_dns_queries(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Fetches recent DNS queries for Layer 7 inspection."""
        with self.get_connection() as conn:
            cursor = conn.execute(
                """
                SELECT id, timestamp, src_ip, dst_ip, dns_query, length
                FROM packets
                WHERE dns_query IS NOT NULL AND dns_query != ''
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            )
            return [dict(row) for row in cursor.fetchall()]

    def get_recent_alerts(
        self,
        limit: int = 50,
        severity: Optional[str] = None,
        alert_type: Optional[str] = None,
        source_ip_query: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Fetches recent security alerts with optional severity, type, and IP filters."""
        clauses: List[str] = []
        params: List[Any] = []

        if severity and severity.upper() != "ALL":
            clauses.append("severity = ?")
            params.append(severity.upper())

        if alert_type and alert_type.upper() != "ALL":
            clauses.append("alert_type = ?")
            params.append(alert_type)

        if source_ip_query and source_ip_query.strip():
            clauses.append("(source_ip LIKE ? OR COALESCE(target_ip, '') LIKE ?)")
            pattern = f"%{source_ip_query.strip()}%"
            params.extend([pattern, pattern])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)

        with self.get_connection() as conn:
            cursor = conn.execute(
                f"""
                SELECT id, timestamp, alert_type, severity, source_ip, target_ip, target_port, description, details_json
                FROM anomalies
                {where_sql}
                ORDER BY id DESC
                LIMIT ?
                """,
                tuple(params),
            )
            return [dict(row) for row in cursor.fetchall()]

    def get_distinct_alert_types(self) -> List[str]:
        """Returns sorted distinct alert types currently stored in the database."""
        with self.get_connection() as conn:
            cursor = conn.execute(
                "SELECT DISTINCT alert_type FROM anomalies ORDER BY alert_type ASC"
            )
            return [str(row["alert_type"]) for row in cursor.fetchall()]

    def get_traffic_history(
        self, seconds: Optional[int] = 300
    ) -> List[Dict[str, Any]]:
        """Returns time-series metric data within the lookback period (None for all time)."""
        with self.get_connection() as conn:
            if seconds is None:
                cursor = conn.execute(
                    """
                    SELECT timestamp, packet_count, byte_count, bandwidth_kbps, syn_count, ack_count
                    FROM traffic_metrics
                    ORDER BY timestamp ASC
                    """
                )
            else:
                cutoff_time = time.time() - seconds
                cursor = conn.execute(
                    """
                    SELECT timestamp, packet_count, byte_count, bandwidth_kbps, syn_count, ack_count
                    FROM traffic_metrics
                    WHERE timestamp >= ?
                    ORDER BY timestamp ASC
                    """,
                    (cutoff_time,),
                )
            return [dict(row) for row in cursor.fetchall()]

    def get_protocol_distribution(
        self, seconds: Optional[int] = 300
    ) -> List[Dict[str, Any]]:
        """Aggregates packet count and byte volume by protocol (None for all time)."""
        with self.get_connection() as conn:
            if seconds is None:
                cursor = conn.execute(
                    """
                    SELECT protocol, COUNT(*) as count, COALESCE(SUM(length), 0) as total_bytes
                    FROM packets
                    GROUP BY protocol
                    ORDER BY count DESC
                    """
                )
            else:
                cutoff_time = time.time() - seconds
                cursor = conn.execute(
                    """
                    SELECT protocol, COUNT(*) as count, COALESCE(SUM(length), 0) as total_bytes
                    FROM packets
                    WHERE timestamp >= ?
                    GROUP BY protocol
                    ORDER BY count DESC
                    """,
                    (cutoff_time,),
                )
            return [dict(row) for row in cursor.fetchall()]

    def get_top_talkers(
        self, seconds: Optional[int] = 300, limit: int = 10
    ) -> Dict[str, List[Dict[str, Any]]]:
        """Returns top source IPs and destination IPs by packet volume (None for all time)."""
        with self.get_connection() as conn:
            if seconds is None:
                cursor_src = conn.execute(
                    """
                    SELECT src_ip, COUNT(*) as packet_count, COALESCE(SUM(length), 0) as total_bytes
                    FROM packets
                    GROUP BY src_ip
                    ORDER BY packet_count DESC
                    LIMIT ?
                    """,
                    (limit,),
                )
                top_src = [dict(row) for row in cursor_src.fetchall()]

                cursor_dst = conn.execute(
                    """
                    SELECT dst_ip, COUNT(*) as packet_count, COALESCE(SUM(length), 0) as total_bytes
                    FROM packets
                    GROUP BY dst_ip
                    ORDER BY packet_count DESC
                    LIMIT ?
                    """,
                    (limit,),
                )
                top_dst = [dict(row) for row in cursor_dst.fetchall()]
            else:
                cutoff_time = time.time() - seconds
                cursor_src = conn.execute(
                    """
                    SELECT src_ip, COUNT(*) as packet_count, COALESCE(SUM(length), 0) as total_bytes
                    FROM packets
                    WHERE timestamp >= ?
                    GROUP BY src_ip
                    ORDER BY packet_count DESC
                    LIMIT ?
                    """,
                    (cutoff_time, limit),
                )
                top_src = [dict(row) for row in cursor_src.fetchall()]

                cursor_dst = conn.execute(
                    """
                    SELECT dst_ip, COUNT(*) as packet_count, COALESCE(SUM(length), 0) as total_bytes
                    FROM packets
                    WHERE timestamp >= ?
                    GROUP BY dst_ip
                    ORDER BY packet_count DESC
                    LIMIT ?
                    """,
                    (cutoff_time, limit),
                )
                top_dst = [dict(row) for row in cursor_dst.fetchall()]

        return {"top_sources": top_src, "top_destinations": top_dst}

    def get_summary_stats(self, seconds: Optional[int] = 300) -> Dict[str, Any]:
        """Computes summary KPI metrics for the specified lookback window (None for all time)."""
        with self.get_connection() as conn:
            if seconds is None:
                cursor = conn.execute(
                    """
                    SELECT
                        COALESCE(COUNT(*), 0) as total_packets,
                        COALESCE(SUM(length), 0) as total_bytes,
                        COALESCE(COUNT(DISTINCT src_ip), 0) as unique_sources,
                        COALESCE(COUNT(DISTINCT dst_ip), 0) as unique_destinations
                    FROM packets
                    """
                )
                pkg_stats = dict(cursor.fetchone())

                cursor_alerts = conn.execute(
                    """
                    SELECT
                        COALESCE(COUNT(*), 0) as total_alerts,
                        COALESCE(SUM(CASE WHEN severity = 'CRITICAL' THEN 1 ELSE 0 END), 0) as critical_alerts,
                        COALESCE(SUM(CASE WHEN severity = 'WARNING' THEN 1 ELSE 0 END), 0) as warning_alerts,
                        COALESCE(SUM(CASE WHEN severity = 'INFO' THEN 1 ELSE 0 END), 0) as info_alerts,
                        COALESCE(SUM(CASE WHEN alert_type LIKE 'DNS%' OR alert_type LIKE 'WEB%' OR alert_type LIKE 'DATA%' THEN 1 ELSE 0 END), 0) as dpi_threats
                    FROM anomalies
                    """
                )
                alert_stats = dict(cursor_alerts.fetchone())
            else:
                cutoff_time = time.time() - seconds
                cursor = conn.execute(
                    """
                    SELECT
                        COALESCE(COUNT(*), 0) as total_packets,
                        COALESCE(SUM(length), 0) as total_bytes,
                        COALESCE(COUNT(DISTINCT src_ip), 0) as unique_sources,
                        COALESCE(COUNT(DISTINCT dst_ip), 0) as unique_destinations
                    FROM packets
                    WHERE timestamp >= ?
                    """,
                    (cutoff_time,),
                )
                pkg_stats = dict(cursor.fetchone())

                cursor_alerts = conn.execute(
                    """
                    SELECT
                        COALESCE(COUNT(*), 0) as total_alerts,
                        COALESCE(SUM(CASE WHEN severity = 'CRITICAL' THEN 1 ELSE 0 END), 0) as critical_alerts,
                        COALESCE(SUM(CASE WHEN severity = 'WARNING' THEN 1 ELSE 0 END), 0) as warning_alerts,
                        COALESCE(SUM(CASE WHEN severity = 'INFO' THEN 1 ELSE 0 END), 0) as info_alerts,
                        COALESCE(SUM(CASE WHEN alert_type LIKE 'DNS%' OR alert_type LIKE 'WEB%' OR alert_type LIKE 'DATA%' THEN 1 ELSE 0 END), 0) as dpi_threats
                    FROM anomalies
                    WHERE timestamp >= ?
                    """,
                    (cutoff_time,),
                )
                alert_stats = dict(cursor_alerts.fetchone())

            # Current estimated bandwidth (last 5 seconds)
            recent_cutoff = time.time() - 5.0
            cursor_bw = conn.execute(
                """
                SELECT COALESCE(SUM(length), 0) as recent_bytes
                FROM packets
                WHERE timestamp >= ?
                """,
                (recent_cutoff,),
            )
            recent_bytes = cursor_bw.fetchone()["recent_bytes"]
            current_bandwidth_kbps = (recent_bytes * 8.0) / (5.0 * 1000.0)

        return {
            "total_packets": pkg_stats["total_packets"],
            "total_bytes": pkg_stats["total_bytes"],
            "unique_sources": pkg_stats["unique_sources"],
            "unique_destinations": pkg_stats["unique_destinations"],
            "current_bandwidth_kbps": round(current_bandwidth_kbps, 2),
            "current_bandwidth_mbps": round(current_bandwidth_kbps / 1000.0, 3),
            "total_alerts": alert_stats["total_alerts"],
            "critical_alerts": alert_stats["critical_alerts"],
            "warning_alerts": alert_stats["warning_alerts"],
            "info_alerts": alert_stats["info_alerts"],
            "dpi_threats": alert_stats["dpi_threats"],
        }

    def clear_database(self) -> None:
        """Truncates all tables for testing or resetting metrics."""
        with self.get_connection() as conn:
            with conn:
                conn.execute("DELETE FROM packets;")
                conn.execute("DELETE FROM anomalies;")
                conn.execute("DELETE FROM traffic_metrics;")
                conn.execute("VACUUM;")
        logger.info("Database cleared and vacuumed.")

    def prune_old_data(self, max_age_seconds: int = 86400) -> Tuple[int, int, int]:
        """Prunes historical data older than the retention threshold."""
        cutoff_time = time.time() - max_age_seconds
        with self.get_connection() as conn:
            with conn:
                c1 = conn.execute(
                    "DELETE FROM packets WHERE timestamp < ?", (cutoff_time,)
                )
                c2 = conn.execute(
                    "DELETE FROM anomalies WHERE timestamp < ?", (cutoff_time,)
                )
                c3 = conn.execute(
                    "DELETE FROM traffic_metrics WHERE timestamp < ?", (cutoff_time,)
                )
                return c1.rowcount, c2.rowcount, c3.rowcount
