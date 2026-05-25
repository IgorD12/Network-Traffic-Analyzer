"""Live network packet capture and per-flow aggregation."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from threading import Event, Lock, Thread
from time import monotonic
from typing import Any

import pandas as pd

from src.classifier import classify_by_ports


LIVE_COLUMNS = [
    "Time",
    "Application",
    "PID",
    "Source IP",
    "Destination IP",
    "Protocol",
    "Source Port",
    "Destination Port",
    "Category",
    "Packets",
    "Bytes",
]


@dataclass
class FlowRecord:
    last_seen: str
    application: str
    pid: int | str
    source_ip: str
    destination_ip: str
    protocol: str
    source_port: int
    destination_port: int
    category: str
    packets: int = 0
    bytes_count: int = 0


class LiveTrafficCollector:
    """Capture packets with Scapy and aggregate them into network flows."""

    def __init__(self) -> None:
        self._flows: dict[tuple[Any, ...], FlowRecord] = {}
        self._connections: dict[tuple[Any, ...], tuple[str, int | str]] = {}
        self._lock = Lock()
        self._stop_event = Event()
        self._thread: Thread | None = None
        self._last_connection_refresh = 0.0
        self.status = "Live capture is not started"
        self.error_message = ""

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return

        self._stop_event.clear()
        self._thread = Thread(target=self._capture_loop, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()

    def snapshot(self) -> pd.DataFrame:
        with self._lock:
            rows = [
                {
                    "Time": flow.last_seen,
                    "Application": flow.application,
                    "PID": flow.pid,
                    "Source IP": flow.source_ip,
                    "Destination IP": flow.destination_ip,
                    "Protocol": flow.protocol,
                    "Source Port": flow.source_port,
                    "Destination Port": flow.destination_port,
                    "Category": flow.category,
                    "Packets": flow.packets,
                    "Bytes": flow.bytes_count,
                }
                for flow in self._flows.values()
            ]

        df = pd.DataFrame(rows, columns=LIVE_COLUMNS)
        if not df.empty:
            df = df.sort_values("Bytes", ascending=False).reset_index(drop=True)
        return df

    def _capture_loop(self) -> None:
        try:
            from scapy.all import IP, TCP, UDP, get_if_list, sniff
        except Exception as exc:
            self.error_message = f"Scapy is not available: {exc}"
            self.status = "Live capture unavailable"
            return

        self.status = "Live capture is running"
        self._refresh_connections()
        interfaces = get_if_list()

        while not self._stop_event.is_set():
            try:
                sniff(
                    iface=interfaces or None,
                    prn=lambda packet: self._handle_packet(packet, IP, TCP, UDP),
                    store=False,
                    timeout=1,
                )
            except Exception as exc:
                self.error_message = (
                    "Live capture failed. Install Npcap and run the app with "
                    f"permissions for packet capture. Details: {exc}"
                )
                self.status = "Live capture failed"
                return

        self.status = "Live capture stopped"

    def _handle_packet(self, packet: Any, ip_layer: Any, tcp_layer: Any, udp_layer: Any) -> None:
        if ip_layer not in packet:
            return

        protocol = ""
        source_port = 0
        destination_port = 0

        if tcp_layer in packet:
            protocol = "TCP"
            source_port = int(packet[tcp_layer].sport)
            destination_port = int(packet[tcp_layer].dport)
        elif udp_layer in packet:
            protocol = "UDP"
            source_port = int(packet[udp_layer].sport)
            destination_port = int(packet[udp_layer].dport)
        else:
            return

        now = monotonic()
        if now - self._last_connection_refresh > 2:
            self._refresh_connections()

        source_ip = str(packet[ip_layer].src)
        destination_ip = str(packet[ip_layer].dst)
        packet_size = int(len(packet))
        application, pid = self._resolve_application(
            source_ip,
            source_port,
            destination_ip,
            destination_port,
            protocol,
        )
        category = classify_by_ports(source_port, destination_port)
        flow_key = (
            source_ip,
            destination_ip,
            protocol,
            source_port,
            destination_port,
            application,
            pid,
        )

        with self._lock:
            flow = self._flows.get(flow_key)
            if flow is None:
                flow = FlowRecord(
                    last_seen="",
                    application=application,
                    pid=pid,
                    source_ip=source_ip,
                    destination_ip=destination_ip,
                    protocol=protocol,
                    source_port=source_port,
                    destination_port=destination_port,
                    category=category,
                )
                self._flows[flow_key] = flow

            flow.last_seen = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            flow.packets += 1
            flow.bytes_count += packet_size

    def _refresh_connections(self) -> None:
        try:
            import psutil
        except Exception:
            return

        connection_map: dict[tuple[Any, ...], tuple[str, int | str]] = {}

        for connection in psutil.net_connections(kind="inet"):
            if not connection.laddr:
                continue

            protocol = "TCP" if connection.type.name == "SOCK_STREAM" else "UDP"
            local_ip = connection.laddr.ip
            local_port = int(connection.laddr.port)
            remote_ip = connection.raddr.ip if connection.raddr else ""
            remote_port = int(connection.raddr.port) if connection.raddr else 0
            pid = connection.pid if connection.pid is not None else ""
            app_name = self._process_name(psutil, pid)

            connection_map[(local_ip, local_port, remote_ip, remote_port, protocol)] = (
                app_name,
                pid,
            )
            if remote_ip and remote_port:
                connection_map[(remote_ip, remote_port, local_ip, local_port, protocol)] = (
                    app_name,
                    pid,
                )

        with self._lock:
            self._connections = connection_map
        self._last_connection_refresh = monotonic()

    def _resolve_application(
        self,
        source_ip: str,
        source_port: int,
        destination_ip: str,
        destination_port: int,
        protocol: str,
    ) -> tuple[str, int | str]:
        exact_key = (source_ip, source_port, destination_ip, destination_port, protocol)
        reverse_key = (destination_ip, destination_port, source_ip, source_port, protocol)

        with self._lock:
            if exact_key in self._connections:
                return self._connections[exact_key]
            if reverse_key in self._connections:
                return self._connections[reverse_key]

        return "Unknown", ""

    @staticmethod
    def _process_name(psutil_module: Any, pid: int | str) -> str:
        if pid == "":
            return "Unknown"

        try:
            return psutil_module.Process(int(pid)).name()
        except Exception:
            return "Unknown"
