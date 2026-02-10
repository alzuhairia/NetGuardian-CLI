"""Offline PCAP analysis helpers for forensic-style diagnostics."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any
import time

from scapy.all import IP, TCP, UDP, rdpcap

from .base import DiagnosticReport, make_report, normalize_exception


def _protocol_name(packet: Any) -> str:
    """Return a readable protocol name for an IPv4 packet."""

    if TCP in packet:
        return "TCP"
    if UDP in packet:
        return "UDP"
    if IP in packet:
        return f"IP:{packet[IP].proto}"
    return "NON-IP"


def _top_entries(counter: Counter[str], limit: int = 5) -> dict[str, int]:
    """Convert Counter most-common entries into a plain dictionary."""

    return {key: value for key, value in counter.most_common(limit)}


def run_pcap_analyze(file_path: str, top_n: int = 5) -> DiagnosticReport:
    """Analyze a PCAP/PCAPNG file and return traffic statistics."""

    started_at = time.perf_counter()
    path = Path(file_path)
    top_limit = max(1, int(top_n))

    if not path.exists() or not path.is_file():
        return make_report(
            tool="pcap-analyze",
            target=str(path),
            started_at=started_at,
            data={"file_info": {"name": path.name}, "metrics": {}},
            errors=[f"File not found: {file_path}"],
        )

    protocols: Counter[str] = Counter()
    top_sources: Counter[str] = Counter()
    top_destinations: Counter[str] = Counter()
    total_bytes = 0

    try:
        packets = rdpcap(str(path))
        for packet in packets:
            total_bytes += len(packet)
            protocol = _protocol_name(packet)
            protocols[protocol] += 1

            if IP in packet:
                top_sources[packet[IP].src] += 1
                top_destinations[packet[IP].dst] += 1
    except Exception as exc:  # noqa: BLE001
        return make_report(
            tool="pcap-analyze",
            target=str(path),
            started_at=started_at,
            data={"file_info": {"name": path.name}, "metrics": {}},
            errors=[normalize_exception(exc)],
        )

    data = {
        "file_info": {
            "name": path.name,
            "path": str(path),
            "size_kb": round(path.stat().st_size / 1024, 2),
        },
        "metrics": {
            "packet_count": len(packets),
            "byte_count": total_bytes,
            "protocol_distribution": dict(protocols),
            "top_ips": {
                "sources": _top_entries(top_sources, limit=top_limit),
                "destinations": _top_entries(top_destinations, limit=top_limit),
            },
            "top_limit": top_limit,
        },
    }

    messages = [f"Loaded {len(packets)} packet(s) from {path.name}.", f"Top IP limit: {top_limit}."]
    return make_report(
        tool="pcap-analyze",
        target=path.name,
        started_at=started_at,
        data=data,
        messages=messages,
    )
