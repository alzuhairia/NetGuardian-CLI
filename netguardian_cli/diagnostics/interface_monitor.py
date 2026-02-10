"""Local network interface throughput and status monitor."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any
import socket
import time

import psutil

from .base import DiagnosticReport, make_report, now_utc_iso

SampleCallback = Callable[[dict[str, Any]], None]


def _interface_addresses() -> dict[str, list[str]]:
    """Collect per-interface IPv4/IPv6 addresses for context display."""

    addresses: dict[str, list[str]] = {}
    for interface, entries in psutil.net_if_addrs().items():
        values: list[str] = []
        for entry in entries:
            if entry.family in {socket.AF_INET, socket.AF_INET6}:
                values.append(entry.address)
        addresses[interface] = values
    return addresses


def _interface_statuses() -> dict[str, dict[str, Any]]:
    """Read interface operational state, speed, and MTU values."""

    statuses: dict[str, dict[str, Any]] = {}
    for interface, stats in psutil.net_if_stats().items():
        statuses[interface] = {"is_up": stats.isup, "speed_mbps": stats.speed, "mtu": stats.mtu}
    return statuses


def get_io_samples() -> dict[str, tuple[int, int]]:
    """Return per-interface byte counters as (bytes_sent, bytes_recv)."""

    return {
        name: (io_counter.bytes_sent, io_counter.bytes_recv)
        for name, io_counter in psutil.net_io_counters(pernic=True).items()
    }


def calculate_bps(
    previous: tuple[int, int],
    current: tuple[int, int],
    interval: float,
) -> tuple[float, float]:
    """Calculate upload/download rates in bits-per-second from two byte counters."""

    safe_interval = max(float(interval), 1e-9)
    prev_sent, prev_recv = previous
    sent_bytes, recv_bytes = current
    upload_bps = max(0.0, ((sent_bytes - prev_sent) * 8) / safe_interval)
    download_bps = max(0.0, ((recv_bytes - prev_recv) * 8) / safe_interval)
    return upload_bps, download_bps


def _collect_sample(
    previous: dict[str, tuple[int, int]],
    current: dict[str, tuple[int, int]],
    interval: float,
    include_idle: bool = False,
) -> dict[str, Any]:
    """Compute per-interface upload/download rates in bits-per-second from two snapshots."""

    interfaces: list[dict[str, Any]] = []
    for interface, (sent_bytes, recv_bytes) in current.items():
        if interface not in previous:
            continue

        upload_bps, download_bps = calculate_bps(previous[interface], (sent_bytes, recv_bytes), interval)

        if not include_idle and upload_bps <= 0 and download_bps <= 0:
            continue

        interfaces.append(
            {
                "interface": interface,
                "upload_bps": round(upload_bps, 2),
                "download_bps": round(download_bps, 2),
            }
        )

    interfaces.sort(key=lambda item: item["interface"])
    return {"timestamp_utc": now_utc_iso(), "interfaces": interfaces}


def _summarize_samples(samples: list[dict[str, Any]]) -> dict[str, dict[str, float]]:
    """Aggregate average upload/download rates per interface over all samples."""

    buckets: dict[str, dict[str, float]] = {}
    for sample in samples:
        for interface_data in sample.get("interfaces", []):
            name = interface_data["interface"]
            bucket = buckets.setdefault(name, {"upload_total": 0.0, "download_total": 0.0, "count": 0.0})
            bucket["upload_total"] += interface_data["upload_bps"]
            bucket["download_total"] += interface_data["download_bps"]
            bucket["count"] += 1

    summary: dict[str, dict[str, float]] = {}
    for name, bucket in buckets.items():
        count = bucket["count"] or 1.0
        summary[name] = {
            "avg_upload_bps": round(bucket["upload_total"] / count, 2),
            "avg_download_bps": round(bucket["download_total"] / count, 2),
        }
    return summary


def run_interface_monitor(
    duration: float = 10.0,
    interval: float = 1.0,
    iterations: int | None = None,
    include_idle: bool = False,
    on_sample: SampleCallback | None = None,
) -> DiagnosticReport:
    """Monitor interfaces with warm-up sampling and return throughput history/averages."""

    started_at = time.perf_counter()
    messages: list[str] = []
    errors: list[str] = []

    safe_duration = max(0.2, float(duration))
    safe_interval = max(0.2, float(interval))
    if iterations is not None:
        sample_count = max(1, int(iterations))
    else:
        sample_count = max(1, int(safe_duration / safe_interval))

    # Warm-up snapshot: we intentionally discard this baseline to avoid startup spikes.
    previous = get_io_samples()
    samples: list[dict[str, Any]] = []
    try:
        for _ in range(sample_count):
            time.sleep(safe_interval)
            current = get_io_samples()
            sample = _collect_sample(previous, current, safe_interval, include_idle=include_idle)
            samples.append(sample)
            if on_sample is not None:
                on_sample(sample)
            previous = current
    except KeyboardInterrupt:
        messages.append("Monitoring interrupted by user (Ctrl+C). Returning partial results.")

    data = {
        "duration_seconds": safe_duration,
        "interval_seconds": safe_interval,
        "iterations_requested": sample_count,
        "sample_count": len(samples),
        "interfaces": _interface_statuses(),
        "addresses": _interface_addresses(),
        "summary_bps": _summarize_samples(samples),
        "samples": samples,
    }
    return make_report(
        tool="interface-monitor",
        target="local-interfaces",
        started_at=started_at,
        data=data,
        messages=messages,
        errors=errors,
    )
