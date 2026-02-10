"""Quick network checks: DNS resolution, ICMP ping, and latency probes."""

from __future__ import annotations

from typing import Any
import ipaddress
import socket
import time

from scapy.all import ICMP, IP, sr1

from .base import DiagnosticReport, make_report, normalize_exception


def resolve_dns(target: str) -> dict[str, Any]:
    """Resolve hostnames to IPv4 and reverse-resolve IP addresses when possible."""

    result: dict[str, Any] = {"target": target, "resolved": False}
    try:
        ipaddress.ip_address(target)
        result["input_type"] = "ip"
        try:
            reverse_name, aliases, reverse_ips = socket.gethostbyaddr(target)
            result.update(
                {
                    "resolved": True,
                    "hostname": reverse_name,
                    "aliases": aliases,
                    "ipv4_addresses": reverse_ips,
                }
            )
        except (socket.herror, OSError):
            result["resolved"] = True
            result["ipv4_addresses"] = [target]
            result["hostname"] = None
            result["aliases"] = []
        return result
    except ValueError:
        result["input_type"] = "hostname"

    try:
        hostname, aliases, addresses = socket.gethostbyname_ex(target)
        result.update(
            {
                "resolved": True,
                "hostname": hostname,
                "aliases": aliases,
                "ipv4_addresses": addresses,
            }
        )
    except socket.gaierror as exc:
        result["error"] = str(exc)
    return result


def _latency_stats(latencies_ms: list[float]) -> dict[str, Any]:
    """Compute summary statistics for collected latency samples."""

    if not latencies_ms:
        return {"avg_ms": None, "min_ms": None, "max_ms": None}
    return {
        "avg_ms": round(sum(latencies_ms) / len(latencies_ms), 2),
        "min_ms": round(min(latencies_ms), 2),
        "max_ms": round(max(latencies_ms), 2),
    }


def icmp_ping(target: str, count: int = 4, timeout: float = 1.5) -> dict[str, Any]:
    """Send ICMP echo requests using Scapy and return packet/loss metrics."""

    latencies: list[float] = []
    sent = max(1, count)
    for sequence in range(1, sent + 1):
        try:
            started_at = time.perf_counter()
            reply = sr1(IP(dst=target) / ICMP(seq=sequence), timeout=timeout, verbose=False)
            if reply is not None:
                latencies.append((time.perf_counter() - started_at) * 1000)
        except Exception:  # noqa: BLE001
            continue

    received = len(latencies)
    packet_loss = round(((sent - received) / sent) * 100, 2)
    return {
        "sent": sent,
        "received": received,
        "packet_loss_percent": packet_loss,
        "latency": _latency_stats(latencies),
        "samples_ms": [round(value, 2) for value in latencies],
    }


def tcp_probe(target: str, port: int = 443, timeout: float = 2.0) -> dict[str, Any]:
    """Check TCP reachability and latency on a specific port using standard sockets."""

    started_at = time.perf_counter()
    try:
        with socket.create_connection((target, port), timeout=timeout):
            latency_ms = (time.perf_counter() - started_at) * 1000
        return {"reachable": True, "port": port, "latency_ms": round(latency_ms, 2)}
    except OSError as exc:
        return {"reachable": False, "port": port, "error": str(exc)}


def tcp_latency_probe(target: str, timeout: float = 1.5) -> dict[str, Any]:
    """Measure best-effort TCP handshake latency on common service ports."""

    first = tcp_probe(target, port=443, timeout=timeout)
    if first.get("reachable"):
        return first
    second = tcp_probe(target, port=80, timeout=timeout)
    if second.get("reachable"):
        return second
    return {
        "reachable": False,
        "error": f"port 443: {first.get('error', 'unreachable')}; port 80: {second.get('error', 'unreachable')}",
    }


def run_quick_scan(target: str, count: int = 4, timeout: float = 1.5) -> DiagnosticReport:
    """Run the full quick scan workflow and normalize output as a report."""

    started_at = time.perf_counter()
    messages: list[str] = []
    errors: list[str] = []
    warnings: list[str] = []

    dns_result = resolve_dns(target)
    if not dns_result.get("resolved") and dns_result.get("input_type") == "hostname":
        return make_report(
            tool="quick-scan",
            target=target,
            started_at=started_at,
            data={"dns": dns_result, "icmp_ping": {}, "tcp_latency": {}},
            errors=[f"DNS Fail: {dns_result.get('error', 'resolution failed')}"],
        )
    if not dns_result.get("resolved"):
        warnings.append("DNS resolution failed. Continuing with raw target value.")
    else:
        messages.append("DNS resolution succeeded.")

    try:
        resolved_addresses = dns_result.get("ipv4_addresses") or [target]
        ping_target = resolved_addresses[0]
        ping_result = icmp_ping(ping_target, count=count, timeout=timeout)
        messages.append(f"ICMP probe completed: {ping_result.get('received', 0)}/{ping_result.get('sent', 0)} replies.")
    except Exception as exc:  # noqa: BLE001
        ping_result = {"sent": 0, "received": 0, "packet_loss_percent": 100.0}
        errors.append(normalize_exception(exc))
        ping_target = target

    latency_result = tcp_latency_probe(ping_target, timeout=timeout)
    if latency_result.get("reachable"):
        messages.append(
            f"TCP latency probe succeeded on port {latency_result.get('port')} ({latency_result.get('latency_ms')} ms)."
        )
    elif latency_result.get("error"):
        warnings.append(f"TCP latency probe failed: {latency_result['error']}")

    data = {
        "dns": dns_result,
        "icmp_ping": ping_result,
        "tcp_latency": latency_result,
    }
    return make_report(
        tool="quick-scan",
        target=target,
        started_at=started_at,
        data=data,
        messages=messages,
        errors=errors,
        warnings=warnings,
    )
