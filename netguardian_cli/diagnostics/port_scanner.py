"""Asynchronous TCP port scanner using a bounded queue and fixed worker pool."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any
import asyncio
import ipaddress
import socket
import time

from .base import DiagnosticReport, make_report, normalize_exception

COMMON_PORTS = [
    20,
    21,
    22,
    23,
    25,
    53,
    80,
    110,
    123,
    135,
    139,
    143,
    161,
    389,
    443,
    445,
    587,
    993,
    995,
    1433,
    1521,
    3306,
    3389,
    5432,
    5900,
    6379,
    8080,
    8443,
]

QueueItem = tuple[str, int] | None


def parse_ports(port_expression: str | Iterable[int] | None) -> list[int]:
    """Parse user-provided port input into a sorted unique list."""

    if port_expression is None:
        return COMMON_PORTS.copy()

    if isinstance(port_expression, str):
        values: set[int] = set()
        for token in (item.strip() for item in port_expression.split(",") if item.strip()):
            if "-" in token:
                start_str, end_str = token.split("-", 1)
                start_port = int(start_str)
                end_port = int(end_str)
                if start_port > end_port:
                    start_port, end_port = end_port, start_port
                for port in range(start_port, end_port + 1):
                    if 1 <= port <= 65535:
                        values.add(port)
            else:
                port = int(token)
                if 1 <= port <= 65535:
                    values.add(port)

        if not values:
            raise ValueError("No valid ports detected in --ports value.")
        return sorted(values)

    values = {int(port) for port in port_expression if 1 <= int(port) <= 65535}
    if not values:
        raise ValueError("No valid ports detected in provided iterable.")
    return sorted(values)


def parse_targets(target: str, max_hosts: int = 256) -> list[str]:
    """Expand a single host or CIDR subnet into IPv4 hosts."""

    if "/" not in target:
        try:
            return [str(ipaddress.ip_address(target))]
        except ValueError:
            return [socket.gethostbyname(target)]

    network = ipaddress.ip_network(target, strict=False)
    host_count = network.num_addresses - 2 if network.prefixlen < 31 else network.num_addresses
    if host_count > max_hosts:
        raise ValueError(f"Target subnet has {host_count} hosts, above --max-hosts {max_hosts}.")
    hosts = [str(host) for host in network.hosts()]
    return hosts if hosts else [str(network.network_address)]


async def port_worker(
    queue: asyncio.Queue[QueueItem],
    host_results: dict[str, list[dict[str, Any]]],
    timeout: float,
) -> None:
    """Consume queue jobs and attempt TCP connections until a sentinel is received."""

    while True:
        item = await queue.get()
        if item is None:
            queue.task_done()
            return

        host, port = item
        started_at = time.perf_counter()
        try:
            _, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
            latency_ms = round((time.perf_counter() - started_at) * 1000, 2)
            host_results[host].append({"port": port, "latency_ms": latency_ms})
            writer.close()
            await writer.wait_closed()
        except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
            pass
        finally:
            queue.task_done()


async def _enqueue_jobs(queue: asyncio.Queue[QueueItem], targets: list[str], ports: list[int]) -> None:
    """Push host/port scan jobs to the queue while respecting queue backpressure."""

    for host in targets:
        for port in ports:
            await queue.put((host, port))


async def run_port_scan_async(
    targets: list[str],
    ports: list[int],
    timeout: float,
    concurrency: int,
) -> list[dict[str, Any]]:
    """Run a bounded-worker asynchronous scan and return per-host open-port results."""

    if not targets or not ports:
        return []

    worker_count = max(1, min(concurrency, len(targets) * len(ports)))
    queue_size = max(worker_count * 4, 1024)
    queue: asyncio.Queue[QueueItem] = asyncio.Queue(maxsize=queue_size)
    host_results: dict[str, list[dict[str, Any]]] = {host: [] for host in targets}

    workers = [asyncio.create_task(port_worker(queue, host_results, timeout)) for _ in range(worker_count)]

    await _enqueue_jobs(queue, targets, ports)
    for _ in range(worker_count):
        await queue.put(None)

    await queue.join()
    await asyncio.gather(*workers, return_exceptions=True)

    results: list[dict[str, Any]] = []
    for host in targets:
        open_ports = sorted(host_results[host], key=lambda item: item["port"])
        results.append(
            {
                "host": host,
                "open_ports": open_ports,
                "open_count": len(open_ports),
                "total_scanned": len(ports),
            }
        )
    return results


def run_port_scan(
    target: str,
    ports_expression: str | Iterable[int] | None = None,
    timeout: float = 0.7,
    concurrency: int = 500,
    max_hosts: int = 256,
) -> DiagnosticReport:
    """Execute asynchronous port-scan orchestration and return a diagnostic report."""

    started_at = time.perf_counter()
    errors: list[str] = []
    warnings: list[str] = []

    try:
        targets = parse_targets(target, max_hosts=max_hosts)
        ports = parse_ports(ports_expression)
    except Exception as exc:  # noqa: BLE001
        return make_report(
            tool="port-scan",
            target=target,
            started_at=started_at,
            data={"targets": [], "ports": [], "results": []},
            errors=[normalize_exception(exc)],
        )

    if len(targets) > 64:
        warnings.append("Large subnet scan detected. Consider lowering --max-hosts for quick checks.")
    if len(ports) > 2048:
        warnings.append("Very large port set requested. Lower --timeout for faster completion.")

    try:
        results = asyncio.run(run_port_scan_async(targets, ports, timeout, concurrency))
    except Exception as exc:  # noqa: BLE001
        errors.append(normalize_exception(exc))
        results = []

    total_open = sum(item["open_count"] for item in results)
    data = {
        "targets": targets,
        "ports": ports,
        "scan_timeout_seconds": timeout,
        "concurrency": concurrency,
        "total_attempts": len(targets) * len(ports),
        "total_open_ports": total_open,
        "results": results,
    }
    return make_report(
        tool="port-scan",
        target=target,
        started_at=started_at,
        data=data,
        errors=errors,
        warnings=warnings,
    )
