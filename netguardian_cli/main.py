"""Typer entrypoint for NetGuardian-CLI commands."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import typer
from rich.console import Console
from rich.live import Live
from rich.table import Table

from netguardian_cli.diagnostics.base import (
    DiagnosticReport,
    export_report,
    print_report_header,
    print_report_messages,
)
from netguardian_cli.diagnostics.interface_monitor import run_interface_monitor
from netguardian_cli.diagnostics.local_discovery import run_local_discovery
from netguardian_cli.diagnostics.pcap_analyze import run_pcap_analyze
from netguardian_cli.diagnostics.port_scanner import run_port_scan
from netguardian_cli.diagnostics.quick_scan import run_quick_scan
from netguardian_cli.diagnostics.trace_diagnostic import run_trace_diagnostic

app = typer.Typer(help="NetGuardian-CLI: daily network troubleshooting toolkit.")
console = Console()


def _is_admin_or_root() -> bool:
    """Return True when process has elevated privileges on current OS."""

    if os.name == "nt":
        try:
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:  # noqa: BLE001
            return False

    if hasattr(os, "geteuid"):
        return os.geteuid() == 0
    return False


def _warn_if_unprivileged() -> None:
    """Warn when running without admin/root because Scapy features may fail."""

    if not _is_admin_or_root():
        console.print(
            "[yellow]Warning:[/yellow] ICMP/ARP/traceroute checks may require Administrator/root privileges."
        )


def _human_bps(value: float) -> str:
    """Format bits-per-second values with human-readable units."""

    thresholds = [("Gbps", 1000**3), ("Mbps", 1000**2), ("Kbps", 1000), ("bps", 1)]
    for unit, divider in thresholds:
        if value >= divider:
            return f"{value / divider:.2f} {unit}"
    return "0 bps"


def _finalize(report: DiagnosticReport, export_path: Path | None) -> None:
    """Print report metadata/messages and optionally write report to disk."""

    print_report_header(report)
    print_report_messages(report)
    if export_path is not None:
        try:
            output_file = export_report(report, export_path)
        except ValueError as exc:
            console.print(f"[red]Export failed:[/red] {exc}")
            raise typer.Exit(code=1) from exc
        console.print(f"[green]Report exported:[/green] {output_file}")
    if report.status == "error":
        raise typer.Exit(code=1)


def _render_quick_scan(report: DiagnosticReport) -> None:
    """Display quick scan details as Rich tables."""

    dns = report.data["dns"]
    ping = report.data["icmp_ping"]
    latency = report.data["tcp_latency"]

    dns_table = Table(title="DNS")
    dns_table.add_column("Field", style="cyan")
    dns_table.add_column("Value", style="white")
    dns_table.add_row("Input", dns.get("target", "n/a"))
    dns_table.add_row("Resolved", str(dns.get("resolved")))
    dns_table.add_row("Hostname", str(dns.get("hostname")))
    dns_table.add_row("IPv4", ", ".join(dns.get("ipv4_addresses", [])))
    if dns.get("error"):
        dns_table.add_row("Error", str(dns["error"]))
    console.print(dns_table)

    ping_table = Table(title="ICMP Ping")
    ping_table.add_column("Sent")
    ping_table.add_column("Received")
    ping_table.add_column("Loss %")
    ping_table.add_column("Avg ms")
    ping_table.add_row(
        str(ping.get("sent", 0)),
        str(ping.get("received", 0)),
        str(ping.get("packet_loss_percent", 0)),
        str(ping.get("latency", {}).get("avg_ms")),
    )
    console.print(ping_table)

    latency_table = Table(title="TCP Latency Probe")
    latency_table.add_column("Reachable")
    latency_table.add_column("Port")
    latency_table.add_column("Latency ms")
    latency_table.add_row(
        str(latency.get("reachable", False)),
        str(latency.get("port", "n/a")),
        str(latency.get("latency_ms", "n/a")),
    )
    if latency.get("error"):
        latency_table.add_row("False", "n/a", str(latency["error"]))
    console.print(latency_table)


def _render_port_scan(report: DiagnosticReport) -> None:
    """Display asynchronous port scan outcomes per host."""

    summary_table = Table(title="Port Scan Summary")
    summary_table.add_column("Targets")
    summary_table.add_column("Ports/Target")
    summary_table.add_column("Attempts")
    summary_table.add_column("Open")
    summary_table.add_row(
        str(len(report.data.get("targets", []))),
        str(len(report.data.get("ports", []))),
        str(report.data.get("total_attempts", 0)),
        str(report.data.get("total_open_ports", 0)),
    )
    console.print(summary_table)

    details_table = Table(title="Open Ports")
    details_table.add_column("Host", style="cyan")
    details_table.add_column("Port", style="magenta")
    details_table.add_column("Latency", style="white")
    has_rows = False
    for host_result in report.data.get("results", []):
        for port_data in host_result.get("open_ports", []):
            details_table.add_row(
                host_result["host"],
                str(port_data["port"]),
                f"{port_data['latency_ms']} ms",
            )
            has_rows = True
    if not has_rows:
        details_table.add_row("-", "No open ports found", "-")
    console.print(details_table)


def _render_local_discovery(report: DiagnosticReport) -> None:
    """Display ARP discovery output in a device inventory table."""

    table = Table(title=f"Local Discovery ({report.data.get('network')})")
    table.add_column("IP", style="cyan")
    table.add_column("MAC", style="white")
    devices = report.data.get("devices", [])
    if not devices:
        table.add_row("-", "No devices detected")
    else:
        for device in devices:
            table.add_row(device["ip"], device["mac"])
    console.print(table)


def _build_interface_table(sample: dict[str, Any]) -> Table:
    """Create a Rich table from one interface throughput sample."""

    table = Table(title=f"Interface Throughput ({sample.get('timestamp_utc', 'n/a')})")
    table.add_column("Interface", style="cyan")
    table.add_column("Upload", style="magenta")
    table.add_column("Download", style="green")
    interfaces = sample.get("interfaces", [])
    if not interfaces:
        table.add_row("-", "0 bps", "0 bps")
        return table

    for interface in interfaces:
        table.add_row(
            interface["interface"],
            _human_bps(interface["upload_bps"]),
            _human_bps(interface["download_bps"]),
        )
    return table


def _render_interface_summary(report: DiagnosticReport) -> None:
    """Display average interface throughput after monitoring finishes."""

    summary_table = Table(title="Interface Monitor Summary")
    summary_table.add_column("Interface", style="cyan")
    summary_table.add_column("Avg Upload", style="magenta")
    summary_table.add_column("Avg Download", style="green")
    summary = report.data.get("summary_bps", {})
    if not summary:
        summary_table.add_row("-", "0 bps", "0 bps")
    else:
        for interface, values in summary.items():
            summary_table.add_row(
                interface,
                _human_bps(values["avg_upload_bps"]),
                _human_bps(values["avg_download_bps"]),
            )
    console.print(summary_table)


def _render_trace_diagnostic(report: DiagnosticReport) -> None:
    """Display traceroute hops with ASN ownership metadata."""

    table = Table(title=f"Trace Diagnostic ({report.data.get('resolved_ip', 'unresolved')})")
    table.add_column("Hop", style="cyan")
    table.add_column("IP", style="white")
    table.add_column("RTT ms", style="green")
    table.add_column("ASN", style="magenta")
    table.add_column("Org", style="white")
    for hop in report.data.get("hops", []):
        table.add_row(
            str(hop["hop"]),
            hop["ip"],
            "timeout" if hop["rtt_ms"] is None else str(hop["rtt_ms"]),
            hop.get("asn", "unknown"),
            hop.get("org", "unknown"),
        )
    if not report.data.get("hops"):
        table.add_row("-", "No hops captured", "-", "-", "-")
    console.print(table)


def _render_pcap_analyze(report: DiagnosticReport) -> None:
    """Display offline PCAP statistics as Rich tables."""

    file_info = report.data.get("file_info", {})
    metrics = report.data.get("metrics", {})

    summary = Table(title=f"PCAP Analysis ({file_info.get('name', report.target)})")
    summary.add_column("Metric", style="cyan")
    summary.add_column("Value", style="white")
    summary.add_row("Packet count", str(metrics.get("packet_count", 0)))
    summary.add_row("Byte count", str(metrics.get("byte_count", 0)))
    summary.add_row("File size", f"{file_info.get('size_kb', 0)} KB")
    console.print(summary)

    protocols = metrics.get("protocol_distribution", {})
    proto_table = Table(title="Protocol Distribution")
    proto_table.add_column("Protocol", style="magenta")
    proto_table.add_column("Packets", style="white")
    if protocols:
        for protocol, count in sorted(protocols.items(), key=lambda item: item[1], reverse=True):
            proto_table.add_row(str(protocol), str(count))
    else:
        proto_table.add_row("-", "0")
    console.print(proto_table)

    top_ips = metrics.get("top_ips", {})
    source_table = Table(title="Top Source IPs")
    source_table.add_column("IP", style="green")
    source_table.add_column("Packets", style="white")
    sources = top_ips.get("sources", {})
    if sources:
        for ip, count in sources.items():
            source_table.add_row(str(ip), str(count))
    else:
        source_table.add_row("-", "0")
    console.print(source_table)

    destination_table = Table(title="Top Destination IPs")
    destination_table.add_column("IP", style="green")
    destination_table.add_column("Packets", style="white")
    destinations = top_ips.get("destinations", {})
    if destinations:
        for ip, count in destinations.items():
            destination_table.add_row(str(ip), str(count))
    else:
        destination_table.add_row("-", "0")
    console.print(destination_table)


@app.command("quick-scan")
def quick_scan_command(
    target: str = typer.Argument(..., help="Hostname or IPv4 target."),
    count: int = typer.Option(4, "--count", min=1, max=20, help="ICMP probe count."),
    timeout: float = typer.Option(1.5, "--timeout", min=0.2, max=10.0, help="Per-probe timeout in seconds."),
    export: Path | None = typer.Option(None, "--export", help="Export path (.json)."),
) -> None:
    """Run DNS + ICMP + latency checks against a single target."""

    report = run_quick_scan(target=target, count=count, timeout=timeout)
    _render_quick_scan(report)
    _finalize(report, export)


@app.command("port-scan")
def port_scan_command(
    target: str = typer.Argument(..., help="IPv4 host, hostname, or CIDR subnet."),
    ports: str | None = typer.Option(None, "--ports", help="Comma/range list, e.g. 22,80,443,8000-8100."),
    timeout: float = typer.Option(0.7, "--timeout", min=0.05, max=10.0, help="Timeout per connect attempt."),
    concurrency: int = typer.Option(500, "--concurrency", min=1, max=5000, help="Concurrent TCP probes."),
    max_hosts: int = typer.Option(256, "--max-hosts", min=1, max=2048, help="Safety cap for subnet expansion."),
    export: Path | None = typer.Option(None, "--export", help="Export path (.json)."),
) -> None:
    """Run asynchronous TCP scans on common or user-defined ports."""

    report = run_port_scan(
        target=target,
        ports_expression=ports,
        timeout=timeout,
        concurrency=concurrency,
        max_hosts=max_hosts,
    )
    _render_port_scan(report)
    _finalize(report, export)


@app.command("local-discovery")
def local_discovery_command(
    network: str | None = typer.Argument(None, help="Target subnet CIDR, e.g. 192.168.1.0/24."),
    timeout: float = typer.Option(2.0, "--timeout", min=0.2, max=10.0, help="ARP response timeout."),
    export: Path | None = typer.Option(None, "--export", help="Export path (.json)."),
) -> None:
    """List devices on the local subnet using ARP broadcasts."""

    report = run_local_discovery(network=network, timeout=timeout)
    _render_local_discovery(report)
    _finalize(report, export)


@app.command("interface-monitor")
def interface_monitor_command(
    duration: float = typer.Option(10.0, "--duration", min=1.0, max=3600.0, help="Total monitoring duration."),
    interval: float = typer.Option(1.0, "--interval", min=0.2, max=60.0, help="Sampling interval."),
    iterations: int | None = typer.Option(None, "--iterations", min=1, help="Fixed number of sampling cycles."),
    include_idle: bool = typer.Option(False, "--include-idle", help="Include idle interfaces (0 bps)."),
    export: Path | None = typer.Option(None, "--export", help="Export path (.json)."),
) -> None:
    """Display live upload/download throughput for local interfaces."""

    latest_sample: dict[str, Any] = {"interfaces": []}
    refresh_rate = max(1, min(10, int(1 / interval) if interval <= 1 else 2))
    with Live(_build_interface_table(latest_sample), console=console, refresh_per_second=refresh_rate) as live:
        def on_sample(sample: dict[str, Any]) -> None:
            """Refresh the live throughput table each time a new sample is captured."""

            latest_sample.update(sample)
            live.update(_build_interface_table(sample))

        report = run_interface_monitor(
            duration=duration,
            interval=interval,
            iterations=iterations,
            include_idle=include_idle,
            on_sample=on_sample,
        )

    _render_interface_summary(report)
    _finalize(report, export)


@app.command("trace-diagnostic")
def trace_diagnostic_command(
    target: str = typer.Argument(..., help="Hostname or IPv4 target."),
    max_hops: int = typer.Option(30, "--max-hops", min=1, max=64, help="Maximum traceroute TTL."),
    timeout: float = typer.Option(2.0, "--timeout", min=0.2, max=10.0, help="Probe timeout."),
    export: Path | None = typer.Option(None, "--export", help="Export path (.json)."),
) -> None:
    """Run traceroute and enrich each hop with ASN ownership metadata."""

    report = run_trace_diagnostic(target=target, max_hops=max_hops, timeout=timeout)
    _render_trace_diagnostic(report)
    _finalize(report, export)


@app.command("pcap-analyze")
def pcap_analyze_command(
    file: Path = typer.Argument(..., help="Path to a .pcap or .pcapng file."),
    top: int = typer.Option(5, "--top", "-n", min=1, help="Number of top source/destination IPs to include."),
    export: Path | None = typer.Option(None, "--export", help="Export path (.json)."),
) -> None:
    """Analyze an offline packet capture file and display summary statistics."""

    with console.status(f"[cyan]Analyzing {file.name}..."):
        report = run_pcap_analyze(str(file), top_n=top)

    _render_pcap_analyze(report)
    _finalize(report, export)


def run() -> None:
    """Expose a callable entrypoint for packaging and tests."""

    _warn_if_unprivileged()
    app()


if __name__ == "__main__":
    run()
