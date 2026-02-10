"""Shared models and reporting utilities for diagnostic commands."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable
import json
import time

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

console = Console()


@dataclass(slots=True)
class DiagnosticReport:
    """Represent one diagnostic result with status, payload, messages, and timestamp."""

    status: str
    data: dict[str, Any]
    messages: list[str] = field(default_factory=list)
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    tool: str = "diagnostic"
    target: str = "n/a"
    duration_ms: int | None = None


def now_utc_iso() -> str:
    """Return the current UTC timestamp in ISO-8601 format."""

    return datetime.now(timezone.utc).isoformat()


def elapsed_ms(started_at: float) -> int:
    """Convert a performance-counter delta to integer milliseconds."""

    return int((time.perf_counter() - started_at) * 1000)


def normalize_exception(exc: Exception) -> str:
    """Map low-level exceptions to clear operator-facing error messages."""

    raw_message = str(exc).strip() or exc.__class__.__name__
    permission_tokens = ("operation not permitted", "permission denied", "winerror 10013")
    if isinstance(exc, PermissionError) or any(token in raw_message.lower() for token in permission_tokens):
        return "Raw socket access denied. Run terminal as Administrator/root for Scapy features."
    return raw_message


def _tag_message(message: str, level: str) -> str:
    """Attach a normalized severity prefix to one message."""

    return f"[{level}] {message.strip()}"


def make_report(
    *,
    tool: str = "diagnostic",
    target: str = "n/a",
    started_at: float | None = None,
    data: dict[str, Any] | None = None,
    messages: Iterable[str] | None = None,
    errors: Iterable[str] | None = None,
    warnings: Iterable[str] | None = None,
    status: str | None = None,
) -> DiagnosticReport:
    """Build a report while keeping compatibility with previous error/warning inputs."""

    merged_messages: list[str] = []
    for message in messages or []:
        if message:
            merged_messages.append(str(message))
    for warning in warnings or []:
        if warning:
            merged_messages.append(_tag_message(str(warning), "warning"))
    for error in errors or []:
        if error:
            merged_messages.append(_tag_message(str(error), "error"))

    derived_status = status
    if derived_status is None:
        has_error = any(message.lower().startswith("[error]") for message in merged_messages)
        derived_status = "error" if has_error else "ok"

    duration = elapsed_ms(started_at) if started_at is not None else None
    return DiagnosticReport(
        status=derived_status,
        data=data or {},
        messages=merged_messages,
        timestamp=now_utc_iso(),
        tool=tool,
        target=target,
        duration_ms=duration,
    )


def report_to_dict(report: DiagnosticReport) -> dict[str, Any]:
    """Serialize a report into plain JSON-compatible primitives."""

    return asdict(report)


def report_to_json(report: DiagnosticReport, indent: int = 2) -> str:
    """Render a diagnostic report as JSON text."""

    return json.dumps(report_to_dict(report), indent=indent, sort_keys=False)


def export_report(report: DiagnosticReport, destination: Path | str | None) -> Path | None:
    """Persist a report to JSON on disk."""

    if destination is None:
        return None

    path = Path(destination)
    if path.suffix.lower() != ".json":
        raise ValueError("Unsupported export format. Use a .json file extension.")

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(report_to_json(report), encoding="utf-8")
    return path


def print_report_header(report: DiagnosticReport) -> None:
    """Display high-level report metadata in a Rich table."""

    table = Table(title=f"NetGuardian :: {report.tool}")
    table.add_column("Field", style="cyan", no_wrap=True)
    table.add_column("Value", style="white")
    table.add_row("Target", report.target)
    table.add_row("Timestamp (UTC)", report.timestamp)
    table.add_row("Status", report.status)
    if report.duration_ms is not None:
        table.add_row("Duration", f"{report.duration_ms} ms")
    console.print(table)


def print_report_messages(report: DiagnosticReport) -> None:
    """Display report messages grouped by severity tags."""

    info_messages: list[str] = []
    warning_messages: list[str] = []
    error_messages: list[str] = []
    for message in report.messages:
        normalized = message.strip()
        lowered = normalized.lower()
        if lowered.startswith("[error]"):
            error_messages.append(normalized[7:].strip())
        elif lowered.startswith("[warning]"):
            warning_messages.append(normalized[9:].strip())
        else:
            info_messages.append(normalized)

    if info_messages:
        console.print(Panel("\n".join(f"- {message}" for message in info_messages), title="Messages", style="cyan"))
    if warning_messages:
        console.print(
            Panel("\n".join(f"- {message}" for message in warning_messages), title="Warnings", style="yellow")
        )
    if error_messages:
        console.print(Panel("\n".join(f"- {message}" for message in error_messages), title="Errors", style="red"))
