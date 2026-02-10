"""Unit tests for core diagnostic logic that does not require raw-socket privileges."""

from __future__ import annotations

import pytest

from netguardian_cli.diagnostics.interface_monitor import _collect_sample, calculate_bps
from netguardian_cli.diagnostics.port_scanner import parse_ports


def test_parse_ports_valid() -> None:
    """Validate simple and range-based TCP port expressions."""

    assert parse_ports("80,443") == [80, 443]
    assert parse_ports("8000-8002") == [8000, 8001, 8002]
    assert parse_ports("22,80-81") == [22, 80, 81]


def test_parse_ports_invalid() -> None:
    """Invalid expressions should raise ValueError."""

    with pytest.raises(ValueError):
        parse_ports("abc-def")


def test_calculate_bps_delta() -> None:
    """Validate upload/download conversion to bits-per-second."""

    previous = (1000, 2000)
    current = (2000, 4000)
    upload_bps, download_bps = calculate_bps(previous, current, interval=1)

    assert upload_bps == 8000
    assert download_bps == 16000


def test_collect_sample_filters_idle_interfaces() -> None:
    """Idle interfaces should be hidden unless include_idle=True."""

    previous = {"eth0": (1000, 1000), "lo": (500, 500)}
    current = {"eth0": (2000, 3000), "lo": (500, 500)}

    sample_without_idle = _collect_sample(previous, current, interval=1, include_idle=False)
    names_without_idle = [entry["interface"] for entry in sample_without_idle["interfaces"]]
    assert names_without_idle == ["eth0"]

    sample_with_idle = _collect_sample(previous, current, interval=1, include_idle=True)
    names_with_idle = [entry["interface"] for entry in sample_with_idle["interfaces"]]
    assert names_with_idle == ["eth0", "lo"]
