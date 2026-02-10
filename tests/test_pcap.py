"""Unit tests for offline PCAP analyzer logic."""

from __future__ import annotations

from pathlib import Path

from scapy.all import Ether, IP, TCP, wrpcap

from netguardian_cli.diagnostics.pcap_analyze import run_pcap_analyze


def test_pcap_analysis_logic(tmp_path: Path) -> None:
    """Analyze a synthetic PCAP and verify expected traffic metrics."""

    pcap_file = tmp_path / "test.pcap"
    packet = Ether() / IP(src="1.1.1.1", dst="2.2.2.2") / TCP(sport=80, dport=443)
    wrpcap(str(pcap_file), [packet] * 10)

    report = run_pcap_analyze(str(pcap_file))
    assert report.status == "ok"
    assert report.data["metrics"]["packet_count"] == 10
    assert report.data["metrics"]["byte_count"] > 0
    assert report.data["metrics"]["protocol_distribution"]["TCP"] == 10
    assert "1.1.1.1" in report.data["metrics"]["top_ips"]["sources"]


def test_pcap_analysis_missing_file(tmp_path: Path) -> None:
    """A missing file path should return an error report."""

    missing_path = tmp_path / "missing.pcap"
    report = run_pcap_analyze(str(missing_path))
    assert report.status == "error"
    assert report.data["metrics"] == {}


def test_pcap_analysis_top_n_limit(tmp_path: Path) -> None:
    """Top-N option should limit the number of returned source/destination IPs."""

    pcap_file = tmp_path / "topn_test.pcap"
    packets = [
        Ether() / IP(src="10.0.0.1", dst="20.0.0.1") / TCP(sport=1000, dport=80),
        Ether() / IP(src="10.0.0.2", dst="20.0.0.2") / TCP(sport=1001, dport=80),
        Ether() / IP(src="10.0.0.3", dst="20.0.0.3") / TCP(sport=1002, dport=80),
    ]
    wrpcap(str(pcap_file), packets)

    report = run_pcap_analyze(str(pcap_file), top_n=2)
    sources = report.data["metrics"]["top_ips"]["sources"]
    destinations = report.data["metrics"]["top_ips"]["destinations"]

    assert report.status == "ok"
    assert report.data["metrics"]["top_limit"] == 2
    assert len(sources) == 2
    assert len(destinations) == 2
