"""Unit tests for traceroute ASN enrichment logic with HTTP mocking."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

from netguardian_cli.diagnostics.trace_diagnostic import AsnResolver


def test_asn_resolver_caching_and_mocking() -> None:
    """Resolver should parse ASN once and use cache for repeated IP lookups."""

    resolver = AsnResolver(timeout=2.0, call_budget=10)
    target_ip = "8.8.8.8"

    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.headers = {}
    mock_response.json.return_value = {
        "status": "success",
        "as": "AS15169 Google LLC",
        "org": "Google",
    }

    with patch.object(resolver.session, "get", return_value=mock_response) as mock_get:
        info1 = resolver.lookup(target_ip)
        assert info1["asn"] == "AS15169"
        assert info1["org"] == "Google"
        assert mock_get.call_count == 1

        info2 = resolver.lookup(target_ip)
        assert info2["asn"] == "AS15169"
        assert info2["org"] == "Google"
        assert mock_get.call_count == 1
        assert resolver.cache_hits == 1


def test_asn_resolver_private_ip_skips_http() -> None:
    """Private/local IPs should be resolved locally without external API calls."""

    resolver = AsnResolver(timeout=2.0, call_budget=10)

    with patch.object(resolver.session, "get") as mock_get:
        info = resolver.lookup("192.168.1.1")
        assert info["asn"] == "N/A"
        assert info["org"] == "Local/Private"
        mock_get.assert_not_called()
