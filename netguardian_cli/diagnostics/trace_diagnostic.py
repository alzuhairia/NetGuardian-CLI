"""Traceroute diagnostic enriched with ASN ownership metadata."""

from __future__ import annotations

from typing import Any
import ipaddress
import socket
import time

import requests
from scapy.all import ICMP, ICMPv6EchoRequest, IP, IPv6, sr1

from .base import DiagnosticReport, make_report, normalize_exception

ASN_API_TEMPLATE = "http://ip-api.com/json/{ip}?fields=status,message,as,org,isp,country,query"
DEFAULT_ASN_BUDGET = 40


def _parse_int_header(value: str | None) -> int | None:
    """Safely parse an integer HTTP header value."""

    if value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _is_public_ip(ip: str) -> bool:
    """Return True when an IP is globally routable and useful for ASN lookup."""

    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


class AsnResolver:
    """Resolve ASN metadata with cache and ip-api rate-limit awareness."""

    def __init__(self, timeout: float = 2.0, call_budget: int = DEFAULT_ASN_BUDGET) -> None:
        """Initialize resolver state for one traceroute execution."""

        self.timeout = max(0.5, float(timeout))
        self.call_budget = max(1, int(call_budget))
        self.cache: dict[str, dict[str, str]] = {}
        self.api_calls = 0
        self.cache_hits = 0
        self.rate_limited_until: float = 0.0
        self.rate_limit_triggered = False
        self.budget_exhausted = False
        self.session = requests.Session()

    def _default_local(self) -> dict[str, str]:
        """Build a standard metadata block for local/private addresses."""

        return {"asn": "N/A", "org": "Local/Private", "isp": "N/A", "country": "N/A"}

    def _default_unknown(self, error: str = "lookup unavailable") -> dict[str, str]:
        """Build a standard metadata block for failed remote lookups."""

        return {"asn": "unknown", "org": "unknown", "isp": "unknown", "country": "unknown", "error": error}

    def lookup(self, ip: str) -> dict[str, str]:
        """Resolve ASN details for one IP with caching, budget, and rate-limit checks."""

        if ip in self.cache:
            self.cache_hits += 1
            return self.cache[ip]

        if ip in {"*", "0.0.0.0", "127.0.0.1", "::1"} or not _is_public_ip(ip):
            result = self._default_local()
            self.cache[ip] = result
            return result

        now = time.time()
        if now < self.rate_limited_until:
            result = self._default_unknown("ip-api cooldown active")
            self.cache[ip] = result
            return result

        if self.api_calls >= self.call_budget:
            self.budget_exhausted = True
            result = self._default_unknown("asn lookup budget exhausted")
            self.cache[ip] = result
            return result

        try:
            response = self.session.get(ASN_API_TEMPLATE.format(ip=ip), timeout=self.timeout)
            self.api_calls += 1
        except requests.RequestException as exc:
            result = self._default_unknown(str(exc))
            self.cache[ip] = result
            return result

        remaining = _parse_int_header(response.headers.get("X-Rl"))
        retry_after = _parse_int_header(response.headers.get("X-Ttl"))
        if response.status_code == 429:
            self.rate_limit_triggered = True
            self.rate_limited_until = time.time() + float(retry_after or 60)
            result = self._default_unknown("ip-api rate limit reached")
            self.cache[ip] = result
            return result
        if remaining is not None and remaining <= 0:
            self.rate_limit_triggered = True
            self.rate_limited_until = time.time() + float(retry_after or 60)

        try:
            payload = response.json()
        except ValueError:
            result = self._default_unknown(f"invalid JSON response ({response.status_code})")
            self.cache[ip] = result
            return result

        if response.status_code != 200 or payload.get("status") != "success":
            message = payload.get("message") or f"http {response.status_code}"
            result = self._default_unknown(str(message))
            self.cache[ip] = result
            return result

        as_field = str(payload.get("as") or "unknown").strip()
        asn_token = as_field.split()[0] if as_field and as_field != "unknown" else "unknown"
        result = {
            "asn": asn_token,
            "org": str(payload.get("org") or "unknown"),
            "isp": str(payload.get("isp") or "unknown"),
            "country": str(payload.get("country") or "unknown"),
        }
        self.cache[ip] = result
        return result

    def warnings(self) -> list[str]:
        """Return accumulated non-fatal warnings from lookup behavior."""

        values: list[str] = []
        if self.rate_limit_triggered:
            values.append("ASN API rate limit reached. Some hops may be missing provider metadata.")
        if self.budget_exhausted:
            values.append("ASN lookup budget exhausted. Increase budget if richer hop metadata is required.")
        return values

    def summary(self) -> dict[str, Any]:
        """Expose lookup counters for export/diagnostics."""

        return {
            "api_calls": self.api_calls,
            "cache_hits": self.cache_hits,
            "cache_size": len(self.cache),
            "rate_limited": self.rate_limit_triggered,
            "lookup_budget": self.call_budget,
        }


def resolve_target_ip(target: str) -> tuple[str, int]:
    """Resolve a target to IP and return (ip, ip_version)."""

    try:
        ip_obj = ipaddress.ip_address(target)
        return str(ip_obj), ip_obj.version
    except ValueError:
        pass

    addrinfo = socket.getaddrinfo(target, None)
    for family, _, _, _, sockaddr in addrinfo:
        if family == socket.AF_INET:
            return str(sockaddr[0]), 4
    for family, _, _, _, sockaddr in addrinfo:
        if family == socket.AF_INET6:
            return str(sockaddr[0]), 6
    raise OSError(f"No usable IPv4/IPv6 address for target '{target}'.")


def traceroute_with_asn(
    target_ip: str,
    ip_version: int,
    resolver: AsnResolver,
    max_hops: int = 30,
    timeout: float = 2.0,
) -> list[dict[str, Any]]:
    """Run traceroute probes and enrich each responding hop with ASN metadata."""

    hops: list[dict[str, Any]] = []
    for ttl in range(1, max_hops + 1):
        started_at = time.perf_counter()
        probe = IP(dst=target_ip, ttl=ttl) / ICMP() if ip_version == 4 else IPv6(dst=target_ip, hlim=ttl) / ICMPv6EchoRequest()
        reply = sr1(probe, timeout=timeout, verbose=False)

        if reply is None:
            hops.append(
                {
                    "hop": ttl,
                    "ip": "*",
                    "rtt_ms": None,
                    "asn": "-",
                    "org": "timeout",
                    "isp": "-",
                    "country": "-",
                }
            )
            continue

        rtt_ms = (time.perf_counter() - started_at) * 1000
        hop_ip = reply.src
        asn_details = resolver.lookup(hop_ip)
        hops.append({"hop": ttl, "ip": hop_ip, "rtt_ms": round(rtt_ms, 2), **asn_details})

        if hop_ip == target_ip or (ip_version == 4 and getattr(reply, "type", None) == 0):
            break
    return hops


def run_trace_diagnostic(target: str, max_hops: int = 30, timeout: float = 2.0) -> DiagnosticReport:
    """Execute full traceroute diagnostics and return a normalized report."""

    started_at = time.perf_counter()
    errors: list[str] = []
    warnings: list[str] = []

    try:
        target_ip, ip_version = resolve_target_ip(target)
    except OSError as exc:
        return make_report(
            tool="trace-diagnostic",
            target=target,
            started_at=started_at,
            data={"resolved_ip": None, "hops": []},
            errors=[normalize_exception(exc)],
        )

    resolver = AsnResolver(timeout=min(timeout, 3.0), call_budget=DEFAULT_ASN_BUDGET)
    try:
        hops = traceroute_with_asn(
            target_ip=target_ip,
            ip_version=ip_version,
            resolver=resolver,
            max_hops=max_hops,
            timeout=timeout,
        )
    except Exception as exc:  # noqa: BLE001
        hops = []
        errors.append(normalize_exception(exc))

    if hops and hops[-1]["ip"] != target_ip:
        warnings.append("Destination not reached before max hop limit.")
    warnings.extend(resolver.warnings())

    data = {
        "resolved_ip": target_ip,
        "ip_version": ip_version,
        "max_hops": max_hops,
        "probe_timeout_seconds": timeout,
        "hop_count": len(hops),
        "hops": hops,
        "asn_lookup": resolver.summary(),
    }
    return make_report(
        tool="trace-diagnostic",
        target=target,
        started_at=started_at,
        data=data,
        errors=errors,
        warnings=warnings,
    )
