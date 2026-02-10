"""Local network discovery based on ARP broadcast requests."""

from __future__ import annotations

from typing import Any
import ipaddress
import socket
import time

import psutil
from scapy.all import ARP, Ether, conf, srp

from .base import DiagnosticReport, make_report, normalize_exception


def _active_interface_names() -> set[str]:
    """Return names of interfaces reported as 'up' by the operating system."""

    active: set[str] = set()
    for interface, stats in psutil.net_if_stats().items():
        if stats.isup:
            active.add(interface)
    return active


def _iter_candidate_interfaces() -> list[tuple[str, str, str]]:
    """Build candidate interface tuples as (name, ip, netmask) for CIDR detection."""

    candidates: list[tuple[str, str, str]] = []
    active = _active_interface_names()
    for interface, addresses in psutil.net_if_addrs().items():
        for address in addresses:
            if address.family != socket.AF_INET or not address.netmask:
                continue
            candidates.append((interface, address.address, address.netmask))

    # Prefer active interfaces first because down adapters may have stale values.
    candidates.sort(key=lambda item: 0 if item[0] in active else 1)
    return candidates


def _normalize_interface_name(raw_iface: Any) -> str | None:
    """Normalize route-table interface values into a psutil-compatible interface name."""

    if raw_iface is None:
        return None
    if isinstance(raw_iface, str):
        return raw_iface

    for attribute in ("network_name", "name", "description", "dev", "ifname"):
        value = getattr(raw_iface, attribute, None)
        if isinstance(value, str) and value.strip():
            return value.strip()

    text = str(raw_iface).strip()
    return text if text else None


def _network_from_interface_name(interface_name: str) -> str | None:
    """Return IPv4 CIDR for one interface name by using psutil IP/netmask data."""

    interface_map = psutil.net_if_addrs()
    candidates: list[str]
    if interface_name in interface_map:
        candidates = [interface_name]
    else:
        lowered = interface_name.casefold()
        candidates = [name for name in interface_map if name.casefold() == lowered]

    for candidate in candidates:
        for addr in interface_map.get(candidate, []):
            if addr.family != socket.AF_INET or not addr.netmask:
                continue
            try:
                iface = ipaddress.IPv4Interface(f"{addr.address}/{addr.netmask}")
            except ValueError:
                continue
            if iface.ip.is_loopback or iface.ip.is_link_local:
                continue
            return str(iface.network)
    return None


def get_default_gateway_network() -> str | None:
    """Get the IPv4 network tied to the system default route interface."""

    try:
        route = conf.route.route("0.0.0.0")
    except Exception:  # noqa: BLE001
        return None

    if not route:
        return None
    iface_name = _normalize_interface_name(route[0] if len(route) > 0 else None)
    if not iface_name:
        return None

    return _network_from_interface_name(iface_name)


def guess_local_network(default_cidr: str = "192.168.1.0/24") -> str:
    """Best-effort detection of a private local IPv4 CIDR from host interfaces."""

    gateway_network = get_default_gateway_network()
    if gateway_network:
        return gateway_network

    for _, ip_addr, netmask in _iter_candidate_interfaces():
        try:
            iface = ipaddress.IPv4Interface(f"{ip_addr}/{netmask}")
        except ValueError:
            continue

        # Skip loopback and APIPA link-local ranges because they are not useful scan targets.
        if iface.ip.is_loopback or iface.ip.is_link_local:
            continue
        if iface.ip.is_private:
            return str(iface.network)
    return default_cidr


def discover_devices(network: str, timeout: float = 2.0) -> list[dict[str, Any]]:
    """Broadcast an ARP request and return all responders on the target subnet."""

    packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=network)
    answered, _ = srp(packet, timeout=timeout, verbose=False)
    devices: list[dict[str, Any]] = []
    for _, response in answered:
        devices.append({"ip": response.psrc, "mac": response.hwsrc})
    devices.sort(key=lambda entry: ipaddress.ip_address(entry["ip"]))
    return devices


def run_local_discovery(
    network_range: str | None = None,
    timeout: float = 2.0,
    network: str | None = None,
) -> DiagnosticReport:
    """Perform ARP discovery on a subnet and return a normalized DiagnosticReport."""

    started_at = time.perf_counter()
    messages: list[str] = []
    errors: list[str] = []
    selected_network = network_range or network or guess_local_network()

    try:
        devices = discover_devices(selected_network, timeout=timeout)
        messages.append(f"ARP discovery completed: {len(devices)} device(s) found.")
    except PermissionError as exc:
        devices = []
        errors.append(normalize_exception(exc))
    except Exception as exc:  # noqa: BLE001
        devices = []
        errors.append(normalize_exception(exc))

    data = {"network": selected_network, "timeout_seconds": timeout, "device_count": len(devices), "devices": devices}
    return make_report(
        tool="local-discovery",
        target=selected_network,
        started_at=started_at,
        data=data,
        messages=messages,
        errors=errors,
    )
