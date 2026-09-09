"""Local interface enumeration, subnet auto-detection and target validation.

The previous implementation hardcoded ``192.168.1.0/24`` and accepted an
``interface`` parameter it never used. Everything here is real: interfaces are
enumerated from the OS, the scan CIDR is derived from the chosen interface's
address and netmask, and targets are validated against private ranges before
any packet is sent.
"""
from __future__ import annotations

import ipaddress
import logging
import socket
import subprocess
import sys
from dataclasses import dataclass
from typing import List, Optional, Tuple

try:  # pragma: no cover - exercised implicitly by the availability branch
    import psutil
except ImportError:  # pragma: no cover
    psutil = None  # type: ignore[assignment]

from config import settings

logger = logging.getLogger(__name__)

# Ranges we are willing to scan by default. Scanning anything else turns this
# tool into an internet port-scanning proxy, so it is opt-in only.
PRIVATE_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),   # link-local
    ipaddress.ip_network("100.64.0.0/10"),    # CGNAT, common on ISP routers
    ipaddress.ip_network("127.0.0.0/8"),      # loopback, useful for tests
]


class TargetValidationError(ValueError):
    """Raised when a requested scan target is unsafe or malformed."""


@dataclass
class InterfaceInfo:
    name: str
    ip: str
    netmask: str
    cidr: str
    is_loopback: bool = False

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "ip": self.ip,
            "netmask": self.netmask,
            "cidr": self.cidr,
            "is_loopback": self.is_loopback,
        }


def _cidr_from(ip: str, netmask: str) -> Optional[str]:
    try:
        network = ipaddress.ip_network(f"{ip}/{netmask}", strict=False)
    except ValueError:
        return None
    return str(network)


def list_interfaces() -> List[InterfaceInfo]:
    """Enumerate IPv4 interfaces that are up and have a usable address."""
    if psutil is None:
        return _list_interfaces_fallback()

    interfaces: List[InterfaceInfo] = []
    try:
        addresses = psutil.net_if_addrs()
        stats = psutil.net_if_stats()
    except Exception as exc:  # pragma: no cover - platform dependent
        logger.warning("psutil interface enumeration failed: %s", exc)
        return _list_interfaces_fallback()

    for name, addr_list in addresses.items():
        stat = stats.get(name)
        if stat is not None and not stat.isup:
            continue
        for addr in addr_list:
            if addr.family != socket.AF_INET or not addr.address or not addr.netmask:
                continue
            cidr = _cidr_from(addr.address, addr.netmask)
            if not cidr:
                continue
            interfaces.append(
                InterfaceInfo(
                    name=name,
                    ip=addr.address,
                    netmask=addr.netmask,
                    cidr=cidr,
                    is_loopback=addr.address.startswith("127."),
                )
            )
    return interfaces


def _list_interfaces_fallback() -> List[InterfaceInfo]:
    """Best-effort interface discovery when psutil is unavailable.

    Only finds the primary interface, and assumes a /24 because the netmask
    is not observable this way. Reported honestly via the interface name.
    """
    ip = _primary_local_ip()
    if not ip:
        return []
    cidr = _cidr_from(ip, "255.255.255.0")
    if not cidr:
        return []
    return [InterfaceInfo(name="primary", ip=ip, netmask="255.255.255.0", cidr=cidr)]


def _primary_local_ip() -> Optional[str]:
    """The address the OS would use to reach the internet.

    Uses a UDP socket, which selects a route without sending any packets.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(0.5)
        sock.connect(("8.8.8.8", 80))
        return sock.getsockname()[0]
    except OSError:
        return None
    finally:
        sock.close()


def detect_default_interface() -> Optional[InterfaceInfo]:
    """Pick the interface that owns the OS default route.

    Falls back to the first non-loopback private interface.
    """
    interfaces = [iface for iface in list_interfaces() if not iface.is_loopback]
    if not interfaces:
        return None

    primary_ip = _primary_local_ip()
    if primary_ip:
        for iface in interfaces:
            if iface.ip == primary_ip:
                return iface

    # Prefer an RFC1918 address over anything else (e.g. link-local).
    for iface in interfaces:
        if is_private_address(iface.ip) and not iface.ip.startswith("169.254."):
            return iface
    return interfaces[0]


def resolve_interface(name: Optional[str]) -> Tuple[Optional[InterfaceInfo], Optional[str]]:
    """Resolve an interface by name.

    Returns ``(interface, error)``. ``name`` may be ``None`` or ``"auto"`` to
    request auto-detection.
    """
    if not name or name.strip().lower() in {"auto", "", "default"}:
        iface = detect_default_interface()
        if iface is None:
            return None, "No usable IPv4 interface detected on this host"
        return iface, None

    wanted = name.strip()
    interfaces = list_interfaces()
    for iface in interfaces:
        if iface.name == wanted:
            return iface, None
    # Allow selecting an interface by its IP address too.
    for iface in interfaces:
        if iface.ip == wanted:
            return iface, None

    available = ", ".join(sorted({iface.name for iface in interfaces})) or "none"
    return None, f"Unknown interface '{wanted}'. Available: {available}"


def detect_gateway() -> Optional[str]:
    """Best-effort default gateway lookup.

    Used only as a classification hint (a device at the gateway address is
    almost certainly a router), never for scanning decisions.
    """
    try:
        if sys.platform.startswith("win"):
            result = subprocess.run(
                ["route", "print", "-4", "0.0.0.0"],
                capture_output=True, text=True, timeout=5, check=False,
            )
            for line in result.stdout.splitlines():
                parts = line.split()
                if len(parts) >= 3 and parts[0] == "0.0.0.0":
                    candidate = parts[2]
                    if is_valid_ipv4(candidate) and candidate != "0.0.0.0":
                        return candidate
        else:
            result = subprocess.run(
                ["ip", "route", "show", "default"],
                capture_output=True, text=True, timeout=5, check=False,
            )
            parts = result.stdout.split()
            if "via" in parts:
                candidate = parts[parts.index("via") + 1]
                if is_valid_ipv4(candidate):
                    return candidate
    except (FileNotFoundError, subprocess.TimeoutExpired, IndexError, OSError):
        return None
    return None


def is_valid_ipv4(value: str) -> bool:
    try:
        ipaddress.IPv4Address(value)
        return True
    except ipaddress.AddressValueError:
        return False


def is_private_address(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return any(address in network for network in PRIVATE_NETWORKS)


def is_private_network(network: ipaddress.IPv4Network) -> bool:
    return any(network.subnet_of(allowed) for allowed in PRIVATE_NETWORKS if allowed.version == 4)


def validate_subnet(subnet: Optional[str]) -> ipaddress.IPv4Network:
    """Parse and safety-check a scan target.

    Rejects malformed CIDRs, oversized ranges, and (unless explicitly
    enabled) anything outside private/link-local space.
    """
    if subnet is None or not str(subnet).strip():
        raise TargetValidationError("A subnet is required")

    raw = str(subnet).strip()
    try:
        network = ipaddress.ip_network(raw, strict=False)
    except ValueError as exc:
        raise TargetValidationError(f"Invalid subnet '{raw}': {exc}") from exc

    if network.version != 4:
        raise TargetValidationError("Only IPv4 subnets are supported")

    host_count = network.num_addresses if network.prefixlen >= 31 else len(list(network.hosts()))
    if host_count > settings.max_hosts_per_scan:
        raise TargetValidationError(
            f"Subnet {network} contains {host_count} hosts, above the limit of "
            f"{settings.max_hosts_per_scan}. Use a smaller prefix."
        )

    if not settings.allow_public_subnets and not is_private_network(network):
        raise TargetValidationError(
            f"Refusing to scan {network}: only private/link-local ranges are permitted "
            "(10/8, 172.16/12, 192.168/16, 169.254/16, 100.64/10, 127/8). "
            "Set ALLOW_PUBLIC_SUBNETS=true only if you are authorised to scan the target."
        )

    return network


def hosts_for(network: ipaddress.IPv4Network) -> List[str]:
    """Addresses to probe within a network.

    /31 and /32 have no 'host' addresses in the usual sense, so the network
    addresses themselves are used.
    """
    if network.prefixlen >= 31:
        return [str(addr) for addr in network]
    return [str(addr) for addr in network.hosts()]


def default_subnet() -> Optional[str]:
    """The local LAN CIDR, or None if no interface could be detected."""
    iface = detect_default_interface()
    return iface.cidr if iface else None
