"""Runtime capability detection.

The scanner must never pretend a discovery method ran. Each capability is
probed once per scan and reported in the scan metadata, so the UI can say
"ARP unavailable on this host" instead of silently returning fewer devices.
"""
from __future__ import annotations

import shutil
import socket
import sys
from typing import Dict, List

from config import settings
from scanner.models import Capability


def _multicast_capability() -> Capability:
    """Can we open a UDP socket suitable for multicast discovery?

    Binding to port 0 and setting the multicast TTL is enough to know; we do
    not send anything here.
    """
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        sock.bind(("", 0))
        return Capability("udp_multicast", True, "UDP multicast sockets available")
    except OSError as exc:
        return Capability("udp_multicast", False, f"Multicast socket unavailable: {exc}")
    finally:
        if sock is not None:
            sock.close()


def _mdns_capability() -> Capability:
    """mDNS needs to receive on port 5353.

    Binding with SO_REUSEADDR usually succeeds even when a system responder
    (Bonjour, avahi) holds the port; if it does not, we fall back to an
    ephemeral source port, which still works for one-shot queries.
    """
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            except OSError:
                pass
        sock.bind(("", 0))
        return Capability("mdns", True, "mDNS queries available (ephemeral source port)")
    except OSError as exc:
        return Capability("mdns", False, f"Cannot open mDNS socket: {exc}")
    finally:
        if sock is not None:
            sock.close()


def _arp_capability() -> Capability:
    """ARP table reading depends on an external binary being present."""
    if sys.platform.startswith("win"):
        binary = shutil.which("arp")
        if binary:
            return Capability("arp", True, "Reading ARP cache via arp -a")
        return Capability("arp", False, "arp.exe not found on PATH")

    for candidate, detail in (("ip", "ip neigh"), ("arp", "arp -a")):
        if shutil.which(candidate):
            return Capability("arp", True, f"Reading ARP cache via {detail}")
    return Capability("arp", False, "Neither 'ip' nor 'arp' found on PATH")


def _icmp_capability() -> Capability:
    if shutil.which("ping"):
        return Capability("icmp", True, "ICMP echo via system ping")
    return Capability("icmp", False, "ping binary not found on PATH")


def _nmap_capability() -> Capability:
    if not settings.enable_nmap:
        return Capability("nmap", False, "Disabled via ENABLE_NMAP=false")
    path = shutil.which("nmap")
    if path:
        return Capability("nmap", True, f"Optional service-detection enrichment via {path}")
    return Capability("nmap", False, "nmap not installed (optional; scan works without it)")


def detect_capabilities() -> Dict[str, Capability]:
    """Probe every capability the scanner can make use of."""
    multicast = _multicast_capability()
    udp_enabled = settings.enable_udp_discovery

    def gated(name: str, detail: str) -> Capability:
        if not udp_enabled:
            return Capability(name, False, "Disabled via ENABLE_UDP_DISCOVERY=false")
        if not multicast.available:
            return Capability(name, False, multicast.detail)
        return Capability(name, True, detail)

    capabilities: List[Capability] = [
        _arp_capability(),
        _icmp_capability(),
        Capability("tcp", True, "TCP connect scanning always available"),
        _nmap_capability(),
        multicast,
        gated("onvif", "ONVIF WS-Discovery probe on UDP 3702"),
        gated("ssdp", "SSDP M-SEARCH on UDP 1900"),
    ]

    mdns = _mdns_capability()
    if not udp_enabled:
        mdns = Capability("mdns", False, "Disabled via ENABLE_UDP_DISCOVERY=false")
    elif not multicast.available:
        mdns = Capability("mdns", False, multicast.detail)
    capabilities.append(mdns)

    return {cap.name: cap for cap in capabilities}
