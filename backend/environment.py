"""Deployment environment detection.

The cloud backend must never present a scan of its own datacenter subnet as if
it were the user's home network. This module answers one question honestly:
*can this process actually reach a LAN worth scanning?*

Detection order:

1. Explicit ``DEPLOYMENT_MODE=local|cloud`` always wins.
2. PaaS environment variables (RENDER, DYNO, K_SERVICE, ...) mean cloud.
3. Network shape: a container gets a /32 address and has no ARP/ICMP tooling,
   which is nothing like a real LAN.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import List, Optional

from config import looks_like_cloud_host, settings
from scanner import net
from scanner.capabilities import detect_capabilities

MODE_LOCAL = "local"
MODE_CLOUD = "cloud"


@dataclass
class EnvironmentInfo:
    mode: str
    can_scan_lan: bool
    reason: str
    detected_subnet: Optional[str] = None
    default_interface: Optional[str] = None
    local_ip: Optional[str] = None
    gateway: Optional[str] = None
    host_count: int = 0
    unavailable_capabilities: List[dict] = None  # type: ignore[assignment]

    def to_dict(self) -> dict:
        return {
            "mode": self.mode,
            "can_scan_lan": self.can_scan_lan,
            "reason": self.reason,
            "detected_subnet": self.detected_subnet,
            "default_interface": self.default_interface,
            "local_ip": self.local_ip,
            "gateway": self.gateway,
            "host_count": self.host_count,
            "unavailable_capabilities": self.unavailable_capabilities or [],
        }


def _network_shape() -> tuple[Optional[net.InterfaceInfo], int]:
    interface = net.detect_default_interface()
    if interface is None:
        return None, 0
    try:
        network = ipaddress.ip_network(interface.cidr, strict=False)
    except ValueError:
        return interface, 0
    return interface, len(net.hosts_for(network))


def describe() -> EnvironmentInfo:
    """Report what this host can actually do."""
    interface, host_count = _network_shape()
    capabilities = detect_capabilities()
    unavailable = [
        cap.to_dict() for cap in capabilities.values()
        if not cap.available and cap.name in {"arp", "icmp"}
    ]

    common = {
        "detected_subnet": interface.cidr if interface else None,
        "default_interface": interface.name if interface else None,
        "local_ip": interface.ip if interface else None,
        "gateway": net.detect_gateway(),
        "host_count": host_count,
        "unavailable_capabilities": unavailable,
    }

    configured = settings.deployment_mode
    if configured == MODE_CLOUD:
        return EnvironmentInfo(
            mode=MODE_CLOUD,
            can_scan_lan=False,
            reason="Configured as a cloud deployment (DEPLOYMENT_MODE=cloud).",
            **common,
        )
    if configured == MODE_LOCAL:
        return EnvironmentInfo(
            mode=MODE_LOCAL,
            can_scan_lan=True,
            reason="Configured as a local deployment (DEPLOYMENT_MODE=local).",
            **common,
        )

    # --- auto-detection ---
    if looks_like_cloud_host():
        return EnvironmentInfo(
            mode=MODE_CLOUD,
            can_scan_lan=False,
            reason=(
                "Running in a hosted environment. This server sits in the provider's "
                "datacenter, not on your Wi-Fi, so it has no route to your local devices."
            ),
            **common,
        )

    if interface is None:
        return EnvironmentInfo(
            mode=MODE_CLOUD,
            can_scan_lan=False,
            reason="No usable IPv4 network interface was detected on this host.",
            **common,
        )

    # A container is handed a /32: its "network" is itself and nothing else.
    if host_count <= 1:
        return EnvironmentInfo(
            mode=MODE_CLOUD,
            can_scan_lan=False,
            reason=(
                f"The only network on this host is {interface.cidr}, which contains no "
                "other addresses. That is characteristic of a cloud container rather "
                "than a LAN."
            ),
            **common,
        )

    # No ARP and no ICMP tooling is another strong container signal.
    if len(unavailable) >= 2:
        return EnvironmentInfo(
            mode=MODE_CLOUD,
            can_scan_lan=False,
            reason=(
                "Neither ARP nor ICMP tooling is available on this host, which means "
                "it cannot perform LAN discovery."
            ),
            **common,
        )

    return EnvironmentInfo(
        mode=MODE_LOCAL,
        can_scan_lan=True,
        reason=f"Running on {interface.cidr} via {interface.name}.",
        **common,
    )
