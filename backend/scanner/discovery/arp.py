"""Layer A - ARP cache discovery.

Reads the OS neighbour table. This finds devices that refuse ICMP and expose
no TCP ports, which is exactly the population the old scanner dropped.

Note on ordering: the ARP cache only holds entries for hosts we have recently
talked to, so the engine reads it both before (pre-existing neighbours) and
after (hosts warmed by our own probes) the active sweep.
"""
from __future__ import annotations

import ipaddress
import logging
import re
import subprocess
import sys
from typing import Dict, List, Optional

from scanner.fingerprinting.oui import is_randomized_mac, normalize_mac
from scanner.models import DiscoverySource, Observation

logger = logging.getLogger(__name__)

# "  192.168.1.10          aa-bb-cc-dd-ee-ff     dynamic"
_WINDOWS_ROW = re.compile(
    r"^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})\s+(\w+)",
    re.MULTILINE,
)
# "? (192.168.1.10) at aa:bb:cc:dd:ee:ff [ether] on eth0"
_UNIX_ROW = re.compile(
    r"\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})"
    r"(?:.*?on\s+(\S+))?",
    re.MULTILINE,
)
# "192.168.1.10 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE"
_IP_NEIGH_ROW = re.compile(
    r"^(\d+\.\d+\.\d+\.\d+)\s+dev\s+(\S+)\s+lladdr\s+"
    r"([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})",
    re.MULTILINE,
)

# Multicast and broadcast entries clutter the Windows ARP table and are not
# devices. 224.0.0.0/4 covers multicast; the all-ones address is broadcast.
_MULTICAST = ipaddress.ip_network("224.0.0.0/4")


def _run(command: List[str]) -> Optional[str]:
    try:
        result = subprocess.run(
            command, capture_output=True, text=True, timeout=10, check=False
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
        logger.debug("ARP command %s failed: %s", command[0], exc)
        return None
    return result.stdout or None


def _is_device_address(ip: str) -> bool:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if address in _MULTICAST:
        return False
    if address.is_unspecified or str(address).endswith(".255"):
        return False
    return True


def parse_arp_output(output: str) -> Dict[str, Dict[str, Optional[str]]]:
    """Parse ARP output from any supported platform.

    Returns ``{ip: {"mac": ..., "interface": ...}}``. Exposed separately from
    the subprocess call so it can be unit-tested against captured output.
    """
    entries: Dict[str, Dict[str, Optional[str]]] = {}

    for ip, mac, state in _WINDOWS_ROW.findall(output):
        if state.lower() == "invalid" or not _is_device_address(ip):
            continue
        entries[ip] = {"mac": normalize_mac(mac), "interface": None}

    for ip, mac, iface in _UNIX_ROW.findall(output):
        if not _is_device_address(ip):
            continue
        entries[ip] = {"mac": normalize_mac(mac), "interface": iface or None}

    for ip, iface, mac in _IP_NEIGH_ROW.findall(output):
        if not _is_device_address(ip):
            continue
        entries[ip] = {"mac": normalize_mac(mac), "interface": iface or None}

    return {ip: data for ip, data in entries.items() if data["mac"]}


def read_arp_table() -> Dict[str, Dict[str, Optional[str]]]:
    """Read the neighbour table using whichever tool this OS provides."""
    if sys.platform.startswith("win"):
        output = _run(["arp", "-a"])
    else:
        output = _run(["ip", "neigh", "show"]) or _run(["arp", "-an"])

    if not output:
        return {}
    return parse_arp_output(output)


def discover(network: ipaddress.IPv4Network) -> List[Observation]:
    """ARP observations for addresses inside the target network."""
    observations: List[Observation] = []
    for ip, data in read_arp_table().items():
        try:
            if ipaddress.ip_address(ip) not in network:
                continue
        except ValueError:
            continue

        mac = data.get("mac")
        observations.append(
            Observation(
                ip=ip,
                source=DiscoverySource.ARP,
                mac=mac,
                interface=data.get("interface"),
                alive=True,
                protocol_data={"arp": {"mac": mac, "interface": data.get("interface")}},
            )
        )
        if mac and is_randomized_mac(mac):
            # Recorded so the UI can explain why no vendor is shown.
            observations[-1].protocol_data["arp"]["randomized"] = True

    return observations
