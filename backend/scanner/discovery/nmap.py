"""Optional nmap enrichment.

The key change from the original design: nmap no longer *replaces* the scan.
It emits ``Observation`` objects like every other layer and they go through
the same correlator, so installing or removing nmap changes how much detail
a scan carries but never which devices are found or how they are classified.

If nmap is missing, times out or errors, the scan proceeds unaffected.
"""
from __future__ import annotations

import asyncio
import logging
import shutil
import subprocess
import xml.etree.ElementTree as ET
from typing import List, Optional

from config import PORT_LABELS, settings
from scanner.fingerprinting.oui import normalize_mac
from scanner.models import (
    DiscoverySource,
    Observation,
    PortState,
    ServiceInfo,
)

logger = logging.getLogger(__name__)


def is_available() -> bool:
    return settings.enable_nmap and shutil.which("nmap") is not None


def parse_nmap_xml(xml_text: str) -> List[Observation]:
    """Convert nmap XML output into observations.

    Pure function so it can be tested against captured nmap output.
    """
    observations: List[Observation] = []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        logger.warning("Could not parse nmap XML: %s", exc)
        return observations

    for host in root.findall("host"):
        status = host.find("status")
        if status is not None and status.attrib.get("state") != "up":
            continue

        address_el = host.find("address[@addrtype='ipv4']")
        if address_el is None:
            continue
        ip = address_el.attrib.get("addr")
        if not ip:
            continue

        mac_el = host.find("address[@addrtype='mac']")
        mac = normalize_mac(mac_el.attrib.get("addr")) if mac_el is not None else None
        vendor = mac_el.attrib.get("vendor") if mac_el is not None else None

        hostname_el = host.find("hostnames/hostname")
        hostname = hostname_el.attrib.get("name") if hostname_el is not None else None

        open_ports: List[int] = []
        port_states = {}
        services: List[ServiceInfo] = []

        for port_el in host.findall("ports/port"):
            state_el = port_el.find("state")
            state_name = state_el.attrib.get("state") if state_el is not None else None
            try:
                port = int(port_el.attrib["portid"])
            except (KeyError, ValueError):
                continue

            if state_name == "open":
                port_states[port] = PortState.OPEN
                open_ports.append(port)
            elif state_name == "closed":
                port_states[port] = PortState.CLOSED
                continue
            elif state_name == "filtered":
                port_states[port] = PortState.FILTERED
                continue
            else:
                continue

            service_el = port_el.find("service")
            if service_el is None:
                services.append(
                    ServiceInfo(port=port, service=PORT_LABELS.get(port, "unknown"))
                )
                continue

            notes = []
            extrainfo = service_el.attrib.get("extrainfo")
            if extrainfo:
                notes.append(f"Extra: {extrainfo}")

            services.append(
                ServiceInfo(
                    port=port,
                    protocol=port_el.attrib.get("protocol", "tcp"),
                    service=service_el.attrib.get("name") or PORT_LABELS.get(port, "unknown"),
                    state=PortState.OPEN,
                    product=service_el.attrib.get("product"),
                    version=service_el.attrib.get("version"),
                    banner=service_el.attrib.get("product"),
                    notes=notes,
                )
            )

        observations.append(
            Observation(
                ip=ip,
                source=DiscoverySource.NMAP,
                mac=mac,
                vendor=vendor,
                hostname=hostname,
                alive=True,
                open_ports=sorted(open_ports),
                port_states=port_states,
                services=services,
                protocol_data={"nmap": {"ports_reported": len(port_states)}},
            )
        )

    return observations


def _run_nmap(targets: List[str], ports: List[str]) -> Optional[str]:
    """Run nmap against specific hosts already known to exist.

    ``-Pn`` because liveness was already established by our own discovery,
    and ``-sV`` for the version detection that is the only reason to use
    nmap here at all.
    """
    command = [
        "nmap", "-Pn", "-n", "-T4", "--open", "-sV", "--version-intensity", "2",
        "-p", ",".join(ports), "-oX", "-", *targets,
    ]
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=settings.nmap_timeout,
            check=False,
        )
    except FileNotFoundError:
        logger.info("nmap not present; skipping enrichment")
        return None
    except subprocess.TimeoutExpired:
        logger.warning("nmap enrichment timed out after %ss; continuing without it", settings.nmap_timeout)
        return None
    except OSError as exc:
        logger.warning("nmap could not be started: %s", exc)
        return None

    if not result.stdout.strip():
        logger.warning("nmap produced no output: %s", (result.stderr or "").strip()[:200])
        return None
    return result.stdout


async def enrich(targets: List[str], ports: Optional[List[int]] = None) -> List[Observation]:
    """Enrich known hosts with nmap service detection.

    Returns an empty list on any failure - the caller carries on regardless.
    """
    if not targets or not is_available():
        return []

    port_list = [str(p) for p in (ports or settings.scan_ports)]
    try:
        xml_text = await asyncio.to_thread(_run_nmap, targets, port_list)
    except Exception as exc:  # pragma: no cover - defensive
        logger.warning("nmap enrichment failed: %s", exc)
        return []

    if not xml_text:
        return []
    return parse_nmap_xml(xml_text)
