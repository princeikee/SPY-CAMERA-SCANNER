"""Layer C - TCP discovery and the full service sweep.

Two distinct jobs:

* ``discover_host`` answers "is anything at this address?" using a small,
  general port set. It is deliberately *not* camera-specific: discovery must
  find laptops, printers and NAS boxes just as reliably as cameras.
* ``scan_services`` runs the full configurable port list against hosts we
  already believe exist.

A closed port (an RST) counts as proof of life just like an open one, which
recovers hosts that firewall everything but still run an IP stack.
"""
from __future__ import annotations

import asyncio
import logging
from typing import Dict, List, Optional, Sequence

from config import settings
from scanner.models import DiscoverySource, Observation, PortState
from scanner.probe import (
    ProbeResult,
    SocketBudget,
    host_is_responsive,
    open_ports_from,
    probe_ports,
    states_from,
)

logger = logging.getLogger(__name__)


async def discover_host(
    ip: str,
    budget: SocketBudget,
    host_semaphore: asyncio.Semaphore,
    ports: Optional[Sequence[int]] = None,
) -> Optional[Observation]:
    """Probe the discovery port set on one address.

    Returns an observation when the host proved it exists, otherwise None.
    """
    probe_ports_list = list(ports or settings.discovery_ports)
    async with host_semaphore:
        results = await probe_ports(ip, probe_ports_list, budget)

    if not host_is_responsive(results):
        return None

    return _observation_from_results(ip, results)


def _observation_from_results(ip: str, results: Dict[int, ProbeResult]) -> Observation:
    states = states_from(results)
    return Observation(
        ip=ip,
        source=DiscoverySource.TCP,
        alive=True,
        open_ports=open_ports_from(results),
        port_states=states,
        protocol_data={
            "tcp": {
                "probed": sorted(states.keys()),
                "closed": sorted(
                    port for port, state in states.items() if state is PortState.CLOSED
                ),
            }
        },
    )


async def scan_services(
    ip: str,
    budget: SocketBudget,
    host_semaphore: asyncio.Semaphore,
    ports: Optional[Sequence[int]] = None,
) -> Dict[int, ProbeResult]:
    """Full port sweep against a host already known to exist."""
    target_ports = list(ports or settings.scan_ports)
    async with host_semaphore:
        return await probe_ports(ip, target_ports, budget)


def merge_port_results(
    existing: Dict[int, PortState], results: Dict[int, ProbeResult]
) -> Dict[int, PortState]:
    """Combine port states, letting a definite result override an unknown one."""
    merged = dict(existing)
    precedence = {
        PortState.OPEN: 4,
        PortState.CLOSED: 3,
        PortState.UNREACHABLE: 2,
        PortState.FILTERED: 1,
        PortState.ERROR: 0,
    }
    for port, result in results.items():
        current = merged.get(port)
        if current is None or precedence[result.state] > precedence[current]:
            merged[port] = result.state
    return merged


def split_states(states: Dict[int, PortState]) -> Dict[str, List[int]]:
    """Group port states into the open/closed/filtered lists the UI shows."""
    return {
        "open": sorted(p for p, s in states.items() if s is PortState.OPEN),
        "closed": sorted(p for p, s in states.items() if s is PortState.CLOSED),
        "filtered": sorted(p for p, s in states.items() if s is PortState.FILTERED),
    }
