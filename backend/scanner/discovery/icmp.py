"""Layer B - ICMP echo discovery.

A failed ping never removes a host from the results. Many devices (cameras
especially) drop ICMP by default, so this layer only ever *adds* liveness
evidence; absence is handled by the other layers.
"""
from __future__ import annotations

import asyncio
import logging
import subprocess
import sys
from typing import List, Optional

from config import settings
from scanner.models import DiscoverySource, Observation

logger = logging.getLogger(__name__)


def _ping_command(ip: str) -> List[str]:
    timeout_ms = max(int(settings.ping_timeout * 1000), 200)
    if sys.platform.startswith("win"):
        return ["ping", "-n", "1", "-w", str(timeout_ms), ip]
    # -W is seconds on Linux, and macOS ping has no -W for this purpose, so a
    # whole-command timeout below covers both.
    return ["ping", "-c", "1", "-W", str(max(int(settings.ping_timeout), 1)), ip]


def ping(ip: str) -> bool:
    """Single ICMP echo. Returns True only on a confirmed reply."""
    try:
        result = subprocess.run(
            _ping_command(ip),
            capture_output=True,
            text=True,
            timeout=settings.ping_timeout + 2.0,
            check=False,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return False

    if result.returncode != 0:
        return False
    # Windows ping exits 0 even for "Destination host unreachable", so the
    # output has to be checked as well.
    lowered = (result.stdout or "").lower()
    if "unreachable" in lowered or "timed out" in lowered:
        return False
    return True


async def ping_host(ip: str, semaphore: asyncio.Semaphore) -> Optional[Observation]:
    """Ping one host, returning an observation only on success."""
    async with semaphore:
        alive = await asyncio.to_thread(ping, ip)
    if not alive:
        return None
    return Observation(
        ip=ip,
        source=DiscoverySource.ICMP,
        alive=True,
        protocol_data={"icmp": {"echo_reply": True}},
    )
