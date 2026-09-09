"""Bounded TCP probing with real port-state classification.

Two problems with the original implementation are fixed here:

1. A single 0.35s attempt with no retry, so packet loss on Wi-Fi read as
   "closed" and results changed run to run.
2. Unbounded socket creation (host concurrency multiplied by port count),
   which exhausts the ephemeral port range and makes the loss worse.

`SocketBudget` is a process-wide ceiling on in-flight sockets, and probes
retry with a longer timeout before concluding a port is filtered.
"""
from __future__ import annotations

import asyncio
import errno
import logging
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence

from config import settings
from scanner.models import PortState

logger = logging.getLogger(__name__)


class SocketBudget:
    """Global cap on concurrent sockets, shared by every probe in a scan."""

    def __init__(self, limit: Optional[int] = None) -> None:
        self._limit = limit or settings.max_sockets
        self._semaphore = asyncio.Semaphore(self._limit)

    @property
    def limit(self) -> int:
        return self._limit

    def acquire(self):
        return self._semaphore


@dataclass
class ProbeResult:
    port: int
    state: PortState
    attempts: int = 1
    detail: Optional[str] = None

    @property
    def is_open(self) -> bool:
        return self.state is PortState.OPEN


def _classify_oserror(exc: OSError) -> PortState:
    """Map a socket error to a port state.

    ECONNREFUSED means a host is there and actively refusing: the port is
    closed but the host is alive. EHOSTUNREACH/ENETUNREACH mean we never
    reached the host at all, which is different again.
    """
    code = getattr(exc, "errno", None)
    if code in {errno.ECONNREFUSED, errno.ECONNRESET}:
        return PortState.CLOSED
    if code in {errno.EHOSTUNREACH, errno.ENETUNREACH, errno.ENETDOWN}:
        return PortState.UNREACHABLE
    if code in {errno.EMFILE, errno.ENFILE, errno.ENOBUFS}:
        # Local resource exhaustion. Reporting this as "closed" would be a
        # lie about the target, so it is surfaced as an error instead.
        return PortState.ERROR
    if isinstance(exc, ConnectionRefusedError):
        return PortState.CLOSED
    return PortState.FILTERED


async def _attempt(ip: str, port: int, timeout: float) -> PortState:
    writer = None
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port), timeout=timeout
        )
        return PortState.OPEN
    except asyncio.TimeoutError:
        return PortState.FILTERED
    except ConnectionRefusedError:
        return PortState.CLOSED
    except OSError as exc:
        return _classify_oserror(exc)
    except asyncio.CancelledError:
        raise
    except Exception:  # pragma: no cover - defensive
        return PortState.ERROR
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except (OSError, asyncio.CancelledError):
                pass


async def probe_port(
    ip: str,
    port: int,
    budget: SocketBudget,
    retries: Optional[int] = None,
) -> ProbeResult:
    """Probe one TCP port, retrying ambiguous outcomes.

    Only FILTERED/ERROR results are retried: an explicit refusal is a
    definitive answer and does not need repeating.
    """
    max_retries = settings.tcp_retries if retries is None else retries
    timeout = settings.tcp_connect_timeout
    state = PortState.FILTERED
    attempts = 0

    for attempt in range(max_retries + 1):
        async with budget.acquire():
            state = await _attempt(ip, port, timeout)
        attempts += 1
        if state in {PortState.OPEN, PortState.CLOSED, PortState.UNREACHABLE}:
            break
        # Back off with a longer timeout: embedded devices under load are
        # slow rather than absent.
        timeout = settings.tcp_retry_timeout * (attempt + 1)

    return ProbeResult(port=port, state=state, attempts=attempts)


async def probe_ports(
    ip: str,
    ports: Sequence[int],
    budget: SocketBudget,
    retries: Optional[int] = None,
) -> Dict[int, ProbeResult]:
    """Probe a set of ports on one host, concurrently but within budget."""
    tasks = [probe_port(ip, port, budget, retries) for port in ports]
    results = await asyncio.gather(*tasks)
    return {result.port: result for result in results}


def open_ports_from(results: Dict[int, ProbeResult]) -> List[int]:
    return sorted(port for port, result in results.items() if result.is_open)


def states_from(results: Dict[int, ProbeResult]) -> Dict[int, PortState]:
    return {port: result.state for port, result in results.items()}


def host_is_responsive(results: Dict[int, ProbeResult]) -> bool:
    """Whether any probe proved something is at this address.

    An open port obviously counts, but so does an explicit refusal: only a
    live IP stack sends a RST.
    """
    return any(
        result.state in {PortState.OPEN, PortState.CLOSED} for result in results.values()
    )
