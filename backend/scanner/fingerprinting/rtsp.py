"""RTSP fingerprinting.

Sends an RTSP OPTIONS request and reads what the server volunteers. A 401
with ``WWW-Authenticate: Digest realm="..."`` is common and the realm often
names the vendor outright, which the old code collected but never parsed.

Explicitly out of scope: no credentials are ever sent, no authentication is
attempted, and no DESCRIBE is issued against a protected stream. The scanner
identifies services; it does not try to get into them.
"""
from __future__ import annotations

import asyncio
import logging
import re
from typing import Dict, Optional

from config import settings
from scanner.fingerprinting.oui import text_mentions_camera_vendor
from scanner.models import (
    DiscoverySource,
    Evidence,
    PortState,
    ServiceInfo,
)

logger = logging.getLogger(__name__)

_STATUS_RE = re.compile(r"^RTSP/1\.0\s+(\d{3})\s*(.*)$", re.IGNORECASE)
_HEADER_RE = re.compile(r"^([A-Za-z0-9\-]+):\s*(.*)$")
_REALM_RE = re.compile(r'realm\s*=\s*"([^"]*)"', re.IGNORECASE)


def parse_rtsp_response(payload: str) -> Dict[str, object]:
    """Parse an RTSP response into status, headers, methods and auth realm.

    Pure function over the response text so it can be unit-tested without a
    camera on the network.
    """
    result: Dict[str, object] = {
        "status": None,
        "reason": None,
        "headers": {},
        "methods": [],
        "server": None,
        "realm": None,
        "auth_scheme": None,
        "requires_auth": False,
    }
    if not payload:
        return result

    lines = payload.replace("\r\n", "\n").split("\n")
    status_match = _STATUS_RE.match(lines[0].strip()) if lines else None
    if status_match:
        result["status"] = int(status_match.group(1))
        result["reason"] = status_match.group(2).strip() or None

    headers: Dict[str, str] = {}
    for line in lines[1:]:
        if not line.strip():
            break
        header_match = _HEADER_RE.match(line.strip())
        if header_match:
            headers[header_match.group(1).lower()] = header_match.group(2).strip()
    result["headers"] = headers

    result["server"] = headers.get("server")

    public = headers.get("public") or headers.get("allow")
    if public:
        result["methods"] = [m.strip().upper() for m in public.split(",") if m.strip()]

    auth = headers.get("www-authenticate")
    if auth:
        result["requires_auth"] = True
        result["auth_scheme"] = auth.split()[0] if auth.split() else None
        realm_match = _REALM_RE.search(auth)
        if realm_match:
            result["realm"] = realm_match.group(1).strip() or None

    if result["status"] == 401:
        result["requires_auth"] = True

    return result


async def _send_options(ip: str, port: int) -> Optional[str]:
    """Send OPTIONS and return the raw response text."""
    writer = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port), timeout=settings.rtsp_timeout
        )
        request = (
            f"OPTIONS rtsp://{ip}:{port}/ RTSP/1.0\r\n"
            "CSeq: 1\r\n"
            "User-Agent: SpyCamScanner/2.0\r\n"
            "\r\n"
        )
        writer.write(request.encode("ascii", errors="ignore"))
        await writer.drain()
        data = await asyncio.wait_for(reader.read(4096), timeout=settings.rtsp_timeout)
        return data.decode("utf-8", errors="ignore")
    except (OSError, asyncio.TimeoutError):
        return None
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except (OSError, asyncio.CancelledError):
                pass


async def fingerprint(ip: str, port: int) -> tuple[ServiceInfo, list[Evidence]]:
    """Fingerprint an RTSP port, returning the service plus camera evidence."""
    service = ServiceInfo(port=port, service="RTSP", state=PortState.OPEN)
    evidence: list[Evidence] = []

    raw = await _send_options(ip, port)
    if raw is None:
        # The port is open (the caller established that) but the server did
        # not speak RTSP within the timeout. Still weak camera evidence.
        service.notes.append("Port open but no RTSP response within timeout")
        evidence.append(
            Evidence(
                source=DiscoverySource.RTSP,
                signal="rtsp.port_open",
                detail=f"RTSP port {port} is open but did not answer OPTIONS",
                weight=0.25,
            )
        )
        return service, evidence

    parsed = parse_rtsp_response(raw)
    service.raw = raw[:2048]
    service.product = parsed.get("server")  # type: ignore[assignment]
    service.banner = parsed.get("server") or (
        f"RTSP/1.0 {parsed['status']}" if parsed.get("status") else None
    )
    service.requires_auth = bool(parsed.get("requires_auth"))
    service.auth_realm = parsed.get("realm")  # type: ignore[assignment]

    methods = parsed.get("methods") or []
    if methods:
        service.notes.append(f"Supported methods: {', '.join(methods)}")
    if parsed.get("status"):
        service.notes.append(f"OPTIONS returned {parsed['status']}")
    if service.auth_realm:
        service.notes.append(f"Auth realm: {service.auth_realm}")

    # A valid RTSP status line means a real streaming server, which is a
    # strong (not conclusive) camera signal - media servers speak RTSP too.
    if parsed.get("status") is not None:
        evidence.append(
            Evidence(
                source=DiscoverySource.RTSP,
                signal="rtsp.service",
                detail=f"RTSP service confirmed on port {port} (OPTIONS -> {parsed['status']})",
                weight=0.6,
                raw=str(parsed.get("status")),
            )
        )

    keyword = text_mentions_camera_vendor(
        parsed.get("server"), parsed.get("realm")  # type: ignore[arg-type]
    )
    if keyword:
        evidence.append(
            Evidence(
                source=DiscoverySource.RTSP,
                signal="rtsp.vendor_fingerprint",
                detail=(
                    f"RTSP {'realm' if parsed.get('realm') else 'server header'} "
                    f"identifies camera vendor '{keyword}'"
                ),
                weight=0.7,
                raw=parsed.get("realm") or parsed.get("server"),  # type: ignore[arg-type]
            )
        )

    return service, evidence
