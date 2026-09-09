"""SSDP / UPnP discovery over UDP 1900.

SSDP is a plain-text protocol, so this is a short module: send an M-SEARCH,
parse the HTTP-ish responses, and optionally fetch the small XML device
description the LOCATION header points at.

SSDP is mostly a *device identification* aid rather than a camera signal:
it reliably identifies routers, NAS boxes, printers and media players, which
is what stops those devices being mistaken for cameras.
"""
from __future__ import annotations

import asyncio
import logging

import socket
import time
import xml.etree.ElementTree as ET
from typing import Dict, List, Optional
from urllib.parse import urlparse

from config import SSDP_ADDRESS, settings
from scanner.fingerprinting.oui import text_mentions_camera_vendor
from scanner.models import DiscoverySource, Evidence, Observation

logger = logging.getLogger(__name__)

MSEARCH = (
    "M-SEARCH * HTTP/1.1\r\n"
    "HOST: 239.255.255.250:1900\r\n"
    'MAN: "ssdp:discover"\r\n'
    "MX: 2\r\n"
    "ST: {st}\r\n"
    "USER-AGENT: SpyCamScanner/2.0 UPnP/1.1\r\n"
    "\r\n"
)

# ssdp:all finds everything; the specific types coax replies from devices
# that ignore the wildcard.
SEARCH_TARGETS = [
    "ssdp:all",
    "upnp:rootdevice",
]

UPNP_NS = {"d": "urn:schemas-upnp-org:device-1-0"}

# UPnP device types that indicate something is definitely NOT a camera.
# Used as negative evidence during classification.
NON_CAMERA_DEVICE_TYPES = {
    "internetgatewaydevice": "router",
    "wandevice": "router",
    "wanconnectiondevice": "router",
    "printer": "printer",
    "mediarenderer": "iot",
    "mediaserver": "nas",
    "basic": "iot",
}

CAMERA_DEVICE_TYPES = {
    "digitalsecuritycamera",
    "networkcamera",
    "networkvideotransmitter",
}


def parse_ssdp_response(payload: str) -> Dict[str, str]:
    """Parse SSDP headers into a lowercase-keyed dict."""
    headers: Dict[str, str] = {}
    for line in payload.split("\r\n")[1:]:
        if not line.strip():
            continue
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        headers[key.strip().lower()] = value.strip()
    return headers


def _collect(local_ip: Optional[str], timeout: float) -> Dict[str, List[Dict[str, str]]]:
    """Blocking M-SEARCH exchange, grouped by source IP."""
    found: Dict[str, List[Dict[str, str]]] = {}
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        if local_ip:
            sock.setsockopt(
                socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(local_ip)
            )
            sock.bind((local_ip, 0))
        else:
            sock.bind(("", 0))
        sock.settimeout(0.5)

        for target in SEARCH_TARGETS:
            try:
                sock.sendto(MSEARCH.format(st=target).encode("ascii"), SSDP_ADDRESS)
            except OSError as exc:
                logger.debug("SSDP send failed: %s", exc)

        end = time.monotonic() + timeout
        while time.monotonic() < end:
            try:
                data, addr = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            headers = parse_ssdp_response(data.decode("utf-8", errors="ignore"))
            if headers:
                found.setdefault(addr[0], []).append(headers)
    except OSError as exc:
        logger.info("SSDP discovery unavailable: %s", exc)
    finally:
        if sock is not None:
            sock.close()
    return found


def parse_device_description(xml_text: str) -> Dict[str, Optional[str]]:
    """Extract the useful fields from a UPnP device description document."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return {}

    def find(tag: str) -> Optional[str]:
        element = root.find(f".//d:device/d:{tag}", UPNP_NS)
        if element is None:
            element = root.find(f".//{tag}")
        return (element.text or "").strip() if element is not None and element.text else None

    services = []
    for service in root.findall(".//d:serviceType", UPNP_NS):
        if service.text:
            services.append(service.text.strip())

    return {
        "device_type": find("deviceType"),
        "friendly_name": find("friendlyName"),
        "manufacturer": find("manufacturer"),
        "model_name": find("modelName"),
        "model_number": find("modelNumber"),
        "model_description": find("modelDescription"),
        "serial_number": None,  # deliberately not collected
        "services": services,
    }


async def _fetch_description(url: str) -> Optional[Dict[str, Optional[str]]]:
    """Fetch a LOCATION document.

    Only LAN targets, only a bounded read: this is a device description, not
    a web crawl.
    """
    parsed = urlparse(url)
    if parsed.scheme != "http" or not parsed.hostname:
        return None

    port = parsed.port or 80
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    writer = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(parsed.hostname, port), timeout=settings.http_timeout
        )
        request = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {parsed.hostname}:{port}\r\n"
            "Connection: close\r\n"
            "User-Agent: SpyCamScanner/2.0\r\n\r\n"
        )
        writer.write(request.encode("ascii", errors="ignore"))
        await writer.drain()
        body = await asyncio.wait_for(
            reader.read(settings.max_http_body_bytes), timeout=settings.http_timeout
        )
    except (OSError, asyncio.TimeoutError, UnicodeError):
        return None
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except (OSError, asyncio.CancelledError):
                pass

    text = body.decode("utf-8", errors="ignore")
    _, _, xml_part = text.partition("\r\n\r\n")
    return parse_device_description(xml_part or text)


def _classify_headers(headers: List[Dict[str, str]]) -> Dict[str, object]:
    """Summarise the SSDP announcements from one host."""
    search_targets = sorted({h.get("st") or h.get("nt") or "" for h in headers if h.get("st") or h.get("nt")})
    servers = sorted({h.get("server", "") for h in headers if h.get("server")})
    locations = sorted({h.get("location", "") for h in headers if h.get("location")})
    usns = sorted({h.get("usn", "") for h in headers if h.get("usn")})
    return {
        "search_targets": search_targets,
        "servers": servers,
        "locations": locations,
        "usns": usns,
    }


async def _build_observation(ip: str, headers: List[Dict[str, str]]) -> Observation:
    summary = _classify_headers(headers)
    observation = Observation(
        ip=ip,
        source=DiscoverySource.SSDP,
        alive=True,
        protocol_data={"ssdp": summary},
    )

    locations = summary["locations"]
    description = None
    if locations:
        description = await _fetch_description(locations[0])
        if description:
            summary["description"] = description
            observation.manufacturer = description.get("manufacturer")
            observation.model = description.get("model_name")
            observation.friendly_name = description.get("friendly_name")

    haystack = " ".join(
        str(value)
        for value in [
            " ".join(summary["search_targets"]),
            " ".join(summary["servers"]),
            " ".join(summary["usns"]),
            (description or {}).get("device_type"),
            (description or {}).get("manufacturer"),
            (description or {}).get("model_name"),
            (description or {}).get("model_description"),
            (description or {}).get("friendly_name"),
        ]
        if value
    ).lower()

    # Positive camera signal: a UPnP device type that names a camera.
    if any(camera_type in haystack for camera_type in CAMERA_DEVICE_TYPES):
        observation.evidence.append(
            Evidence(
                source=DiscoverySource.SSDP,
                signal="ssdp.camera_device_type",
                detail="SSDP advertises a camera/surveillance UPnP device type",
                weight=0.8,
            )
        )

    keyword = text_mentions_camera_vendor(haystack)
    if keyword:
        observation.evidence.append(
            Evidence(
                source=DiscoverySource.SSDP,
                signal="ssdp.camera_vendor",
                detail=f"SSDP announcement mentions camera vendor '{keyword}'",
                weight=0.6,
            )
        )

    # Negative signal: a device that identifies as a gateway/printer/renderer
    # is very unlikely to be a camera. Recorded with zero camera weight and
    # consumed by the classifier as a device-type hint.
    for marker, hint in NON_CAMERA_DEVICE_TYPES.items():
        if marker in haystack:
            summary["device_hint"] = hint
            observation.evidence.append(
                Evidence(
                    source=DiscoverySource.SSDP,
                    signal=f"ssdp.device_type.{hint}",
                    detail=f"SSDP identifies this as a {hint} via UPnP device type",
                    weight=0.0,
                )
            )
            break

    return observation


async def discover(
    local_ip: Optional[str] = None, timeout: Optional[float] = None
) -> List[Observation]:
    """Run SSDP discovery and return one observation per responding host."""
    wait = timeout if timeout is not None else settings.udp_discovery_timeout
    try:
        found = await asyncio.to_thread(_collect, local_ip, wait)
    except Exception as exc:  # pragma: no cover - defensive
        logger.warning("SSDP discovery failed: %s", exc)
        return []

    observations = await asyncio.gather(
        *(_build_observation(ip, headers) for ip, headers in found.items()),
        return_exceptions=True,
    )
    return [obs for obs in observations if isinstance(obs, Observation)]
