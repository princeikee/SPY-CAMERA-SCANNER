"""ONVIF WS-Discovery over UDP 3702.

This is the single strongest camera signal available on a LAN. ONVIF devices
answer a WS-Discovery Probe by declaring their device type; a response of
``NetworkVideoTransmitter`` means the device itself claims to be a network
video source.

The probe is a standards-compliant SOAP 1.2 / WS-Discovery message sent to
the 239.255.255.250:3702 multicast group. Nothing here is simulated: if the
socket cannot be opened, the caller reports the capability as unavailable
rather than inventing results.
"""
from __future__ import annotations

import asyncio
import logging
import re
import socket
import time
import uuid
import xml.etree.ElementTree as ET
from typing import Dict, List, Optional

from config import WSD_ADDRESS, settings
from scanner.fingerprinting.oui import text_mentions_camera_vendor
from scanner.models import DiscoverySource, Evidence, Observation

logger = logging.getLogger(__name__)

NS = {
    "soap": "http://www.w3.org/2003/05/soap-envelope",
    "wsa": "http://schemas.xmlsoap.org/ws/2004/08/addressing",
    "wsd": "http://schemas.xmlsoap.org/ws/2005/04/discovery",
}

# WS-Discovery Probe for ONVIF network video transmitters. `dn` is the ONVIF
# network device namespace; probing for NetworkVideoTransmitter specifically
# asks "are there any cameras here?".
PROBE_TEMPLATE = """<?xml version="1.0" encoding="UTF-8"?>
<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope"
            xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing"
            xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"
            xmlns:dn="http://www.onvif.org/ver10/network/wsdl">
  <e:Header>
    <w:MessageID>uuid:{message_id}</w:MessageID>
    <w:To e:mustUnderstand="true">urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>
    <w:Action e:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action>
  </e:Header>
  <e:Body>
    <d:Probe>
      <d:Types>{types}</d:Types>
    </d:Probe>
  </e:Body>
</e:Envelope>"""

# Probe for NVTs specifically, then for any ONVIF device. Some NVRs and
# door stations only answer the generic form.
PROBE_TYPES = ["dn:NetworkVideoTransmitter", "dn:Device"]


def build_probe(types: str = "dn:NetworkVideoTransmitter") -> bytes:
    return PROBE_TEMPLATE.format(message_id=uuid.uuid4(), types=types).encode("utf-8")


def _parse_scopes(scope_text: str) -> Dict[str, str]:
    """Turn ONVIF scope URIs into a flat dict.

    Scopes look like ``onvif://www.onvif.org/name/HIKVISION`` - the segment
    after the category is the value.
    """
    parsed: Dict[str, str] = {}
    for scope in scope_text.split():
        if not scope.startswith("onvif://"):
            continue
        remainder = scope[len("onvif://"):]
        parts = remainder.split("/")
        if len(parts) < 3:
            continue
        category = parts[1].lower()
        value = "/".join(parts[2:])
        if value:
            # Scope values are URL-encoded (spaces become %20).
            parsed[category] = _url_unquote(value)
    return parsed


def _url_unquote(value: str) -> str:
    from urllib.parse import unquote
    try:
        return unquote(value)
    except Exception:  # pragma: no cover - defensive
        return value


def _text_of(element: Optional[ET.Element]) -> str:
    return (element.text or "").strip() if element is not None else ""


def parse_probe_match(payload: str) -> Optional[dict]:
    """Parse a WS-Discovery ProbeMatch response.

    Returns a dict of everything the device disclosed, or None if the payload
    is not a parseable ProbeMatch. Written as a pure function so it can be
    tested against captured camera responses.
    """
    try:
        root = ET.fromstring(payload)
    except ET.ParseError:
        return None

    match = root.find(".//wsd:ProbeMatch", NS)
    if match is None:
        return None

    types = _text_of(match.find("wsd:Types", NS))
    scope_text = _text_of(match.find("wsd:Scopes", NS))
    xaddrs = _text_of(match.find("wsd:XAddrs", NS))
    address = _text_of(match.find("wsa:Address", NS)) or _text_of(
        match.find(".//wsa:Address", NS)
    )

    scopes = _parse_scopes(scope_text)
    service_urls = [url for url in xaddrs.split() if url]

    # `Types` is namespace-prefixed (e.g. "tds:Device dn:NetworkVideoTransmitter"),
    # so match on the local name rather than the full string.
    local_types = [item.split(":")[-1] for item in types.split()]

    return {
        "types": types,
        "local_types": local_types,
        "is_nvt": "NetworkVideoTransmitter" in local_types,
        "scopes": scopes,
        "scope_raw": scope_text,
        "service_urls": service_urls,
        "endpoint": address,
        "name": scopes.get("name"),
        "hardware": scopes.get("hardware"),
        "location": scopes.get("location"),
        "profiles": [
            value for key, value in scopes.items() if key == "profile"
        ],
    }


def _ip_from_service_urls(urls: List[str]) -> Optional[str]:
    for url in urls:
        found = re.search(r"https?://(\[[^\]]+\]|[^/:]+)", url)
        if found:
            host = found.group(1).strip("[]")
            # Only accept literal IPv4 - a hostname here would need resolving
            # and ONVIF devices essentially always advertise an address.
            if re.match(r"^\d+\.\d+\.\d+\.\d+$", host):
                return host
    return None


def _observation_from(ip: str, parsed: dict) -> Observation:
    scopes = parsed.get("scopes", {})
    manufacturer = scopes.get("manufacturer") or scopes.get("mfr")
    hardware = parsed.get("hardware")
    name = parsed.get("name")

    observation = Observation(
        ip=ip,
        source=DiscoverySource.ONVIF,
        manufacturer=manufacturer,
        model=hardware,
        friendly_name=name,
        alive=True,
        protocol_data={"onvif": parsed},
    )

    if parsed.get("is_nvt"):
        observation.evidence.append(
            Evidence(
                source=DiscoverySource.ONVIF,
                signal="onvif.network_video_transmitter",
                detail="ONVIF WS-Discovery: device declares itself a NetworkVideoTransmitter",
                weight=0.95,
                raw=parsed.get("types"),
            )
        )
    else:
        # An ONVIF device that is not an NVT (a door station, an analytics
        # box) is still surveillance-adjacent, but far weaker.
        observation.evidence.append(
            Evidence(
                source=DiscoverySource.ONVIF,
                signal="onvif.device",
                detail=f"Responds to ONVIF WS-Discovery ({parsed.get('types') or 'unspecified type'})",
                weight=0.55,
                raw=parsed.get("types"),
            )
        )

    keyword = text_mentions_camera_vendor(manufacturer, hardware, name, parsed.get("scope_raw"))
    if keyword:
        observation.evidence.append(
            Evidence(
                source=DiscoverySource.ONVIF,
                signal="onvif.vendor_scope",
                detail=f"ONVIF scope identifies camera vendor '{keyword}'",
                weight=0.75,
                raw=parsed.get("scope_raw"),
            )
        )

    return observation


def _collect(local_ip: Optional[str], timeout: float) -> Dict[str, dict]:
    """Blocking WS-Discovery exchange. Run via asyncio.to_thread."""
    responses: Dict[str, dict] = {}
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        if local_ip:
            # Send from the interface actually being scanned, so the probe
            # goes out the right NIC on multi-homed hosts.
            sock.setsockopt(
                socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(local_ip)
            )
            sock.bind((local_ip, 0))
        else:
            sock.bind(("", 0))
        sock.settimeout(0.5)

        for probe_type in PROBE_TYPES:
            try:
                sock.sendto(build_probe(probe_type), WSD_ADDRESS)
            except OSError as exc:
                logger.debug("ONVIF probe send failed: %s", exc)

        end = time.monotonic() + timeout
        while time.monotonic() < end:
            try:
                data, addr = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError as exc:
                logger.debug("ONVIF recv failed: %s", exc)
                break

            parsed = parse_probe_match(data.decode("utf-8", errors="ignore"))
            if not parsed:
                continue

            # Prefer the advertised service address; fall back to the packet
            # source, which is the same host in practice.
            ip = _ip_from_service_urls(parsed.get("service_urls", [])) or addr[0]
            existing = responses.get(ip)
            if existing is None or (parsed.get("is_nvt") and not existing.get("is_nvt")):
                responses[ip] = parsed
    except OSError as exc:
        logger.info("ONVIF WS-Discovery unavailable: %s", exc)
    finally:
        if sock is not None:
            sock.close()
    return responses


async def discover(
    local_ip: Optional[str] = None, timeout: Optional[float] = None
) -> List[Observation]:
    """Run WS-Discovery and return one observation per responding device."""
    wait = timeout if timeout is not None else settings.udp_discovery_timeout
    try:
        responses = await asyncio.to_thread(_collect, local_ip, wait)
    except Exception as exc:  # pragma: no cover - defensive
        logger.warning("ONVIF discovery failed: %s", exc)
        return []
    return [_observation_from(ip, parsed) for ip, parsed in responses.items()]
