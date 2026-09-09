"""mDNS service discovery over UDP 5353.

Implemented directly on the DNS wire format rather than pulling in a
dependency: the scanner only needs to send PTR queries and read PTR/SRV/TXT/A
answers, which is a couple of hundred lines including name decompression.

mDNS is useful in both directions. ``_rtsp._tcp`` and ``_onvif._tcp`` are
camera signals, while ``_ipp._tcp`` (printer) or ``_smb._tcp`` (computer)
positively identify non-cameras.
"""
from __future__ import annotations

import asyncio
import logging
import socket
import struct
import time
from typing import Dict, List, Optional, Tuple

from config import MDNS_ADDRESS, settings
from scanner.fingerprinting.oui import text_mentions_camera_vendor
from scanner.models import DiscoverySource, Evidence, Observation

logger = logging.getLogger(__name__)

# Record types we care about.
TYPE_A = 1
TYPE_PTR = 12
TYPE_TXT = 16
TYPE_SRV = 33

# Services worth asking about. Each maps to a device-type hint used by the
# classifier; None means "no type implication".
SERVICE_QUERIES: Dict[str, Optional[str]] = {
    "_services._dns-sd._udp.local": None,   # enumerate everything advertised
    "_rtsp._tcp.local": "camera",
    "_onvif._tcp.local": "camera",
    "_axis-video._tcp.local": "camera",
    "_http._tcp.local": None,
    "_ipp._tcp.local": "printer",
    "_printer._tcp.local": "printer",
    "_pdl-datastream._tcp.local": "printer",
    "_smb._tcp.local": "computer",
    "_workstation._tcp.local": "computer",
    "_afpovertcp._tcp.local": "nas",
    "_googlecast._tcp.local": "iot",
    "_airplay._tcp.local": "iot",
    "_raop._tcp.local": "iot",
    "_hap._tcp.local": "iot",
    "_companion-link._tcp.local": "phone",
}

CAMERA_SERVICES = {"_rtsp._tcp", "_onvif._tcp", "_axis-video._tcp", "_rtsps._tcp"}

SERVICE_TYPE_HINTS = {
    "_ipp._tcp": "printer",
    "_printer._tcp": "printer",
    "_pdl-datastream._tcp": "printer",
    "_smb._tcp": "computer",
    "_workstation._tcp": "computer",
    "_afpovertcp._tcp": "nas",
    "_adisk._tcp": "nas",
    "_googlecast._tcp": "iot",
    "_airplay._tcp": "iot",
    "_raop._tcp": "iot",
    "_hap._tcp": "iot",
    "_companion-link._tcp": "phone",
}


# ---------------------------------------------------------------------------
# DNS wire format
# ---------------------------------------------------------------------------

def encode_name(name: str) -> bytes:
    """Encode a dotted name into DNS length-prefixed labels."""
    out = bytearray()
    for label in name.rstrip(".").split("."):
        encoded = label.encode("utf-8")
        if not encoded:
            continue
        out.append(len(encoded))
        out.extend(encoded)
    out.append(0)
    return bytes(out)


def build_query(names: List[str]) -> bytes:
    """Build a single mDNS query packet containing one PTR question per name."""
    header = struct.pack("!HHHHHH", 0, 0, len(names), 0, 0, 0)
    body = bytearray()
    for name in names:
        body.extend(encode_name(name))
        # QTYPE=PTR, QCLASS=IN (top bit clear means "no unicast reply please")
        body.extend(struct.pack("!HH", TYPE_PTR, 1))
    return header + bytes(body)


def decode_name(data: bytes, offset: int) -> Tuple[str, int]:
    """Decode a DNS name, following compression pointers.

    Returns ``(name, offset_after_name)``. Guards against pointer loops.
    """
    labels: List[str] = []
    jumped = False
    end_offset = offset
    seen = set()

    while True:
        if offset >= len(data):
            break
        length = data[offset]

        if length & 0xC0 == 0xC0:  # compression pointer
            if offset + 1 >= len(data):
                break
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if not jumped:
                end_offset = offset + 2
                jumped = True
            if pointer in seen or pointer >= len(data):
                break
            seen.add(pointer)
            offset = pointer
            continue

        offset += 1
        if length == 0:
            if not jumped:
                end_offset = offset
            break
        labels.append(data[offset:offset + length].decode("utf-8", errors="ignore"))
        offset += length
        if not jumped:
            end_offset = offset

    return ".".join(labels), end_offset


def _parse_txt(payload: bytes) -> Dict[str, str]:
    """Parse TXT rdata into key/value pairs."""
    records: Dict[str, str] = {}
    index = 0
    while index < len(payload):
        length = payload[index]
        index += 1
        chunk = payload[index:index + length].decode("utf-8", errors="ignore")
        index += length
        if not chunk:
            continue
        key, _, value = chunk.partition("=")
        records[key.strip().lower()] = value.strip()
    return records


def parse_response(data: bytes) -> Dict[str, object]:
    """Parse an mDNS response into services, names, addresses and TXT data.

    Written as a pure function over bytes so it can be tested with a captured
    packet and no network.
    """
    result: Dict[str, object] = {
        "services": set(),
        "instances": set(),
        "txt": {},
        "addresses": set(),
        "hostnames": set(),
        "ports": {},
    }
    if len(data) < 12:
        return result

    _, _, qd_count, an_count, ns_count, ar_count = struct.unpack("!HHHHHH", data[:12])
    offset = 12

    # Skip the question section.
    for _ in range(qd_count):
        _, offset = decode_name(data, offset)
        offset += 4
        if offset > len(data):
            return result

    total_records = an_count + ns_count + ar_count
    for _ in range(total_records):
        if offset >= len(data):
            break
        name, offset = decode_name(data, offset)
        if offset + 10 > len(data):
            break
        rtype, _rclass, _ttl, rdlength = struct.unpack("!HHIH", data[offset:offset + 10])
        offset += 10
        rdata = data[offset:offset + rdlength]
        rdata_start = offset
        offset += rdlength

        if rtype == TYPE_PTR:
            target, _ = decode_name(data, rdata_start)
            if target:
                result["instances"].add(target)
            service = name.replace(".local", "")
            if service.startswith("_"):
                result["services"].add(service)
            # A PTR under _services._dns-sd._udp lists a service type.
            if name.startswith("_services._dns-sd._udp") and target:
                result["services"].add(target.replace(".local", ""))

        elif rtype == TYPE_SRV and rdlength >= 6:
            _prio, _weight, port = struct.unpack("!HHH", rdata[:6])
            target, _ = decode_name(data, rdata_start + 6)
            if target:
                result["hostnames"].add(target)
            result["ports"][name] = port  # type: ignore[index]

        elif rtype == TYPE_TXT:
            parsed = _parse_txt(rdata)
            if parsed:
                result["txt"].update(parsed)  # type: ignore[union-attr]

        elif rtype == TYPE_A and rdlength == 4:
            result["addresses"].add(socket.inet_ntoa(rdata))
            if name:
                result["hostnames"].add(name)

    return result


# ---------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------

def _collect(local_ip: Optional[str], timeout: float) -> Dict[str, Dict[str, object]]:
    """Blocking mDNS query/collect cycle, grouped by responder IP."""
    per_host: Dict[str, Dict[str, object]] = {}
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            except OSError:
                pass
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        if local_ip:
            sock.setsockopt(
                socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(local_ip)
            )
            sock.bind((local_ip, 0))
        else:
            sock.bind(("", 0))
        sock.settimeout(0.5)

        # Send in small batches so no single packet gets oversized.
        names = list(SERVICE_QUERIES.keys())
        for start in range(0, len(names), 6):
            batch = names[start:start + 6]
            try:
                sock.sendto(build_query(batch), MDNS_ADDRESS)
            except OSError as exc:
                logger.debug("mDNS send failed: %s", exc)

        end = time.monotonic() + timeout
        while time.monotonic() < end:
            try:
                data, addr = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break

            parsed = parse_response(data)
            if not any(parsed[key] for key in ("services", "instances", "txt", "hostnames")):
                continue

            bucket = per_host.setdefault(
                addr[0],
                {"services": set(), "instances": set(), "txt": {}, "hostnames": set(), "ports": {}},
            )
            bucket["services"] |= parsed["services"]      # type: ignore[operator]
            bucket["instances"] |= parsed["instances"]    # type: ignore[operator]
            bucket["hostnames"] |= parsed["hostnames"]    # type: ignore[operator]
            bucket["txt"].update(parsed["txt"])           # type: ignore[union-attr]
            bucket["ports"].update(parsed["ports"])       # type: ignore[union-attr]
    except OSError as exc:
        logger.info("mDNS discovery unavailable: %s", exc)
    finally:
        if sock is not None:
            sock.close()
    return per_host


def _pick_hostname(hostnames: set) -> Optional[str]:
    """Choose the most useful hostname from mDNS answers."""
    candidates = [name for name in hostnames if name.endswith(".local")]
    if not candidates:
        candidates = list(hostnames)
    if not candidates:
        return None
    # Shortest tends to be the host record (foo.local) rather than an
    # instance record (Foo._rtsp._tcp.local).
    return sorted(candidates, key=len)[0]


def _build_observation(ip: str, data: Dict[str, object]) -> Observation:
    services = sorted(data["services"])          # type: ignore[arg-type]
    instances = sorted(data["instances"])        # type: ignore[arg-type]
    txt: Dict[str, str] = data["txt"]            # type: ignore[assignment]
    hostname = _pick_hostname(data["hostnames"])  # type: ignore[arg-type]

    summary = {
        "services": services,
        "instances": instances[:20],
        "txt": {k: v for k, v in list(txt.items())[:20]},
        "hostname": hostname,
    }

    observation = Observation(
        ip=ip,
        source=DiscoverySource.MDNS,
        hostname=hostname,
        friendly_name=txt.get("fn") or txt.get("md") or txt.get("name"),
        model=txt.get("model") or txt.get("md"),
        manufacturer=txt.get("manufacturer") or txt.get("vendor"),
        alive=True,
        protocol_data={"mdns": summary},
    )

    advertised = set(services) | {inst.replace(".local", "") for inst in instances}
    camera_hits = sorted(
        service for service in CAMERA_SERVICES
        if any(service in item for item in advertised)
    )
    if camera_hits:
        observation.evidence.append(
            Evidence(
                source=DiscoverySource.MDNS,
                signal="mdns.camera_service",
                detail=f"mDNS advertises camera service {', '.join(camera_hits)}",
                weight=0.65,
            )
        )

    # Device-type hints from non-camera services.
    for marker, hint in SERVICE_TYPE_HINTS.items():
        if any(marker in item for item in advertised):
            summary["device_hint"] = hint
            observation.evidence.append(
                Evidence(
                    source=DiscoverySource.MDNS,
                    signal=f"mdns.service_type.{hint}",
                    detail=f"mDNS advertises {marker}, indicating a {hint}",
                    weight=0.0,
                )
            )
            break

    keyword = text_mentions_camera_vendor(
        hostname, " ".join(instances[:20]), " ".join(f"{k}={v}" for k, v in txt.items())
    )
    if keyword:
        observation.evidence.append(
            Evidence(
                source=DiscoverySource.MDNS,
                signal="mdns.camera_vendor",
                detail=f"mDNS records mention camera vendor '{keyword}'",
                weight=0.5,
            )
        )

    return observation


async def discover(
    local_ip: Optional[str] = None, timeout: Optional[float] = None
) -> List[Observation]:
    """Run mDNS discovery and return one observation per responding host."""
    wait = timeout if timeout is not None else settings.udp_discovery_timeout
    try:
        per_host = await asyncio.to_thread(_collect, local_ip, wait)
    except Exception as exc:  # pragma: no cover - defensive
        logger.warning("mDNS discovery failed: %s", exc)
        return []
    return [_build_observation(ip, data) for ip, data in per_host.items()]
