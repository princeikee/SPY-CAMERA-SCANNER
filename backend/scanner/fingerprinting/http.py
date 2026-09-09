"""HTTP/HTTPS fingerprinting.

Improvements over the original single 2048-byte read of ``/``:

* reads until the response is complete (bounded), so ``<title>`` in a chunked
  or slow response is not missed
* parses status, headers, redirects, WWW-Authenticate realm and content type
* follows one same-host redirect, which is what camera login pages do
* probes ``/onvif/device_service``, whose mere presence is a solid camera
  indicator

Bounded by design: one redirect, a byte cap, short timeouts, LAN targets only.
No credentials are sent and no authentication is attempted.
"""
from __future__ import annotations

import asyncio
import logging
import re
import ssl
from typing import Dict, List, Optional, Tuple

from config import TLS_PORTS, settings
from scanner.fingerprinting.oui import text_mentions_camera_vendor
from scanner.models import DiscoverySource, Evidence, PortState, ServiceInfo

logger = logging.getLogger(__name__)

_STATUS_RE = re.compile(r"^HTTP/1\.[01]\s+(\d{3})\s*(.*)$", re.IGNORECASE)
_HEADER_RE = re.compile(r"^([A-Za-z0-9\-]+):\s*(.*)$")
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_REALM_RE = re.compile(r'realm\s*=\s*"([^"]*)"', re.IGNORECASE)

# Substrings in a page title, server header or body that indicate a camera
# web UI. Kept short and specific to limit false positives.
CAMERA_HTTP_MARKERS = [
    "ipcam", "ip camera", "netcam", "network camera", "webcam",
    "surveillance", "nvr", "dvr", "video recorder", "camera login",
    "hikvision", "dahua", "reolink", "foscam", "amcrest", "axis",
    "vivotek", "mobotix", "uniview", "wansview", "goahead", "xmeye",
    "milesight", "avtech", "geovision", "ezviz", "doorbell", "onvif",
]

# Server headers common to embedded camera HTTP stacks.
CAMERA_SERVER_MARKERS = [
    "hikvision", "dahua", "app-webs", "goahead-webs", "dnvrs-webs",
    "boa/", "thttpd", "jaws/", "alphapd",
]

# Markers that mean "definitely not a camera" - used as negative evidence.
NON_CAMERA_MARKERS = {
    "printer": ["printer", "ipp/", "cups", "jetdirect", "laserjet", "officejet",
                "brother", "epson stylus", "kyocera", "print server"],
    "nas": ["synology", "diskstation", "qnap", "truenas", "freenas", "openmediavault"],
    "router": ["router", "gateway", "openwrt", "dd-wrt", "pfsense", "mikrotik",
               "tp-link wireless", "netgear", "asuswrt", "unifi"],
}


def _tls_context() -> ssl.SSLContext:
    """A permissive TLS context.

    Embedded devices ship self-signed certificates with wrong hostnames; the
    goal is to read the banner, not to validate the chain.
    """
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.set_ciphers("DEFAULT:@SECLEVEL=0")
    return context


def parse_http_response(payload: str) -> Dict[str, object]:
    """Parse a raw HTTP response into its useful parts.

    Pure function so it can be tested against captured camera responses.
    """
    result: Dict[str, object] = {
        "status": None,
        "reason": None,
        "headers": {},
        "title": None,
        "server": None,
        "realm": None,
        "requires_auth": False,
        "content_type": None,
        "location": None,
        "body": "",
    }
    if not payload:
        return result

    head, _, body = payload.partition("\r\n\r\n")
    if not _:
        head, _, body = payload.partition("\n\n")

    lines = head.replace("\r\n", "\n").split("\n")
    if lines:
        status_match = _STATUS_RE.match(lines[0].strip())
        if status_match:
            result["status"] = int(status_match.group(1))
            result["reason"] = status_match.group(2).strip() or None

    headers: Dict[str, str] = {}
    for line in lines[1:]:
        header_match = _HEADER_RE.match(line.strip())
        if header_match:
            headers[header_match.group(1).lower()] = header_match.group(2).strip()
    result["headers"] = headers
    result["server"] = headers.get("server")
    result["content_type"] = headers.get("content-type")
    result["location"] = headers.get("location")
    result["body"] = body

    auth = headers.get("www-authenticate")
    if auth:
        result["requires_auth"] = True
        realm_match = _REALM_RE.search(auth)
        if realm_match:
            result["realm"] = realm_match.group(1).strip() or None
    if result["status"] == 401:
        result["requires_auth"] = True

    title_match = _TITLE_RE.search(body)
    if title_match:
        result["title"] = re.sub(r"\s+", " ", title_match.group(1)).strip()[:200]

    return result


async def _request(
    ip: str, port: int, path: str = "/", use_tls: Optional[bool] = None
) -> Optional[str]:
    """Issue one bounded GET and return the raw response text."""
    tls = use_tls if use_tls is not None else (port in TLS_PORTS)
    writer = None
    try:
        context = _tls_context() if tls else None
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port, ssl=context),
            timeout=settings.http_timeout,
        )
        request = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {ip}\r\n"
            "User-Agent: SpyCamScanner/2.0\r\n"
            "Accept: */*\r\n"
            "Connection: close\r\n\r\n"
        )
        writer.write(request.encode("ascii", errors="ignore"))
        await writer.drain()

        # Read until EOF or the byte cap, so a chunked body still yields a
        # complete <title>.
        chunks: List[bytes] = []
        total = 0
        while total < settings.max_http_body_bytes:
            chunk = await asyncio.wait_for(
                reader.read(8192), timeout=settings.http_timeout
            )
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        return b"".join(chunks).decode("utf-8", errors="ignore")
    except (OSError, asyncio.TimeoutError, ssl.SSLError, ValueError):
        return None
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except (OSError, asyncio.CancelledError):
                pass


async def probe_onvif_endpoint(
    ip: str, port: int, root: Optional[Dict[str, object]] = None
) -> bool:
    """Check whether a real /onvif/device_service endpoint exists.

    Status code alone is not enough. Plenty of routers and embedded web UIs
    answer *any* unknown path with their normal 200 page (a soft 404), which
    would make every such device look like a camera. So a positive result
    additionally requires either:

    * ``405 Method Not Allowed`` - a GET rejected by a real SOAP endpoint, or
    * SOAP/XML/ONVIF indicators in the content type, body or auth realm.

    A response that simply mirrors the root page is treated as a catch-all.
    """
    raw = await _request(ip, port, "/onvif/device_service")
    if raw is None:
        return False

    parsed = parse_http_response(raw)
    status = parsed.get("status")
    if status is None or status == 404:
        return False

    body = str(parsed.get("body") or "")
    content_type = str(parsed.get("content_type") or "").lower()
    realm = str(parsed.get("realm") or "").lower()
    title = str(parsed.get("title") or "")

    # A catch-all handler returns the same page as "/".
    if root is not None:
        same_title = title and title == str(root.get("title") or "")
        same_body = body and body == str(root.get("body") or "")
        if same_title or same_body:
            return False

    lowered_body = body[:4096].lower()
    indicators = (
        "xml" in content_type
        or "soap" in content_type
        or "onvif" in lowered_body
        or "soap" in lowered_body
        or "envelope" in lowered_body
        or "wsdl" in lowered_body
        or "onvif" in realm
    )

    # A GET on a genuine SOAP endpoint is commonly rejected by method.
    if status == 405:
        return True

    return bool(indicators)


def _detect_markers(haystack: str) -> Tuple[List[str], Optional[str]]:
    """Find camera markers and any non-camera device hint in the text."""
    camera_hits = [marker for marker in CAMERA_HTTP_MARKERS if marker and marker in haystack]
    device_hint = None
    for hint, markers in NON_CAMERA_MARKERS.items():
        if any(marker in haystack for marker in markers):
            device_hint = hint
            break
    return camera_hits, device_hint


async def fingerprint(ip: str, port: int) -> Tuple[ServiceInfo, List[Evidence]]:
    """Fingerprint an HTTP(S) port, returning the service plus evidence."""
    tls = port in TLS_PORTS
    service = ServiceInfo(
        port=port,
        service="HTTPS" if tls else "HTTP",
        state=PortState.OPEN,
    )
    evidence: List[Evidence] = []

    raw = await _request(ip, port, "/")
    if raw is None and not tls:
        # Some devices serve TLS on non-standard ports; retry once.
        raw = await _request(ip, port, "/", use_tls=True)
        if raw is not None:
            service.service = "HTTPS"
            tls = True

    if raw is None:
        service.notes.append("Port open but no HTTP response within timeout")
        return service, evidence

    parsed = parse_http_response(raw)

    # Follow a single same-host redirect - camera root paths usually 302 to
    # a login page, which is where the identifying title lives.
    location = parsed.get("location")
    if parsed.get("status") in {301, 302, 303, 307, 308} and isinstance(location, str):
        path = location
        if location.startswith("http"):
            match = re.match(r"https?://([^/]+)(/.*)?$", location)
            # Only follow if it stays on the same host.
            if match and match.group(1).split(":")[0] == ip:
                path = match.group(2) or "/"
            else:
                path = None
        if path:
            followed = await _request(ip, port, path, use_tls=tls)
            if followed:
                followed_parsed = parse_http_response(followed)
                service.notes.append(f"Redirected to {path}")
                # Keep whichever response actually carries a title.
                if followed_parsed.get("title") or not parsed.get("title"):
                    parsed = followed_parsed

    service.product = parsed.get("server")  # type: ignore[assignment]
    service.banner = parsed.get("title") or parsed.get("server")  # type: ignore[assignment]
    service.requires_auth = bool(parsed.get("requires_auth"))
    service.auth_realm = parsed.get("realm")  # type: ignore[assignment]
    service.raw = raw[:2048]

    if parsed.get("status"):
        service.notes.append(f"HTTP {parsed['status']}")
    if parsed.get("server"):
        service.notes.append(f"Server: {parsed['server']}")
    if parsed.get("title"):
        service.notes.append(f"Title: {parsed['title']}")
    if service.auth_realm:
        service.notes.append(f"Auth realm: {service.auth_realm}")

    body_sample = str(parsed.get("body", ""))[:8192].lower()
    haystack = " ".join(
        str(value).lower()
        for value in [
            parsed.get("title"), parsed.get("server"), parsed.get("realm"), body_sample
        ]
        if value
    )

    camera_hits, device_hint = _detect_markers(haystack)

    server_header = str(parsed.get("server") or "").lower()
    server_hit = next(
        (marker for marker in CAMERA_SERVER_MARKERS if marker and marker in server_header),
        None,
    )

    vendor_keyword = text_mentions_camera_vendor(
        parsed.get("title"), parsed.get("server"), parsed.get("realm")  # type: ignore[arg-type]
    )

    if vendor_keyword:
        evidence.append(
            Evidence(
                source=DiscoverySource.HTTP,
                signal="http.vendor_fingerprint",
                detail=f"HTTP fingerprint identifies camera vendor '{vendor_keyword}' on port {port}",
                weight=0.75,
                raw=str(parsed.get("title") or parsed.get("server")),
            )
        )
    elif camera_hits:
        evidence.append(
            Evidence(
                source=DiscoverySource.HTTP,
                signal="http.camera_ui",
                detail=f"Camera web interface markers on port {port}: {', '.join(camera_hits[:3])}",
                weight=0.55,
                raw=str(parsed.get("title")),
            )
        )

    if server_hit and not vendor_keyword:
        evidence.append(
            Evidence(
                source=DiscoverySource.HTTP,
                signal="http.embedded_server",
                detail=f"Embedded web server '{parsed.get('server')}' typical of cameras",
                weight=0.3,
                raw=str(parsed.get("server")),
            )
        )

    if device_hint:
        service.notes.append(f"Device hint: {device_hint}")
        evidence.append(
            Evidence(
                source=DiscoverySource.HTTP,
                signal=f"http.device_type.{device_hint}",
                detail=f"HTTP interface identifies this as a {device_hint}",
                weight=0.0,
            )
        )

    # The ONVIF service endpoint is a strong, cheap check. The root response
    # is passed in so a catch-all handler can be told apart from a real one.
    if await probe_onvif_endpoint(ip, port, parsed):
        service.notes.append("ONVIF device service endpoint present")
        evidence.append(
            Evidence(
                source=DiscoverySource.HTTP,
                signal="http.onvif_endpoint",
                detail=f"/onvif/device_service responds on port {port}",
                weight=0.8,
            )
        )

    return service, evidence
