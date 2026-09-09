"""Protocol parsing tests.

Every payload here is in the real wire format the device would send, so the
parsers are exercised against realistic input rather than mocks of
themselves. No network access.
"""
from __future__ import annotations

import struct

import pytest

from scanner.discovery import arp, mdns, nmap, onvif, ssdp
from scanner.fingerprinting import http as http_fp
from scanner.fingerprinting import rtsp as rtsp_fp


# ---------------------------------------------------------------------------
# ONVIF WS-Discovery
# ---------------------------------------------------------------------------

HIKVISION_PROBE_MATCH = """<?xml version="1.0" encoding="UTF-8"?>
<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
              xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
              xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"
              xmlns:dn="http://www.onvif.org/ver10/network/wsdl">
  <env:Header>
    <wsa:MessageID>uuid:8d2b7d1e-1f2a-4c3b-9f0e-5a6b7c8d9e0f</wsa:MessageID>
    <wsa:RelatesTo>uuid:cafe</wsa:RelatesTo>
  </env:Header>
  <env:Body>
    <d:ProbeMatches>
      <d:ProbeMatch>
        <wsa:EndpointReference>
          <wsa:Address>urn:uuid:2419d68a-2dd2-21b2-a205-b4a382112233</wsa:Address>
        </wsa:EndpointReference>
        <d:Types>dn:NetworkVideoTransmitter tds:Device</d:Types>
        <d:Scopes>onvif://www.onvif.org/type/video_encoder onvif://www.onvif.org/name/HIKVISION onvif://www.onvif.org/hardware/DS-2CD2042WD-I onvif://www.onvif.org/location/Hallway</d:Scopes>
        <d:XAddrs>http://192.168.1.64/onvif/device_service</d:XAddrs>
        <d:MetadataVersion>1</d:MetadataVersion>
      </d:ProbeMatch>
    </d:ProbeMatches>
  </env:Body>
</env:Envelope>"""


def test_onvif_parses_network_video_transmitter():
    parsed = onvif.parse_probe_match(HIKVISION_PROBE_MATCH)
    assert parsed is not None
    assert parsed["is_nvt"] is True
    assert "NetworkVideoTransmitter" in parsed["local_types"]


def test_onvif_extracts_scopes():
    parsed = onvif.parse_probe_match(HIKVISION_PROBE_MATCH)
    assert parsed["name"] == "HIKVISION"
    assert parsed["hardware"] == "DS-2CD2042WD-I"
    assert parsed["location"] == "Hallway"
    assert parsed["service_urls"] == ["http://192.168.1.64/onvif/device_service"]
    assert parsed["endpoint"].startswith("urn:uuid:")


def test_onvif_observation_carries_strong_evidence():
    parsed = onvif.parse_probe_match(HIKVISION_PROBE_MATCH)
    observation = onvif._observation_from("192.168.1.64", parsed)

    signals = {e.signal: e for e in observation.evidence}
    assert "onvif.network_video_transmitter" in signals
    assert signals["onvif.network_video_transmitter"].weight >= 0.9
    # The scope names a camera vendor, which is separate corroboration.
    assert "onvif.vendor_scope" in signals
    assert observation.model == "DS-2CD2042WD-I"


def test_onvif_non_nvt_device_is_weaker():
    payload = HIKVISION_PROBE_MATCH.replace(
        "dn:NetworkVideoTransmitter tds:Device", "tds:Device"
    )
    parsed = onvif.parse_probe_match(payload)
    assert parsed["is_nvt"] is False
    observation = onvif._observation_from("192.168.1.64", parsed)
    nvt = [e for e in observation.evidence if e.signal == "onvif.network_video_transmitter"]
    assert nvt == []


def test_onvif_ignores_garbage():
    assert onvif.parse_probe_match("not xml at all") is None
    assert onvif.parse_probe_match("<html><body>hi</body></html>") is None


def test_onvif_probe_is_valid_soap():
    probe = onvif.build_probe().decode()
    assert "NetworkVideoTransmitter" in probe
    assert "http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe" in probe
    assert "uuid:" in probe


def test_onvif_extracts_ip_from_service_url():
    assert onvif._ip_from_service_urls(["http://192.168.1.64/onvif/device_service"]) == "192.168.1.64"
    assert onvif._ip_from_service_urls(["http://camera.local/onvif"]) is None


# ---------------------------------------------------------------------------
# RTSP
# ---------------------------------------------------------------------------

RTSP_401 = (
    "RTSP/1.0 401 Unauthorized\r\n"
    "CSeq: 1\r\n"
    "WWW-Authenticate: Digest realm=\"IP Camera(C6496)\", nonce=\"4e4f4e4345\"\r\n"
    "Server: Hikvision-Webs/1.0\r\n"
    "\r\n"
)

RTSP_200 = (
    "RTSP/1.0 200 OK\r\n"
    "CSeq: 1\r\n"
    "Public: OPTIONS, DESCRIBE, SETUP, TEARDOWN, PLAY, PAUSE\r\n"
    "Server: Dahua Rtsp Server\r\n"
    "\r\n"
)


def test_rtsp_parses_digest_realm():
    parsed = rtsp_fp.parse_rtsp_response(RTSP_401)
    assert parsed["status"] == 401
    assert parsed["realm"] == "IP Camera(C6496)"
    assert parsed["auth_scheme"] == "Digest"
    assert parsed["requires_auth"] is True
    assert parsed["server"] == "Hikvision-Webs/1.0"


def test_rtsp_parses_public_methods():
    parsed = rtsp_fp.parse_rtsp_response(RTSP_200)
    assert parsed["status"] == 200
    assert "DESCRIBE" in parsed["methods"]
    assert "PLAY" in parsed["methods"]
    assert parsed["requires_auth"] is False


def test_rtsp_handles_empty_response():
    parsed = rtsp_fp.parse_rtsp_response("")
    assert parsed["status"] is None
    assert parsed["methods"] == []


def test_rtsp_realm_is_vendor_evidence():
    """The realm names the vendor - the signal the old code discarded."""
    from scanner.fingerprinting.oui import text_mentions_camera_vendor

    parsed = rtsp_fp.parse_rtsp_response(RTSP_401)
    assert text_mentions_camera_vendor(parsed["server"], parsed["realm"]) is not None


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------

HTTP_CAMERA = (
    "HTTP/1.1 200 OK\r\n"
    "Server: App-webs/\r\n"
    "Content-Type: text/html\r\n"
    "WWW-Authenticate: Digest realm=\"Hikvision\", qop=\"auth\"\r\n"
    "\r\n"
    "<html><head><title>HIKVISION Network Camera</title></head><body></body></html>"
)

HTTP_REDIRECT = (
    "HTTP/1.1 302 Found\r\n"
    "Location: /doc/page/login.asp\r\n"
    "Server: webserver\r\n"
    "\r\n"
)

HTTP_PRINTER = (
    "HTTP/1.1 200 OK\r\n"
    "Server: HP HTTP Server\r\n"
    "Content-Type: text/html\r\n"
    "\r\n"
    "<html><head><title>HP LaserJet MFP M428</title></head></html>"
)


def test_http_parses_title_and_headers():
    parsed = http_fp.parse_http_response(HTTP_CAMERA)
    assert parsed["status"] == 200
    assert parsed["title"] == "HIKVISION Network Camera"
    assert parsed["server"] == "App-webs/"
    assert parsed["realm"] == "Hikvision"
    assert parsed["requires_auth"] is True


def test_http_parses_redirect_location():
    parsed = http_fp.parse_http_response(HTTP_REDIRECT)
    assert parsed["status"] == 302
    assert parsed["location"] == "/doc/page/login.asp"


def test_http_detects_camera_markers():
    parsed = http_fp.parse_http_response(HTTP_CAMERA)
    haystack = f"{parsed['title']} {parsed['server']}".lower()
    hits, hint = http_fp._detect_markers(haystack)
    assert "hikvision" in hits
    assert hint is None


def test_http_detects_printer_as_non_camera():
    parsed = http_fp.parse_http_response(HTTP_PRINTER)
    haystack = f"{parsed['title']} {parsed['server']}".lower()
    _, hint = http_fp._detect_markers(haystack)
    assert hint == "printer"


def test_http_handles_body_without_title():
    parsed = http_fp.parse_http_response("HTTP/1.1 401 Unauthorized\r\n\r\n")
    assert parsed["status"] == 401
    assert parsed["title"] is None


def test_http_handles_garbage():
    parsed = http_fp.parse_http_response("\x00\xff binary junk")
    assert parsed["status"] is None


# --- /onvif/device_service detection ---------------------------------------
#
# Regression: a real router was flagged as an IP Camera at 80% confidence
# because it answered *every* unknown path with its normal 200 page. Status
# code alone must not be treated as proof the endpoint exists.

ROUTER_ROOT = (
    "HTTP/1.1 200 OK\r\n"
    "Server: lighttpd\r\n"
    "Content-Type: text/html\r\n"
    "\r\n"
    "<html><head><title>Router Admin</title></head><body>Login</body></html>"
)

ONVIF_SOAP_FAULT = (
    "HTTP/1.1 400 Bad Request\r\n"
    "Content-Type: application/soap+xml; charset=utf-8\r\n"
    "\r\n"
    "<SOAP-ENV:Envelope><SOAP-ENV:Body><SOAP-ENV:Fault/></SOAP-ENV:Body></SOAP-ENV:Envelope>"
)


@pytest.mark.asyncio
async def test_onvif_endpoint_rejects_router_catch_all(monkeypatch):
    """A soft-404 that echoes the root page is not an ONVIF endpoint."""
    async def fake_request(ip, port, path="/", use_tls=None):
        return ROUTER_ROOT

    monkeypatch.setattr(http_fp, "_request", fake_request)
    root = http_fp.parse_http_response(ROUTER_ROOT)
    assert await http_fp.probe_onvif_endpoint("192.168.1.1", 80, root) is False


@pytest.mark.asyncio
async def test_onvif_endpoint_accepts_soap_fault(monkeypatch):
    """A SOAP fault means a real ONVIF service is listening."""
    async def fake_request(ip, port, path="/", use_tls=None):
        return ONVIF_SOAP_FAULT

    monkeypatch.setattr(http_fp, "_request", fake_request)
    root = http_fp.parse_http_response(ROUTER_ROOT)
    assert await http_fp.probe_onvif_endpoint("192.168.1.64", 80, root) is True


@pytest.mark.asyncio
async def test_onvif_endpoint_accepts_method_not_allowed(monkeypatch):
    async def fake_request(ip, port, path="/", use_tls=None):
        return "HTTP/1.1 405 Method Not Allowed\r\nAllow: POST\r\n\r\n"

    monkeypatch.setattr(http_fp, "_request", fake_request)
    assert await http_fp.probe_onvif_endpoint("192.168.1.64", 80, None) is True


@pytest.mark.asyncio
async def test_onvif_endpoint_rejects_404(monkeypatch):
    async def fake_request(ip, port, path="/", use_tls=None):
        return "HTTP/1.1 404 Not Found\r\n\r\nnope"

    monkeypatch.setattr(http_fp, "_request", fake_request)
    assert await http_fp.probe_onvif_endpoint("192.168.1.1", 80, None) is False


# ---------------------------------------------------------------------------
# SSDP
# ---------------------------------------------------------------------------

SSDP_RESPONSE = (
    "HTTP/1.1 200 OK\r\n"
    "CACHE-CONTROL: max-age=1800\r\n"
    "LOCATION: http://192.168.1.1:5000/rootDesc.xml\r\n"
    "SERVER: OpenWRT/21.02 UPnP/1.1 MiniUPnPd/2.2.1\r\n"
    "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n"
    "USN: uuid:abcd::urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n"
    "\r\n"
)

UPNP_DESCRIPTION = """<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <device>
    <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
    <friendlyName>Home Router</friendlyName>
    <manufacturer>OpenWRT</manufacturer>
    <modelName>MiniUPnPd</modelName>
    <serviceList>
      <service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType></service>
    </serviceList>
  </device>
</root>"""


def test_ssdp_parses_headers():
    headers = ssdp.parse_ssdp_response(SSDP_RESPONSE)
    assert headers["st"] == "urn:schemas-upnp-org:device:InternetGatewayDevice:1"
    assert headers["location"] == "http://192.168.1.1:5000/rootDesc.xml"
    assert "MiniUPnPd" in headers["server"]


def test_ssdp_parses_device_description():
    parsed = ssdp.parse_device_description(UPNP_DESCRIPTION)
    assert parsed["friendly_name"] == "Home Router"
    assert parsed["manufacturer"] == "OpenWRT"
    assert "InternetGatewayDevice" in parsed["device_type"]
    assert any("WANIPConnection" in s for s in parsed["services"])


def test_ssdp_gateway_recognised_as_non_camera():
    haystack = SSDP_RESPONSE.lower()
    assert any(marker in haystack for marker in ssdp.NON_CAMERA_DEVICE_TYPES)


def test_ssdp_handles_bad_xml():
    assert ssdp.parse_device_description("<not-xml") == {}


# ---------------------------------------------------------------------------
# mDNS
# ---------------------------------------------------------------------------

def build_mdns_packet(name: str, target: str) -> bytes:
    """Build a minimal mDNS response with one PTR record."""
    header = struct.pack("!HHHHHH", 0, 0x8400, 0, 1, 0, 0)
    encoded_name = mdns.encode_name(name)
    rdata = mdns.encode_name(target)
    record = encoded_name + struct.pack("!HHIH", 12, 1, 120, len(rdata)) + rdata
    return header + record


def test_mdns_encodes_and_decodes_names():
    encoded = mdns.encode_name("_rtsp._tcp.local")
    decoded, _ = mdns.decode_name(encoded, 0)
    assert decoded == "_rtsp._tcp.local"


def test_mdns_parses_ptr_record():
    packet = build_mdns_packet("_rtsp._tcp.local", "FrontDoor._rtsp._tcp.local")
    parsed = mdns.parse_response(packet)
    assert "_rtsp._tcp" in parsed["services"]
    assert "FrontDoor._rtsp._tcp.local" in parsed["instances"]


def test_mdns_rtsp_service_is_camera_evidence():
    packet = build_mdns_packet("_rtsp._tcp.local", "FrontDoor._rtsp._tcp.local")
    parsed = mdns.parse_response(packet)
    observation = mdns._build_observation(
        "192.168.1.80",
        {
            "services": parsed["services"],
            "instances": parsed["instances"],
            "txt": {},
            "hostnames": set(),
            "ports": {},
        },
    )
    assert any(e.signal == "mdns.camera_service" for e in observation.evidence)


def test_mdns_printer_service_is_a_type_hint_not_camera_evidence():
    packet = build_mdns_packet("_ipp._tcp.local", "OfficeJet._ipp._tcp.local")
    parsed = mdns.parse_response(packet)
    observation = mdns._build_observation(
        "192.168.1.81",
        {
            "services": parsed["services"],
            "instances": parsed["instances"],
            "txt": {},
            "hostnames": set(),
            "ports": {},
        },
    )
    signals = {e.signal for e in observation.evidence}
    assert "mdns.service_type.printer" in signals
    assert "mdns.camera_service" not in signals


def test_mdns_survives_truncated_packet():
    parsed = mdns.parse_response(b"\x00\x01\x02")
    assert parsed["services"] == set()


def test_mdns_name_decompression_does_not_loop():
    """A self-referential compression pointer must terminate."""
    data = b"\x00" * 12 + b"\xc0\x0c"
    decoded, _ = mdns.decode_name(data, 12)
    assert isinstance(decoded, str)


# ---------------------------------------------------------------------------
# ARP
# ---------------------------------------------------------------------------

WINDOWS_ARP = """
Interface: 192.168.1.10 --- 0xa
  Internet Address      Physical Address      Type
  192.168.1.1           b4-a3-82-11-22-33     dynamic
  192.168.1.64          bc-ad-28-aa-bb-cc     dynamic
  224.0.0.22            01-00-5e-00-00-16     static
  255.255.255.255       ff-ff-ff-ff-ff-ff     static
"""

LINUX_IP_NEIGH = """192.168.1.1 dev eth0 lladdr b4:a3:82:11:22:33 REACHABLE
192.168.1.64 dev eth0 lladdr bc:ad:28:aa:bb:cc STALE
"""


def test_arp_parses_windows_output():
    entries = arp.parse_arp_output(WINDOWS_ARP)
    assert entries["192.168.1.1"]["mac"] == "B4:A3:82:11:22:33"
    assert entries["192.168.1.64"]["mac"] == "BC:AD:28:AA:BB:CC"


def test_arp_excludes_multicast_and_broadcast():
    entries = arp.parse_arp_output(WINDOWS_ARP)
    assert "224.0.0.22" not in entries
    assert "255.255.255.255" not in entries


def test_arp_parses_linux_ip_neigh():
    entries = arp.parse_arp_output(LINUX_IP_NEIGH)
    assert entries["192.168.1.1"]["mac"] == "B4:A3:82:11:22:33"
    assert entries["192.168.1.1"]["interface"] == "eth0"


# ---------------------------------------------------------------------------
# nmap (enrichment only)
# ---------------------------------------------------------------------------

NMAP_XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="192.168.1.64" addrtype="ipv4"/>
    <address addr="BC:AD:28:AA:BB:CC" addrtype="mac" vendor="Hangzhou Hikvision"/>
    <hostnames><hostname name="camera.lan"/></hostnames>
    <ports>
      <port protocol="tcp" portid="554">
        <state state="open"/>
        <service name="rtsp" product="Hikvision RTSP" version="1.0"/>
      </port>
      <port protocol="tcp" portid="23">
        <state state="closed"/>
      </port>
    </ports>
  </host>
  <host>
    <status state="down"/>
    <address addr="192.168.1.99" addrtype="ipv4"/>
  </host>
</nmaprun>"""


def test_nmap_parses_hosts_and_services():
    observations = nmap.parse_nmap_xml(NMAP_XML)
    assert len(observations) == 1          # the "down" host is skipped
    obs = observations[0]
    assert obs.ip == "192.168.1.64"
    assert obs.mac == "BC:AD:28:AA:BB:CC"
    assert obs.vendor == "Hangzhou Hikvision"
    assert obs.hostname == "camera.lan"
    assert obs.open_ports == [554]


def test_nmap_records_closed_ports_distinctly():
    observations = nmap.parse_nmap_xml(NMAP_XML)
    from scanner.models import PortState
    assert observations[0].port_states[23] is PortState.CLOSED


def test_nmap_bad_xml_returns_empty_not_crash():
    assert nmap.parse_nmap_xml("<broken") == []
