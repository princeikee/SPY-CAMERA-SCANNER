"""Device type classification.

Driven by *positive* identification only. Security risk is never an input:
the old code returned "Possible Camera" whenever risk >= 30, which is why an
insecure router or printer was labelled a camera.

Order matters. Strong self-declarations (ONVIF, UPnP device type, mDNS
service) are checked before weaker port heuristics, and camera classification
requires real camera confidence rather than a couple of open ports.
"""
from __future__ import annotations

from typing import Optional, Set

from scanner.fingerprinting.oui import VendorCategory, vendor_category
from scanner.models import Device, DeviceType

# Ports that identify a DVR/NVR rather than a single camera.
NVR_PORTS = {37777, 34567, 8200}

_HINT_TO_TYPE = {
    "printer": DeviceType.PRINTER,
    "nas": DeviceType.NAS,
    "router": DeviceType.ROUTER,
    "computer": DeviceType.COMPUTER,
    "phone": DeviceType.PHONE,
    "iot": DeviceType.IOT,
    "camera": DeviceType.IP_CAMERA,
}

_VENDOR_CATEGORY_TO_TYPE = {
    VendorCategory.PRINTER: DeviceType.PRINTER,
    VendorCategory.NAS: DeviceType.NAS,
    VendorCategory.NETWORK: DeviceType.ROUTER,
    VendorCategory.PHONE: DeviceType.PHONE,
    VendorCategory.COMPUTER: DeviceType.COMPUTER,
    VendorCategory.IOT: DeviceType.IOT,
    VendorCategory.VIRTUAL: DeviceType.COMPUTER,
}


def _declared_hint(device: Device) -> Optional[str]:
    """A device-type hint the device announced about itself.

    These come from SSDP UPnP device types, mDNS service types and HTTP
    interface markers - all self-declarations, so they outrank guesswork.
    """
    for item in device.evidence:
        for prefix in (".device_type.", ".service_type."):
            if prefix in item.signal:
                return item.signal.rsplit(".", 1)[-1]
    return None


def _is_gateway(device: Device, gateway_ip: Optional[str]) -> bool:
    if gateway_ip and device.ip == gateway_ip:
        return True
    # Fallback heuristic when the gateway could not be read from the routing
    # table: .1/.254 running DNS is almost always the router.
    last_octet = device.ip.rsplit(".", 1)[-1]
    return last_octet in {"1", "254"} and 53 in device.open_ports


def classify(device: Device, gateway_ip: Optional[str] = None) -> DeviceType:
    """Determine a device's type from positive evidence."""
    ports: Set[int] = set(device.open_ports)
    signals = set(device.evidence_signals())

    # 1. ONVIF self-declaration is definitive.
    if "onvif.network_video_transmitter" in signals:
        return DeviceType.DVR_NVR if ports & NVR_PORTS else DeviceType.IP_CAMERA

    # 2. Strong camera confidence from combined independent evidence.
    if device.camera_confidence >= 60:
        return DeviceType.DVR_NVR if ports & NVR_PORTS else DeviceType.IP_CAMERA

    # 3. A DVR control port plus any supporting camera evidence.
    if ports & NVR_PORTS and device.camera_confidence >= 30:
        return DeviceType.DVR_NVR

    # 4. Self-declared type from SSDP/mDNS/HTTP.
    hint = _declared_hint(device)
    if hint and hint in _HINT_TO_TYPE:
        if hint == "camera":
            # Only honour a camera hint if confidence agrees; a lone mDNS
            # _rtsp record could be a media server.
            if device.camera_confidence >= 30:
                return DeviceType.DVR_NVR if ports & NVR_PORTS else DeviceType.IP_CAMERA
        else:
            return _HINT_TO_TYPE[hint]

    # 5. Router / access point.
    if _is_gateway(device, gateway_ip):
        return DeviceType.ROUTER
    if 53 in ports and ports & {80, 443}:
        return DeviceType.ROUTER

    # 6. Service-based identification for the remaining common types.
    if ports & {631, 9100, 515}:
        return DeviceType.PRINTER
    if ports & {5000, 5001} and ports & {139, 445}:
        return DeviceType.NAS
    if 62078 in ports:
        return DeviceType.PHONE
    if ports & {9295, 9296}:
        return DeviceType.IOT          # game console / media device
    if ports & {139, 445} or (22 in ports and ports & {3389, 5900}):
        return DeviceType.COMPUTER
    if 5060 in ports:
        return DeviceType.PHONE
    if 3389 in ports:
        return DeviceType.COMPUTER

    # 7. MAC vendor category, when the OUI is known and not randomised.
    category = vendor_category(device.mac)
    if category is VendorCategory.CAMERA:
        # A camera-vendor MAC with no supporting evidence is suggestive but
        # not sufficient; report IoT rather than overclaiming.
        return DeviceType.IP_CAMERA if device.camera_confidence >= 40 else DeviceType.IOT
    if category in _VENDOR_CATEGORY_TO_TYPE:
        return _VENDOR_CATEGORY_TO_TYPE[category]

    # 8. A device that answered discovery but exposes nothing identifiable.
    if not ports:
        return DeviceType.UNKNOWN

    return DeviceType.UNKNOWN
