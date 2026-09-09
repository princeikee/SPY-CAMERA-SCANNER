"""Camera confidence scoring.

Answers exactly one question: how likely is it that this device is a camera?
Security exposure is scored separately in ``risk.py`` and never feeds in here
- that conflation was why the old scanner labelled insecure routers and
printers as cameras.

Signals combine with **noisy-OR** rather than addition:

    confidence = 1 - product(1 - weight_i)

Each weight is "probability this signal alone means camera". Independent weak
signals therefore accumulate without ever summing past certainty, and one
definitive signal (ONVIF NetworkVideoTransmitter, 0.95) dominates as it
should. Plain addition would let three unrelated open ports fake a 60%.
"""
from __future__ import annotations

from typing import Iterable, List, Tuple

from config import CAMERA_HINT_PORTS, PORT_LABELS
from scanner.fingerprinting.oui import VendorCategory, vendor_category, vendor_name
from scanner.models import Device, DiscoverySource, Evidence

# Hostname fragments that hint at a camera. Weak on their own: a machine
# called "webcam-pc" is not a camera.
HOSTNAME_MARKERS = [
    "cam", "ipc", "nvr", "dvr", "surveil", "doorbell", "hikvision",
    "dahua", "reolink", "foscam", "amcrest", "axis", "wyze", "ezviz",
]

# Device-type hints from SSDP/mDNS/HTTP that argue against a camera. Each
# reduces the final confidence, so a UPnP router that happens to expose an
# RTSP-ish port does not drift upwards.
NEGATIVE_HINT_SIGNALS = {
    "printer": 0.75,
    "nas": 0.6,
    "router": 0.6,
    "computer": 0.5,
    "phone": 0.5,
}


def _port_evidence(open_ports: Iterable[int]) -> List[Evidence]:
    """Weak evidence from camera-associated ports.

    Deliberately low weight: an open port is a hint, never proof. 554 is
    slightly stronger than the vendor-specific control ports.
    """
    evidence: List[Evidence] = []
    hits = sorted(set(open_ports) & CAMERA_HINT_PORTS)
    if not hits:
        return evidence

    for port in hits:
        label = PORT_LABELS.get(port, str(port))
        weight = 0.25 if port in {554, 8554} else 0.15
        evidence.append(
            Evidence(
                source=DiscoverySource.TCP,
                signal=f"port.camera_hint.{port}",
                detail=f"Camera-associated port {port} ({label}) is open",
                weight=weight,
            )
        )
    return evidence


def _vendor_evidence(mac: str | None) -> List[Evidence]:
    """Evidence from the MAC OUI, only when the vendor makes cameras."""
    if not mac:
        return []
    if vendor_category(mac) is not VendorCategory.CAMERA:
        return []
    name = vendor_name(mac)
    return [
        Evidence(
            source=DiscoverySource.OUI,
            signal="oui.camera_vendor",
            detail=f"MAC address registered to camera manufacturer {name}",
            weight=0.6,
            raw=mac,
        )
    ]


def _hostname_evidence(hostname: str | None) -> List[Evidence]:
    if not hostname:
        return []
    lowered = hostname.lower()
    for marker in HOSTNAME_MARKERS:
        if marker in lowered:
            return [
                Evidence(
                    source=DiscoverySource.HOSTNAME,
                    signal="hostname.camera_marker",
                    detail=f"Hostname '{hostname}' contains camera-related term '{marker}'",
                    weight=0.2,
                )
            ]
    return []


def collect_evidence(device: Device) -> List[Evidence]:
    """Gather every camera signal for a device.

    Evidence already attached by the discovery/fingerprinting layers (ONVIF,
    RTSP, HTTP, SSDP, mDNS) is preserved; this adds the port, OUI and
    hostname signals that are derived from the correlated record.
    """
    for item in _port_evidence(device.open_ports):
        device.add_evidence(item)
    for item in _vendor_evidence(device.mac):
        device.add_evidence(item)
    for item in _hostname_evidence(device.hostname):
        device.add_evidence(item)
    return device.evidence


def _negative_multiplier(device: Device) -> Tuple[float, List[str]]:
    """Damping factor from positive non-camera identification."""
    multiplier = 1.0
    reasons: List[str] = []
    signals = set(device.evidence_signals())

    for hint, strength in NEGATIVE_HINT_SIGNALS.items():
        matches = [s for s in signals if s.endswith(f".device_type.{hint}") or s.endswith(f".service_type.{hint}")]
        if matches:
            multiplier *= 1.0 - strength
            reasons.append(hint)

    return multiplier, reasons


def score(device: Device) -> Tuple[int, str, List[Evidence]]:
    """Compute camera confidence.

    Returns ``(confidence 0-100, verdict, supporting evidence)``.
    """
    collect_evidence(device)

    supporting = [item for item in device.evidence if item.weight > 0]

    # Noisy-OR combination.
    inverse = 1.0
    for item in supporting:
        inverse *= 1.0 - min(max(item.weight, 0.0), 0.99)
    confidence = 1.0 - inverse

    multiplier, negatives = _negative_multiplier(device)
    confidence *= multiplier

    percent = int(round(confidence * 100))
    percent = max(0, min(percent, 99))

    # A device that declared itself an ONVIF NetworkVideoTransmitter is a
    # camera by its own admission; do not let damping pull it below certainty.
    if "onvif.network_video_transmitter" in device.evidence_signals():
        percent = max(percent, 95)

    verdict = _verdict(percent)
    if negatives and percent < 50:
        verdict = f"{verdict} (identifies as {'/'.join(sorted(negatives))})"

    return percent, verdict, supporting


def _verdict(percent: int) -> str:
    if percent >= 85:
        return "confirmed camera"
    if percent >= 60:
        return "likely camera"
    if percent >= 30:
        return "possible camera"
    if percent > 0:
        return "unlikely camera"
    return "not a camera"
