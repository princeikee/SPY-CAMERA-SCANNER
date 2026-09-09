"""Camera confidence, security risk and device type.

The central regression here: an insecure router/printer/NAS must never be
classified as a camera. That was the original scanner's defining bug.
"""
from __future__ import annotations

import pytest

from scanner.classification import camera, device as device_classifier, risk
from scanner.models import Device, DeviceType, DiscoverySource, Evidence, ServiceInfo


def classify_fully(dev: Device, gateway: str | None = None) -> Device:
    """Run the same order the engine uses: camera -> type -> risk."""
    dev.camera_confidence, dev.camera_verdict, _ = camera.score(dev)
    dev.device_type = device_classifier.classify(dev, gateway)
    dev.risk_score, dev.risk_level, dev.risk_findings = risk.assess(dev)
    return dev


# ---------------------------------------------------------------------------
# Camera confidence
# ---------------------------------------------------------------------------

def test_onvif_nvt_gives_very_high_confidence():
    dev = Device(ip="192.168.1.20", open_ports=[80, 554])
    dev.add_evidence(
        Evidence(
            source=DiscoverySource.ONVIF,
            signal="onvif.network_video_transmitter",
            detail="declares NetworkVideoTransmitter",
            weight=0.95,
        )
    )
    confidence, verdict, _ = camera.score(dev)
    assert confidence >= 95
    assert verdict == "confirmed camera"


def test_multiple_independent_signals_accumulate():
    """RTSP + HTTP fingerprint + camera vendor should be high, not capped low."""
    dev = Device(ip="192.168.1.21", mac="B4:A3:82:11:22:33", open_ports=[80, 554])
    dev.add_evidence(Evidence(DiscoverySource.RTSP, "rtsp.service", "RTSP confirmed", 0.6))
    dev.add_evidence(Evidence(DiscoverySource.HTTP, "http.vendor_fingerprint", "Hikvision UI", 0.75))
    confidence, _, _ = camera.score(dev)
    # noisy-OR of 0.6, 0.75 and the OUI signal -> comfortably above 90
    assert confidence >= 90


def test_open_camera_port_alone_is_weak():
    """An open port is a hint, never proof."""
    dev = Device(ip="192.168.1.22", open_ports=[37777])
    confidence, verdict, _ = camera.score(dev)
    assert confidence < 30
    assert verdict in {"unlikely camera", "not a camera"}


def test_confidence_never_reaches_100():
    """Noisy-OR must not fabricate certainty."""
    dev = Device(ip="192.168.1.23", open_ports=[554, 8554, 37777, 34567])
    for index in range(6):
        dev.add_evidence(
            Evidence(DiscoverySource.HTTP, f"synthetic.{index}", "synthetic", 0.9)
        )
    confidence, _, _ = camera.score(dev)
    assert confidence <= 99


def test_device_with_no_camera_signals_scores_zero():
    dev = Device(ip="192.168.1.24", open_ports=[22, 445])
    confidence, verdict, _ = camera.score(dev)
    assert confidence == 0
    assert verdict == "not a camera"


def test_printer_hint_damps_camera_confidence():
    """A device that says it is a printer should not drift upward."""
    dev = Device(ip="192.168.1.25", open_ports=[80, 631, 9100])
    dev.add_evidence(
        Evidence(DiscoverySource.HTTP, "http.device_type.printer", "printer UI", 0.0)
    )
    dev.add_evidence(
        Evidence(DiscoverySource.HTTP, "http.embedded_server", "embedded server", 0.3)
    )
    confidence, _, _ = camera.score(dev)
    assert confidence < 20


# ---------------------------------------------------------------------------
# The core regression: risk must not create cameras
# ---------------------------------------------------------------------------

def test_insecure_router_is_not_a_camera():
    """Router with 53/80/443/23 - the exact case the old scanner got wrong."""
    dev = Device(
        ip="192.168.1.1",
        open_ports=[23, 53, 80, 443],
        services=[
            ServiceInfo(port=23, service="Telnet"),
            ServiceInfo(port=80, service="HTTP", requires_auth=True),
        ],
    )
    classify_fully(dev, gateway="192.168.1.1")

    assert dev.device_type is DeviceType.ROUTER
    assert dev.camera_confidence < 20
    assert dev.risk_score >= 20        # telnet exposure is real
    assert "Camera" not in dev.device_type.value


def test_insecure_printer_is_not_a_camera():
    dev = Device(
        ip="192.168.1.30",
        open_ports=[21, 23, 80, 443, 631, 9100],
        services=[ServiceInfo(port=80, service="HTTP", requires_auth=True)],
    )
    classify_fully(dev)

    assert dev.device_type is DeviceType.PRINTER
    assert dev.camera_confidence < 30
    assert dev.risk_score >= 20


def test_insecure_nas_is_not_a_camera():
    dev = Device(
        ip="192.168.1.40",
        open_ports=[21, 22, 80, 443, 445, 5000, 5001],
        services=[ServiceInfo(port=80, service="HTTP", requires_auth=True)],
    )
    classify_fully(dev)

    assert dev.device_type is DeviceType.NAS
    assert dev.camera_confidence < 30


def test_high_risk_does_not_raise_camera_confidence():
    """Scores are independent: adding exposures must not move confidence."""
    base = Device(ip="192.168.1.41", open_ports=[80])
    base_confidence, _, _ = camera.score(base)

    exposed = Device(ip="192.168.1.41", open_ports=[21, 23, 80, 445])
    exposed_confidence, _, _ = camera.score(exposed)

    assert exposed_confidence == base_confidence
    _, _, findings = risk.assess(exposed)
    assert any(f.code == "telnet_exposed" for f in findings)


# ---------------------------------------------------------------------------
# Device classification
# ---------------------------------------------------------------------------

def test_onvif_device_classified_as_camera():
    dev = Device(ip="192.168.1.20", open_ports=[80, 554])
    dev.add_evidence(
        Evidence(DiscoverySource.ONVIF, "onvif.network_video_transmitter", "NVT", 0.95)
    )
    classify_fully(dev)
    assert dev.device_type is DeviceType.IP_CAMERA


def test_dvr_ports_classified_as_dvr():
    dev = Device(ip="192.168.1.50", open_ports=[80, 554, 37777])
    dev.add_evidence(
        Evidence(DiscoverySource.ONVIF, "onvif.network_video_transmitter", "NVT", 0.95)
    )
    classify_fully(dev)
    assert dev.device_type is DeviceType.DVR_NVR


def test_computer_classified_from_smb():
    dev = Device(ip="192.168.1.60", open_ports=[139, 445])
    classify_fully(dev)
    assert dev.device_type is DeviceType.COMPUTER


def test_gateway_ip_classified_as_router():
    dev = Device(ip="192.168.1.1", open_ports=[80])
    classify_fully(dev, gateway="192.168.1.1")
    assert dev.device_type is DeviceType.ROUTER


def test_unknown_device_still_classified_not_dropped():
    """A discovered host with nothing identifiable is still a result."""
    dev = Device(ip="192.168.1.99", open_ports=[])
    classify_fully(dev)
    assert dev.device_type is DeviceType.UNKNOWN
    assert dev.camera_confidence == 0


# ---------------------------------------------------------------------------
# Security risk
# ---------------------------------------------------------------------------

def test_telnet_scores_high_risk():
    dev = Device(ip="192.168.1.70", open_ports=[23])
    score, level, findings = risk.assess(dev)
    assert score >= 20
    assert any(f.code == "telnet_exposed" for f in findings)
    assert level.value in {"medium", "high", "critical"}


def test_unauthenticated_rtsp_is_critical():
    dev = Device(
        ip="192.168.1.71",
        open_ports=[554],
        services=[ServiceInfo(port=554, service="RTSP", requires_auth=False)],
    )
    score, _, findings = risk.assess(dev)
    assert any(f.code == "rtsp_no_auth" for f in findings)
    assert score >= 35


def test_authenticated_rtsp_is_low_risk():
    dev = Device(
        ip="192.168.1.72",
        open_ports=[554],
        services=[ServiceInfo(port=554, service="RTSP", requires_auth=True)],
    )
    score, _, findings = risk.assess(dev)
    assert any(f.code == "rtsp_exposed" for f in findings)
    assert score < 20


def test_clean_device_has_no_risk():
    dev = Device(ip="192.168.1.73", open_ports=[443])
    score, level, findings = risk.assess(dev)
    assert score == 0
    assert level.value == "none"
    assert findings == []


def test_risk_score_capped_at_100():
    dev = Device(
        ip="192.168.1.74",
        open_ports=[21, 23, 69, 139, 445, 512, 513, 554, 2020, 8200, 9000, 34567, 37777],
        services=[ServiceInfo(port=554, service="RTSP", requires_auth=False)],
    )
    score, _, _ = risk.assess(dev)
    assert score == 100


@pytest.mark.parametrize(
    "score_value,expected",
    [(0, "none"), (10, "low"), (30, "medium"), (50, "high"), (80, "critical")],
)
def test_risk_levels(score_value, expected):
    assert risk.level_for(score_value).value == expected
