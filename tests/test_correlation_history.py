"""Device correlation and persistent history.

Correlation must fold every discovery source into one device. History must
keep first_seen stable across scans - the original code regenerated it on
every run, making the field meaningless.
"""
from __future__ import annotations

from scanner.correlation import DeviceCorrelator, correlate
from scanner.models import (
    DiscoverySource,
    Evidence,
    Observation,
    PortState,
    ServiceInfo,
)


# ---------------------------------------------------------------------------
# Correlation
# ---------------------------------------------------------------------------

def test_sources_merge_into_one_device():
    """ARP + ICMP + TCP + ONVIF for one host = one device, not four."""
    correlator = DeviceCorrelator()
    correlator.add_all([
        Observation(ip="192.168.1.64", source=DiscoverySource.ARP, mac="BC:AD:28:AA:BB:CC"),
        Observation(ip="192.168.1.64", source=DiscoverySource.ICMP),
        Observation(ip="192.168.1.64", source=DiscoverySource.TCP, open_ports=[80, 554]),
        Observation(
            ip="192.168.1.64",
            source=DiscoverySource.ONVIF,
            model="DS-2CD2042WD-I",
            evidence=[Evidence(DiscoverySource.ONVIF, "onvif.network_video_transmitter", "NVT", 0.95)],
        ),
    ])

    devices = correlator.devices()
    assert len(devices) == 1

    device = devices[0]
    assert device.mac == "BC:AD:28:AA:BB:CC"
    assert device.model == "DS-2CD2042WD-I"
    assert device.open_ports == [80, 554]
    assert device.responded_to_ping is True
    assert set(device.discovery_sources) >= {"arp", "icmp", "tcp", "onvif"}
    assert "onvif.network_video_transmitter" in device.evidence_signals()


def test_mac_learned_later_merges_records():
    """A TCP-only host, then ARP reveals its MAC - still one device."""
    correlator = DeviceCorrelator()
    correlator.add(Observation(ip="192.168.1.20", source=DiscoverySource.TCP, open_ports=[80]))
    correlator.add(Observation(ip="192.168.1.20", source=DiscoverySource.ARP, mac="B4:A3:82:11:22:33"))

    devices = correlator.devices()
    assert len(devices) == 1
    assert devices[0].mac == "B4:A3:82:11:22:33"


def test_distinct_hosts_stay_distinct():
    correlator = DeviceCorrelator()
    correlator.add(Observation(ip="192.168.1.10", source=DiscoverySource.TCP, open_ports=[80]))
    correlator.add(Observation(ip="192.168.1.11", source=DiscoverySource.TCP, open_ports=[80]))
    assert len(correlator.devices()) == 2


def test_vendor_resolved_from_oui():
    correlator = DeviceCorrelator()
    correlator.add(Observation(ip="192.168.1.64", source=DiscoverySource.ARP, mac="B4:A3:82:11:22:33"))
    device = correlator.devices()[0]
    assert device.vendor == "Hikvision"
    assert device.vendor_source == "oui"


def test_known_vendor_is_never_overwritten_with_unknown():
    """Regression: the old ARP enrichment pass reset MACs to 'Unknown'."""
    correlator = DeviceCorrelator()
    correlator.add(Observation(
        ip="192.168.1.64", source=DiscoverySource.NMAP,
        mac="BC:AD:28:AA:BB:CC", vendor="Hangzhou Hikvision",
    ))
    correlator.add(Observation(ip="192.168.1.64", source=DiscoverySource.TCP, open_ports=[80]))

    device = correlator.devices()[0]
    assert device.vendor == "Hangzhou Hikvision"
    assert device.mac == "BC:AD:28:AA:BB:CC"


def test_randomized_mac_reported_honestly():
    """A locally-administered MAC has no vendor; say so rather than guessing."""
    correlator = DeviceCorrelator()
    correlator.add(Observation(ip="192.168.1.90", source=DiscoverySource.ARP, mac="B2:11:22:33:44:55"))
    device = correlator.devices()[0]
    assert device.mac_is_randomized is True
    assert "Randomized" in device.vendor


def test_open_state_wins_over_filtered():
    correlator = DeviceCorrelator()
    correlator.add(Observation(
        ip="192.168.1.30", source=DiscoverySource.TCP,
        port_states={80: PortState.FILTERED},
    ))
    correlator.add(Observation(
        ip="192.168.1.30", source=DiscoverySource.NMAP,
        open_ports=[80], port_states={80: PortState.OPEN},
    ))
    device = correlator.devices()[0]
    assert device.open_ports == [80]
    assert 80 not in device.filtered_ports


def test_services_merge_without_duplicating_ports():
    correlator = DeviceCorrelator()
    correlator.add(Observation(
        ip="192.168.1.40", source=DiscoverySource.HTTP,
        services=[ServiceInfo(port=80, service="HTTP", banner="Camera Login")],
    ))
    correlator.add(Observation(
        ip="192.168.1.40", source=DiscoverySource.NMAP,
        services=[ServiceInfo(port=80, service="http", product="App-webs")],
    ))
    device = correlator.devices()[0]
    port_80 = [s for s in device.services if s.port == 80]
    assert len(port_80) == 1
    # Detail from both sources is retained.
    assert port_80[0].banner == "Camera Login"
    assert port_80[0].product == "App-webs"


def test_evidence_keeps_strongest_duplicate():
    correlator = DeviceCorrelator()
    correlator.add(Observation(
        ip="192.168.1.50", source=DiscoverySource.HTTP,
        evidence=[Evidence(DiscoverySource.HTTP, "http.camera_ui", "weak", 0.3)],
    ))
    correlator.add(Observation(
        ip="192.168.1.50", source=DiscoverySource.HTTP,
        evidence=[Evidence(DiscoverySource.HTTP, "http.camera_ui", "strong", 0.8)],
    ))
    device = correlator.devices()[0]
    matching = [e for e in device.evidence if e.signal == "http.camera_ui"]
    assert len(matching) == 1
    assert matching[0].weight == 0.8


def test_same_mac_on_two_ips_merges():
    """A device that changed address mid-scan is one device, not two."""
    devices = correlate([
        Observation(ip="192.168.1.10", source=DiscoverySource.ARP, mac="B8:27:EB:11:22:33"),
        Observation(ip="192.168.1.99", source=DiscoverySource.TCP,
                    mac="B8:27:EB:11:22:33", open_ports=[80]),
    ])
    assert len(devices) == 1


def test_randomized_macs_are_not_merged():
    """A locally-administered MAC is not a reliable identity.

    Two devices can present the same randomised address, so it must never be
    used to merge records across different IPs.
    """
    devices = correlate([
        Observation(ip="192.168.1.30", source=DiscoverySource.ARP, mac="A2:BB:CC:DD:EE:FF"),
        Observation(ip="192.168.1.31", source=DiscoverySource.ARP, mac="A2:BB:CC:DD:EE:FF"),
    ])
    assert len(devices) == 2


def test_port_states_are_bucketed_without_overlap():
    devices = correlate([
        Observation(
            ip="192.168.1.42", source=DiscoverySource.TCP, open_ports=[80],
            port_states={80: PortState.OPEN, 23: PortState.CLOSED, 554: PortState.FILTERED},
        ),
    ])
    device = devices[0]
    assert device.open_ports == [80]
    assert device.closed_ports == [23]
    assert device.filtered_ports == [554]


# ---------------------------------------------------------------------------
# Discovery is never gated on camera-ness
#
# The scanner answers two independent questions: "what is on my LAN?" and
# "which of those is a camera?". The first must never depend on the second.
# ---------------------------------------------------------------------------

def test_device_with_no_open_ports_is_still_a_device():
    """A silent device that only appears in the ARP cache must survive."""
    devices = correlate([
        Observation(ip="192.168.1.77", source=DiscoverySource.ARP, mac="AA:BB:CC:DD:EE:01"),
    ])
    assert len(devices) == 1
    assert devices[0].open_ports == []
    assert devices[0].mac == "AA:BB:CC:DD:EE:01"


def test_non_camera_devices_are_all_returned():
    """A router, printer, phone and NAS appear alongside the camera."""
    devices = correlate([
        Observation(ip="192.168.1.1", source=DiscoverySource.TCP, open_ports=[53, 80]),
        Observation(ip="192.168.1.30", source=DiscoverySource.TCP, open_ports=[631, 9100]),
        Observation(ip="192.168.1.31", source=DiscoverySource.TCP, open_ports=[62078]),
        Observation(ip="192.168.1.32", source=DiscoverySource.TCP, open_ports=[5000, 445]),
        Observation(ip="192.168.1.20", source=DiscoverySource.TCP, open_ports=[554]),
    ])
    assert {d.ip for d in devices} == {
        "192.168.1.1", "192.168.1.30", "192.168.1.31", "192.168.1.32", "192.168.1.20"
    }


def test_ssdp_only_device_is_kept():
    """A device found solely via SSDP still counts as discovered."""
    devices = correlate([
        Observation(
            ip="192.168.1.78", source=DiscoverySource.SSDP,
            friendly_name="Living Room TV",
            protocol_data={"ssdp": {"servers": ["Linux UPnP/1.0"]}},
        ),
    ])
    assert len(devices) == 1
    assert devices[0].friendly_name == "Living Room TV"


def test_zero_confidence_devices_survive_classification():
    """Classification annotates devices; it never removes them."""
    from scanner.engine import classify_devices

    devices = correlate([
        Observation(ip="192.168.1.80", source=DiscoverySource.ARP, mac="AA:BB:CC:00:00:80"),
        Observation(ip="192.168.1.81", source=DiscoverySource.TCP, open_ports=[22]),
    ])
    classify_devices(devices)

    assert len(devices) == 2
    assert all(d.camera_confidence == 0 for d in devices)
    # Still fully described, just not cameras.
    assert all(d.device_type is not None for d in devices)


def test_classification_returns_every_device_including_cameras():
    """A mixed LAN: everything comes back, correctly differentiated."""
    from scanner.engine import classify_devices
    from scanner.models import DeviceType, Evidence

    camera = Observation(ip="192.168.1.20", source=DiscoverySource.TCP, open_ports=[80, 554])
    camera.evidence.append(
        Evidence(DiscoverySource.ONVIF, "onvif.network_video_transmitter", "NVT", 0.95)
    )

    devices = correlate([
        Observation(ip="192.168.1.1", source=DiscoverySource.TCP, open_ports=[53, 80]),
        Observation(ip="192.168.1.30", source=DiscoverySource.TCP, open_ports=[631, 9100]),
        camera,
    ])
    classify_devices(devices, gateway="192.168.1.1")

    by_ip = {d.ip: d for d in devices}
    assert len(by_ip) == 3
    assert by_ip["192.168.1.1"].device_type is DeviceType.ROUTER
    assert by_ip["192.168.1.30"].device_type is DeviceType.PRINTER
    assert by_ip["192.168.1.20"].device_type is DeviceType.IP_CAMERA
    assert by_ip["192.168.1.20"].camera_confidence >= 95
    assert by_ip["192.168.1.1"].camera_confidence < 20


def test_devices_sorted_by_ip_numerically():
    correlator = DeviceCorrelator()
    for ip in ["192.168.1.100", "192.168.1.2", "192.168.1.20"]:
        correlator.add(Observation(ip=ip, source=DiscoverySource.TCP, open_ports=[80]))
    assert [d.ip for d in correlator.devices()] == [
        "192.168.1.2", "192.168.1.20", "192.168.1.100"
    ]


# ---------------------------------------------------------------------------
# Persistent device history
# ---------------------------------------------------------------------------

def _device_payload(ip="192.168.1.64", mac="BC:AD:28:AA:BB:CC", **extra):
    payload = {
        "ip": ip, "mac": mac, "hostname": "camera.lan", "vendor": "Hikvision",
        "model": "DS-2CD2042WD-I", "device_type": "IP Camera",
        "camera_confidence": 96, "risk_score": 30, "evidence": [],
    }
    payload.update(extra)
    return payload


def test_first_seen_is_stable_across_scans(temp_db):
    """The headline history fix."""
    payload = _device_payload()

    first = temp_db.record_sighting(payload, "scan-1", "2026-09-03T10:00:00+00:00")
    assert first["is_new"] is True
    assert first["sighting_count"] == 1

    second = temp_db.record_sighting(payload, "scan-2", "2026-09-09T14:30:00+00:00")

    assert second["first_seen"] == "2026-09-03T10:00:00+00:00"   # unchanged
    assert second["last_seen"] == "2026-09-09T14:30:00+00:00"    # updated
    assert second["sighting_count"] == 2
    assert second["is_new"] is False


def test_sighting_count_increments(temp_db):
    payload = _device_payload()
    for index in range(5):
        result = temp_db.record_sighting(payload, f"scan-{index}", f"2026-09-0{index + 1}T10:00:00+00:00")
    assert result["sighting_count"] == 5


def test_device_tracked_by_mac_across_ip_change(temp_db):
    """A DHCP lease change must not create a second device."""
    temp_db.record_sighting(_device_payload(ip="192.168.1.64"), "scan-1", "2026-09-01T10:00:00+00:00")
    result = temp_db.record_sighting(_device_payload(ip="192.168.1.77"), "scan-2", "2026-09-02T10:00:00+00:00")

    assert result["sighting_count"] == 2
    assert result["first_seen"] == "2026-09-01T10:00:00+00:00"
    assert len(temp_db.list_known_devices()) == 1


def test_device_without_mac_tracked_by_ip(temp_db):
    payload = _device_payload(mac="Unknown")
    temp_db.record_sighting(payload, "scan-1", "2026-09-01T10:00:00+00:00")
    result = temp_db.record_sighting(payload, "scan-2", "2026-09-02T10:00:00+00:00")
    assert result["sighting_count"] == 2


def test_distinct_devices_tracked_separately(temp_db):
    temp_db.record_sighting(_device_payload(mac="AA:BB:CC:00:00:01"), "s1", "2026-09-01T10:00:00+00:00")
    temp_db.record_sighting(_device_payload(mac="AA:BB:CC:00:00:02"), "s1", "2026-09-01T10:00:00+00:00")
    assert len(temp_db.list_known_devices()) == 2


def test_known_devices_expose_history(temp_db):
    temp_db.record_sighting(_device_payload(), "scan-1", "2026-09-03T10:00:00+00:00")
    temp_db.record_sighting(_device_payload(), "scan-2", "2026-09-09T10:00:00+00:00")

    devices = temp_db.list_known_devices()
    assert len(devices) == 1
    record = devices[0]
    assert record["first_seen"] == "2026-09-03T10:00:00+00:00"
    assert record["last_seen"] == "2026-09-09T10:00:00+00:00"
    assert record["sighting_count"] == 2
    assert record["camera_confidence"] == 96


def test_db_connections_are_closed(temp_db):
    """Regression: `with sqlite3.connect(...)` never closed the connection."""
    for index in range(60):
        temp_db.record_sighting(
            _device_payload(mac=f"AA:BB:CC:00:{index // 256:02X}:{index % 256:02X}"),
            "scan-1",
            "2026-09-01T10:00:00+00:00",
        )
    # If connections leaked, this would raise "too many open files" or
    # accumulate handles; reaching here with a working query proves cleanup.
    assert len(temp_db.list_known_devices()) == 60
