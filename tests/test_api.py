"""API surface and target validation.

Uses FastAPI's TestClient. No scan is allowed to touch the real network:
the engine is monkeypatched wherever a scan would actually run.
"""
from __future__ import annotations

import asyncio

import pytest
from fastapi.testclient import TestClient

from scanner.net import TargetValidationError, validate_subnet


# ---------------------------------------------------------------------------
# Subnet validation
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("subnet", [
    "192.168.1.0/24", "10.0.0.0/24", "172.16.5.0/24", "127.0.0.0/30",
])
def test_private_subnets_accepted(subnet):
    assert validate_subnet(subnet) is not None


@pytest.mark.parametrize("subnet", [
    "8.8.8.0/24",        # public DNS
    "1.1.1.0/24",        # public
    "93.184.216.0/24",   # public
])
def test_public_subnets_rejected(subnet):
    with pytest.raises(TargetValidationError, match="private"):
        validate_subnet(subnet)


def test_oversized_subnet_rejected():
    with pytest.raises(TargetValidationError, match="limit"):
        validate_subnet("10.0.0.0/8")


@pytest.mark.parametrize("subnet", ["not-a-subnet", "999.1.1.0/24", "", None])
def test_malformed_subnet_rejected(subnet):
    with pytest.raises(TargetValidationError):
        validate_subnet(subnet)


def test_ipv6_rejected():
    with pytest.raises(TargetValidationError):
        validate_subnet("fe80::/64")


def test_public_subnet_allowed_when_explicitly_enabled(monkeypatch):
    """The escape hatch exists but is off by default."""
    from config import settings
    monkeypatch.setattr(settings, "allow_public_subnets", True)
    assert validate_subnet("93.184.216.0/30") is not None


def test_hosts_for_small_networks():
    import ipaddress

    from scanner.net import hosts_for

    assert len(hosts_for(ipaddress.ip_network("192.168.1.0/30"))) == 2
    # /32 has no host addresses in the usual sense; use the address itself.
    assert hosts_for(ipaddress.ip_network("192.168.1.5/32")) == ["192.168.1.5"]


# ---------------------------------------------------------------------------
# API
# ---------------------------------------------------------------------------

@pytest.fixture
def client(temp_db):
    import server
    server.active_scans.clear()
    with TestClient(server.app) as test_client:
        yield test_client
    server.active_scans.clear()


def test_root_endpoint(client):
    response = client.get("/api/")
    assert response.status_code == 200
    assert "SpyCam" in response.json()["message"]


def test_stats_endpoint(client):
    response = client.get("/api/stats")
    assert response.status_code == 200
    body = response.json()
    assert "total_scans" in body
    assert "known_devices" in body


def test_network_info_endpoint(client):
    """Reports the real local network rather than a hardcoded default."""
    response = client.get("/api/network")
    assert response.status_code == 200
    body = response.json()
    assert "interfaces" in body
    assert "detected_subnet" in body


def test_devices_endpoint(client):
    response = client.get("/api/devices")
    assert response.status_code == 200
    assert response.json()["devices"] == []


def test_start_scan_rejects_public_subnet(client):
    response = client.post("/api/scans/start", json={"subnet": "8.8.8.0/24"})
    assert response.status_code == 400
    assert "private" in response.json()["detail"].lower()


def test_start_scan_rejects_oversized_subnet(client):
    response = client.post("/api/scans/start", json={"subnet": "10.0.0.0/8"})
    assert response.status_code == 400


def test_start_scan_rejects_bad_interface(client):
    response = client.post(
        "/api/scans/start",
        json={"subnet": "192.168.1.0/30", "interface": "definitely-not-a-nic"},
    )
    assert response.status_code == 400
    assert "interface" in response.json()["detail"].lower()


def test_scan_not_found(client):
    assert client.get("/api/scans/does-not-exist").status_code == 404
    assert client.delete("/api/scans/does-not-exist").status_code == 404
    assert client.post("/api/scans/does-not-exist/cancel").status_code == 404


def test_scan_lifecycle_completes_and_persists(client, monkeypatch):
    """A scan runs, reaches a terminal state, and leaves memory."""
    import scan_runner
    import server
    from scanner.engine import ScanContext
    from scanner.models import Device
    import ipaddress

    async def fake_run_scan(subnet, interface_name=None, cancel_event=None, progress_cb=None):
        if progress_cb:
            from scanner.models import ScanPhase
            progress_cb(ScanPhase.DISCOVERY, 40, "discovering")
        device = Device(ip="192.168.1.64", mac="BC:AD:28:AA:BB:CC")
        device.camera_confidence = 96
        device.risk_score = 30
        context = ScanContext(
            subnet=subnet, network=ipaddress.ip_network("192.168.1.0/30")
        )
        return [device], context

    monkeypatch.setattr(scan_runner, "run_scan", fake_run_scan)

    response = client.post("/api/scans/start", json={"subnet": "192.168.1.0/30"})
    assert response.status_code == 200
    scan_id = response.json()["id"]
    assert response.json()["status"] in {"queued", "running"}

    _wait_for_scan(client, scan_id)

    final = client.get(f"/api/scans/{scan_id}").json()
    assert final["status"] == "completed"
    assert final["progress"] == 100
    assert final["total_devices"] == 1
    assert final["cameras_found"] == 1
    # No longer held in memory.
    assert scan_id not in server.active_scans


def test_failed_scan_is_persisted_and_removed_from_memory(client, monkeypatch):
    """Regression: failed scans used to live in active_scans forever."""
    import scan_runner
    import server

    async def failing_scan(*args, **kwargs):
        raise RuntimeError("simulated scanner failure")

    monkeypatch.setattr(scan_runner, "run_scan", failing_scan)

    scan_id = client.post("/api/scans/start", json={"subnet": "192.168.1.0/30"}).json()["id"]
    _wait_for_scan(client, scan_id)

    final = client.get(f"/api/scans/{scan_id}").json()
    assert final["status"] == "failed"
    assert "simulated scanner failure" in (final["error"] or "")
    assert scan_id not in server.active_scans

    # It is in history, not lost.
    assert any(s["id"] == scan_id for s in client.get("/api/scans").json())


def test_scan_can_be_cancelled(client, monkeypatch):
    import scan_runner
    import server
    from scanner.engine import ScanCancelled

    started = asyncio.Event()

    async def slow_scan(subnet, interface_name=None, cancel_event=None, progress_cb=None):
        started.set()
        for _ in range(100):
            if cancel_event and cancel_event.is_set():
                raise ScanCancelled()
            await asyncio.sleep(0.02)
        raise AssertionError("scan should have been cancelled")

    monkeypatch.setattr(scan_runner, "run_scan", slow_scan)

    scan_id = client.post("/api/scans/start", json={"subnet": "192.168.1.0/30"}).json()["id"]

    cancel = client.post(f"/api/scans/{scan_id}/cancel")
    assert cancel.status_code == 200

    _wait_for_scan(client, scan_id)
    final = client.get(f"/api/scans/{scan_id}").json()
    assert final["status"] == "cancelled"
    assert scan_id not in server.active_scans


def test_concurrent_scan_limit_enforced(client, monkeypatch):
    import scan_runner
    from config import settings

    monkeypatch.setattr(settings, "max_concurrent_scans", 1)

    async def slow_scan(subnet, interface_name=None, cancel_event=None, progress_cb=None):
        await asyncio.sleep(2)
        raise AssertionError("should not finish")

    monkeypatch.setattr(scan_runner, "run_scan", slow_scan)

    first = client.post("/api/scans/start", json={"subnet": "192.168.1.0/30"})
    assert first.status_code == 200

    second = client.post("/api/scans/start", json={"subnet": "192.168.1.0/30"})
    assert second.status_code == 429

    client.post(f"/api/scans/{first.json()['id']}/cancel")


def test_device_response_exposes_both_scores(client, monkeypatch):
    """Camera confidence and security risk are separate API fields."""
    import scan_runner
    from scanner.engine import ScanContext
    from scanner.models import Device, DeviceType, DiscoverySource, Evidence, RiskLevel
    import ipaddress

    async def fake_run_scan(subnet, interface_name=None, cancel_event=None, progress_cb=None):
        device = Device(ip="192.168.1.64", mac="BC:AD:28:AA:BB:CC", vendor="Hikvision")
        device.device_type = DeviceType.IP_CAMERA
        device.camera_confidence = 96
        device.camera_verdict = "confirmed camera"
        device.risk_score = 55
        device.risk_level = RiskLevel.HIGH
        device.add_evidence(
            Evidence(DiscoverySource.ONVIF, "onvif.network_video_transmitter", "NVT", 0.95)
        )
        context = ScanContext(subnet=subnet, network=ipaddress.ip_network("192.168.1.0/30"))
        return [device], context

    monkeypatch.setattr(scan_runner, "run_scan", fake_run_scan)

    scan_id = client.post("/api/scans/start", json={"subnet": "192.168.1.0/30"}).json()["id"]
    _wait_for_scan(client, scan_id)

    device = client.get(f"/api/scans/{scan_id}").json()["devices"][0]
    assert device["camera_confidence"] == 96
    assert device["risk_score"] == 55
    assert device["risk_level"] == "high"
    assert device["device_type"] == "IP Camera"
    assert any(e["signal"] == "onvif.network_video_transmitter" for e in device["evidence"])
    # History fields populated from the devices table.
    assert device["sighting_count"] == 1
    assert device["first_seen"]


def _wait_for_scan(client, scan_id, attempts: int = 200) -> None:
    """Poll until the scan is finished *and* cleaned out of memory.

    A scan sets its terminal status before the finally-block persists it and
    drops the in-memory entry, so waiting only on status would race the
    cleanup. Absence from ``active_scans`` is the definitive end signal.
    """
    import time

    import server

    for _ in range(attempts):
        if scan_id not in server.active_scans:
            return
        # Drive the event loop so the background scan task can progress.
        client.get(f"/api/scans/{scan_id}")
        time.sleep(0.05)
    raise AssertionError(f"scan {scan_id} was never cleaned up from active_scans")
