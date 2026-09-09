"""Deployment-mode detection and the cloud backend's refusal to fake a scan.

The regression being locked down: a Render container has a /32 address, so the
old auto-detection scanned itself and reported "no cameras found", which looks
identical to a clean network.
"""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

import environment
from scanner.net import InterfaceInfo


@pytest.fixture
def client(temp_db):
    import server
    server.manager.active.clear()
    with TestClient(server.app) as test_client:
        yield test_client
    server.manager.active.clear()


# ---------------------------------------------------------------------------
# Detection
# ---------------------------------------------------------------------------

def test_explicit_cloud_mode_wins(monkeypatch):
    from config import settings
    monkeypatch.setattr(settings, "deployment_mode", "cloud")
    info = environment.describe()
    assert info.mode == "cloud"
    assert info.can_scan_lan is False


def test_explicit_local_mode_wins(monkeypatch):
    from config import settings
    monkeypatch.setattr(settings, "deployment_mode", "local")
    info = environment.describe()
    assert info.mode == "local"
    assert info.can_scan_lan is True


def test_paas_env_marker_detected_as_cloud(monkeypatch):
    """RENDER et al. are unambiguous."""
    from config import settings
    monkeypatch.setattr(settings, "deployment_mode", "auto")
    monkeypatch.setenv("RENDER", "true")
    info = environment.describe()
    assert info.mode == "cloud"
    assert "hosted environment" in info.reason


def test_slash32_container_address_detected_as_cloud(monkeypatch):
    """The exact Render case: a /32 whose network holds no other host."""
    from config import settings
    monkeypatch.setattr(settings, "deployment_mode", "auto")
    monkeypatch.delenv("RENDER", raising=False)
    monkeypatch.setattr(
        environment.net, "detect_default_interface",
        lambda: InterfaceInfo(
            name="eth0", ip="10.193.50.31",
            netmask="255.255.255.255", cidr="10.193.50.31/32",
        ),
    )
    info = environment.describe()
    assert info.mode == "cloud"
    assert info.can_scan_lan is False
    assert "no other addresses" in info.reason


def test_real_lan_detected_as_local(monkeypatch):
    from config import settings
    monkeypatch.setattr(settings, "deployment_mode", "auto")
    monkeypatch.delenv("RENDER", raising=False)
    monkeypatch.setattr(
        environment.net, "detect_default_interface",
        lambda: InterfaceInfo(
            name="Wi-Fi", ip="192.168.1.10",
            netmask="255.255.255.0", cidr="192.168.1.0/24",
        ),
    )
    monkeypatch.setattr(
        environment, "detect_capabilities",
        lambda: {
            "arp": environment.Capability("arp", True, "ok") if hasattr(environment, "Capability")
            else __import__("scanner.models", fromlist=["Capability"]).Capability("arp", True, "ok"),
        },
    )
    info = environment.describe()
    assert info.mode == "local"
    assert info.can_scan_lan is True


def test_no_interface_is_cloud(monkeypatch):
    from config import settings
    monkeypatch.setattr(settings, "deployment_mode", "auto")
    monkeypatch.delenv("RENDER", raising=False)
    monkeypatch.setattr(environment.net, "detect_default_interface", lambda: None)
    info = environment.describe()
    assert info.can_scan_lan is False


# ---------------------------------------------------------------------------
# API behaviour
# ---------------------------------------------------------------------------

def test_environment_endpoint(client):
    body = client.get("/api/environment").json()
    assert "mode" in body
    assert "can_scan_lan" in body
    assert "agent_required" in body
    assert body["agent_required"] is not body["can_scan_lan"]


def test_cloud_refuses_scan_with_actionable_message(client, monkeypatch):
    """Must refuse, not scan its own container and report an empty result."""
    from config import settings
    monkeypatch.setattr(settings, "deployment_mode", "cloud")

    response = client.post("/api/scans/start", json={"subnet": "192.168.1.0/30"})
    assert response.status_code == 409

    detail = response.json()["detail"]
    assert detail["error"] == "lan_scan_unavailable"
    assert "cannot scan it" in detail["message"]
    assert "LAN Sentinel" in detail["message"]


def test_local_mode_still_allows_scanning(client, monkeypatch):
    """Running the backend on a LAN (development) keeps working."""
    from config import settings
    monkeypatch.setattr(settings, "deployment_mode", "local")

    response = client.post("/api/scans/start", json={"subnet": "8.8.8.0/24"})
    # Rejected for being public, not for being cloud - proves it got past the
    # deployment gate and into normal target validation.
    assert response.status_code == 400
    assert "private" in response.json()["detail"].lower()


# ---------------------------------------------------------------------------
# Agent result import
# ---------------------------------------------------------------------------

def _agent_scan(scan_id="agent-scan-1"):
    return {
        "id": scan_id,
        "subnet": "192.168.1.0/24",
        "interface": "Wi-Fi",
        "started_at": "2026-09-09T10:00:00+00:00",
        "completed_at": "2026-09-09T10:01:00+00:00",
        "status": "completed",
        "phase": "done",
        "progress": 100,
        "total_devices": 0,      # deliberately wrong; server recomputes
        "cameras_found": 0,
        "high_risk_count": 0,
        "scan_engine": "pipeline",
        "logs": [],
        "capabilities": [],
        "devices": [
            {
                "id": "d1", "ip": "192.168.1.64", "mac": "BC:AD:28:AA:BB:CC",
                "vendor": "Hikvision", "device_type": "IP Camera",
                "camera_confidence": 96, "risk_score": 50, "risk_level": "high",
                "first_seen": "2026-09-01T10:00:00+00:00",
                "last_seen": "2026-09-09T10:01:00+00:00", "sighting_count": 4,
            },
            {
                "id": "d2", "ip": "192.168.1.1", "mac": "AA:BB:CC:DD:EE:01",
                "vendor": "Netgear", "device_type": "Router",
                "camera_confidence": 0, "risk_score": 10, "risk_level": "low",
                "first_seen": "2026-09-01T10:00:00+00:00",
                "last_seen": "2026-09-09T10:01:00+00:00", "sighting_count": 4,
            },
        ],
    }


def test_agent_scan_imports_into_cloud_history(client):
    response = client.post("/api/scans/import", json=_agent_scan())
    assert response.status_code == 200

    body = response.json()
    assert body["source"] == "agent"
    # Counts recomputed from the devices, not trusted from the payload.
    assert body["total_devices"] == 2
    assert body["cameras_found"] == 1
    assert body["high_risk_count"] == 1

    stored = client.get("/api/scans").json()
    assert any(s["id"] == "agent-scan-1" for s in stored)


def test_import_preserves_device_history_fields(client):
    client.post("/api/scans/import", json=_agent_scan("agent-scan-2"))
    scan = client.get("/api/scans/agent-scan-2").json()
    camera = next(d for d in scan["devices"] if d["ip"] == "192.168.1.64")
    assert camera["first_seen"] == "2026-09-01T10:00:00+00:00"
    assert camera["sighting_count"] == 4
    assert camera["camera_confidence"] == 96


def test_import_rejects_incomplete_scan(client):
    payload = _agent_scan("agent-scan-3")
    payload["status"] = "running"
    assert client.post("/api/scans/import", json=payload).status_code == 400


def test_import_rejects_payload_without_id(client):
    payload = _agent_scan()
    del payload["id"]
    assert client.post("/api/scans/import", json=payload).status_code == 400
