"""Local scanner agent: security model, pairing and scan lifecycle.

The agent is the component that actually touches the user's LAN, so its
access controls matter more than anything else here. No real scan is run -
the engine is patched out.
"""
from __future__ import annotations

import asyncio

import pytest
from fastapi.testclient import TestClient

ALLOWED_ORIGIN = "https://spy-camera-scanner-1.onrender.com"
HOSTILE_ORIGIN = "https://evil.example.com"


@pytest.fixture
def agent_client(temp_db, tmp_path, monkeypatch):
    """Agent app with a throwaway state directory."""
    import agent as agent_module
    from config import settings

    monkeypatch.setattr(settings, "agent_state_dir", tmp_path / "state")
    monkeypatch.setattr(
        settings, "agent_allowed_origins",
        [ALLOWED_ORIGIN, "http://localhost:3000"],
    )
    agent_module.state = agent_module.AgentState(tmp_path / "state")
    agent_module.manager.active.clear()

    with TestClient(agent_module.app) as client:
        yield client, agent_module

    agent_module.manager.active.clear()


def pair(client, module):
    response = client.post(
        "/agent/pair",
        json={"code": module.state.pairing_code},
        headers={"Origin": ALLOWED_ORIGIN},
    )
    assert response.status_code == 200
    return response.json()["token"]


# ---------------------------------------------------------------------------
# Origin allowlist
# ---------------------------------------------------------------------------

def test_status_reachable_for_detection(agent_client):
    """Unauthenticated so the website can detect the agent exists."""
    client, _ = agent_client
    response = client.get("/agent/status", headers={"Origin": ALLOWED_ORIGIN})
    assert response.status_code == 200
    body = response.json()
    assert body["agent"] == "LAN Sentinel Scanner"
    assert body["paired"] is False


def test_unpaired_status_hides_network_details(agent_client):
    """An allowed origin alone must not learn the user's subnet."""
    client, _ = agent_client
    body = client.get("/agent/status", headers={"Origin": ALLOWED_ORIGIN}).json()
    assert body["network"]["detected_subnet"] is None
    assert body["network"]["interfaces"] == []
    assert body["capabilities"] == []


def test_hostile_origin_is_refused(agent_client):
    """A random site the user visits cannot drive the scanner."""
    client, _ = agent_client

    refused = [
        client.get("/agent/status", headers={"Origin": HOSTILE_ORIGIN}),
        client.post("/agent/pair", headers={"Origin": HOSTILE_ORIGIN}, json={"code": "X"}),
        client.post("/agent/scans", headers={"Origin": HOSTILE_ORIGIN}, json={}),
    ]
    for response in refused:
        assert response.status_code == 403
        assert "not on the allowlist" in response.json()["detail"]


def test_preflight_grants_private_network_access(agent_client):
    """Chrome refuses public -> loopback without this header."""
    client, _ = agent_client
    response = client.options(
        "/agent/scans",
        headers={
            "Origin": ALLOWED_ORIGIN,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Private-Network": "true",
        },
    )
    assert response.status_code == 204
    assert response.headers["access-control-allow-private-network"] == "true"
    assert response.headers["access-control-allow-origin"] == ALLOWED_ORIGIN


def test_preflight_refused_for_hostile_origin(agent_client):
    client, _ = agent_client
    response = client.options(
        "/agent/scans",
        headers={"Origin": HOSTILE_ORIGIN, "Access-Control-Request-Method": "POST"},
    )
    assert response.status_code == 403


# ---------------------------------------------------------------------------
# Pairing
# ---------------------------------------------------------------------------

def test_wrong_pairing_code_rejected(agent_client):
    client, _ = agent_client
    response = client.post(
        "/agent/pair", json={"code": "WRON-GXXX"}, headers={"Origin": ALLOWED_ORIGIN}
    )
    assert response.status_code == 401


def test_pairing_returns_token_and_unlocks_details(agent_client):
    client, module = agent_client
    token = pair(client, module)
    assert token

    body = client.get(
        "/agent/status",
        headers={"Origin": ALLOWED_ORIGIN, "Authorization": f"Bearer {token}"},
    ).json()
    assert body["paired"] is True
    assert body["capabilities"], "paired caller should see capabilities"


def test_token_persists_across_restart(agent_client, tmp_path):
    """A restarted agent keeps its token so the browser stays paired."""
    client, module = agent_client
    token = pair(client, module)

    revived = module.AgentState(tmp_path / "state")
    assert revived.token == token
    # ...but the pairing code is new, so a fresh pairing needs the terminal.
    assert revived.pairing_code != module.state.pairing_code


def test_scan_requires_token(agent_client):
    client, _ = agent_client
    response = client.post(
        "/agent/scans", json={"subnet": "auto"}, headers={"Origin": ALLOWED_ORIGIN}
    )
    assert response.status_code == 401
    assert "Not paired" in response.json()["detail"]


def test_bad_token_rejected(agent_client):
    client, _ = agent_client
    response = client.post(
        "/agent/scans",
        json={"subnet": "auto"},
        headers={"Origin": ALLOWED_ORIGIN, "Authorization": "Bearer not-the-token"},
    )
    assert response.status_code == 401


# ---------------------------------------------------------------------------
# Target safety
# ---------------------------------------------------------------------------

def test_public_subnet_refused_even_when_paired(agent_client):
    """Pairing authorises LAN scanning, not internet scanning."""
    client, module = agent_client
    token = pair(client, module)
    response = client.post(
        "/agent/scans",
        json={"subnet": "8.8.8.0/24"},
        headers={"Origin": ALLOWED_ORIGIN, "Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 400
    assert "private" in response.json()["detail"].lower()


def test_oversized_subnet_refused(agent_client):
    client, module = agent_client
    token = pair(client, module)
    response = client.post(
        "/agent/scans",
        json={"subnet": "10.0.0.0/8"},
        headers={"Origin": ALLOWED_ORIGIN, "Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 400


# ---------------------------------------------------------------------------
# Scan lifecycle
# ---------------------------------------------------------------------------

def test_scan_runs_and_reaches_terminal_state(agent_client, monkeypatch):
    import ipaddress

    import scan_runner
    from scanner.engine import ScanContext
    from scanner.models import Device

    client, module = agent_client
    token = pair(client, module)

    async def fake_run_scan(subnet, interface_name=None, cancel_event=None, progress_cb=None):
        device = Device(ip="192.168.1.64")
        device.camera_confidence = 96
        context = ScanContext(subnet=subnet, network=ipaddress.ip_network("192.168.1.0/30"))
        return [device], context

    monkeypatch.setattr(scan_runner, "run_scan", fake_run_scan)

    headers = {"Origin": ALLOWED_ORIGIN, "Authorization": f"Bearer {token}"}
    scan_id = client.post(
        "/agent/scans", json={"subnet": "192.168.1.0/30"}, headers=headers
    ).json()["id"]

    _wait(client, module, scan_id, headers)

    final = client.get(f"/agent/scans/{scan_id}", headers=headers).json()
    assert final["status"] == "completed"
    assert final["source"] == "agent"
    assert final["total_devices"] == 1
    assert final["cameras_found"] == 1
    assert scan_id not in module.manager.active


def test_completed_snapshot_always_carries_devices(agent_client, monkeypatch):
    """Regression: a terminal status must never ship an empty device list.

    There is a window between the scan finishing and the run being evicted
    from memory. A poll landing in that window used to receive
    ``status: "completed"`` with ``devices: []``, so the browser stopped
    polling and reported an empty network - and relayed those zero devices to
    cloud history. Observed live: the agent found 10 devices, the dashboard
    showed 0.
    """
    import ipaddress

    import scan_runner
    from scanner.engine import ScanContext
    from scanner.models import Device, ScanStatus

    client, module = agent_client
    token = pair(client, module)

    async def fake_run_scan(subnet, interface_name=None, cancel_event=None, progress_cb=None):
        devices = [Device(ip=f"192.168.1.{i}") for i in range(10, 20)]
        context = ScanContext(subnet=subnet, network=ipaddress.ip_network("192.168.1.0/24"))
        return devices, context

    monkeypatch.setattr(scan_runner, "run_scan", fake_run_scan)

    headers = {"Origin": ALLOWED_ORIGIN, "Authorization": f"Bearer {token}"}
    scan_id = client.post(
        "/agent/scans", json={"subnet": "192.168.1.0/24"}, headers=headers
    ).json()["id"]

    # Poll the way the browser does and capture every terminal response,
    # including any produced while the run is still in memory.
    import time
    terminal_snapshots = []
    for _ in range(200):
        body = client.get(f"/agent/scans/{scan_id}", headers=headers).json()
        if body["status"] in {"completed", "failed", "cancelled"}:
            terminal_snapshots.append(body)
        if scan_id not in module.manager.active:
            break
        time.sleep(0.02)

    assert terminal_snapshots, "scan never reported a terminal status"
    for snapshot in terminal_snapshots:
        assert snapshot["status"] == "completed"
        assert snapshot["total_devices"] == 10, "completed scan reported no devices"
        assert len(snapshot["devices"]) == 10

    # And the in-memory run agrees with what was persisted.
    run = scan_runner.ScanRun("x", "192.168.1.0/24", "auto")
    run.status = ScanStatus.COMPLETED
    assert run.snapshot()["status"] == "completed"


def test_scan_can_be_cancelled(agent_client, monkeypatch):
    import scan_runner
    from scanner.engine import ScanCancelled

    client, module = agent_client
    token = pair(client, module)

    async def slow_scan(subnet, interface_name=None, cancel_event=None, progress_cb=None):
        for _ in range(200):
            if cancel_event and cancel_event.is_set():
                raise ScanCancelled()
            await asyncio.sleep(0.02)
        raise AssertionError("should have been cancelled")

    monkeypatch.setattr(scan_runner, "run_scan", slow_scan)

    headers = {"Origin": ALLOWED_ORIGIN, "Authorization": f"Bearer {token}"}
    scan_id = client.post(
        "/agent/scans", json={"subnet": "192.168.1.0/30"}, headers=headers
    ).json()["id"]

    assert client.post(f"/agent/scans/{scan_id}/cancel", headers=headers).status_code == 200
    _wait(client, module, scan_id, headers)
    assert client.get(f"/agent/scans/{scan_id}", headers=headers).json()["status"] == "cancelled"


def _wait(client, module, scan_id, headers, attempts: int = 200) -> None:
    import time
    for _ in range(attempts):
        if scan_id not in module.manager.active:
            return
        client.get(f"/agent/scans/{scan_id}", headers=headers)
        time.sleep(0.05)
    raise AssertionError("scan never finished")


# ---------------------------------------------------------------------------
# Packaged-exe entry point
# ---------------------------------------------------------------------------

def test_cli_failure_holds_window_when_frozen(monkeypatch):
    """A double-clicked exe must not close before the user can read the error."""
    import agent as agent_module

    prompts = []

    def fail(argv=None):
        raise SystemExit("None of the scanner ports are free.")

    monkeypatch.setattr(agent_module, "main", fail)
    monkeypatch.setattr(agent_module, "FROZEN", True)
    monkeypatch.setattr("builtins.input", lambda prompt="": prompts.append(prompt))

    assert agent_module._run_cli() == 1
    assert len(prompts) == 1


def test_cli_does_not_prompt_from_source_or_on_success(monkeypatch):
    import agent as agent_module

    def no_input(prompt=""):
        raise AssertionError("must not wait for input")

    monkeypatch.setattr("builtins.input", no_input)

    monkeypatch.setattr(agent_module, "FROZEN", False)
    monkeypatch.setattr(agent_module, "main", lambda argv=None: 1)
    assert agent_module._run_cli() == 1

    monkeypatch.setattr(agent_module, "FROZEN", True)
    monkeypatch.setattr(agent_module, "main", lambda argv=None: 0)
    assert agent_module._run_cli() == 0


def test_cli_survives_closed_stdin_when_frozen(monkeypatch):
    import agent as agent_module

    def eof(prompt=""):
        raise EOFError

    monkeypatch.setattr(agent_module, "FROZEN", True)
    monkeypatch.setattr(agent_module, "main", lambda argv=None: 2)
    monkeypatch.setattr("builtins.input", eof)
    assert agent_module._run_cli() == 2
