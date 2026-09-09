"""Shared test fixtures.

The backend directory is added to sys.path because the app is designed to run
with `backend/` as the working directory (uvicorn server:app), so modules
import each other as top-level names.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

BACKEND = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND) not in sys.path:
    sys.path.insert(0, str(BACKEND))


@pytest.fixture
def temp_db(tmp_path, monkeypatch):
    """Point storage at a throwaway SQLite file."""
    import db
    from config import settings

    original = settings.database_path
    path = tmp_path / "test_scanner.db"
    db.reset_for_tests(path)
    yield db
    settings.database_path = original
    db._initialized = False


@pytest.fixture
def make_device():
    """Factory for Device records used by classification tests."""
    from scanner.models import Device, ServiceInfo

    def _make(ip="192.168.1.50", **kwargs):
        services = kwargs.pop("services", None)
        device = Device(ip=ip, **kwargs)
        if services:
            device.services = [
                ServiceInfo(**svc) if isinstance(svc, dict) else svc for svc in services
            ]
        return device

    return _make
