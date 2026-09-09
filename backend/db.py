"""SQLite storage: scans and persistent device history.

Two fixes over the original:

1. **Connections are actually closed.** The old code used
   ``with sqlite3.connect(...) as conn``, which commits a transaction but
   does *not* close the connection, so every request leaked a handle.
   ``connection()`` here is a real context manager with try/finally.

2. **A devices table.** ``first_seen`` used to be recreated on every scan,
   making it meaningless. Device identity is now persisted, keyed by MAC
   where available, so first_seen survives and sightings are counted.
"""
from __future__ import annotations

import json
import logging
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

from config import settings

logger = logging.getLogger(__name__)

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    subnet TEXT NOT NULL,
    interface TEXT NOT NULL,
    started_at TEXT NOT NULL,
    completed_at TEXT,
    status TEXT NOT NULL,
    total_devices INTEGER NOT NULL DEFAULT 0,
    cameras_found INTEGER NOT NULL DEFAULT 0,
    high_risk_count INTEGER NOT NULL DEFAULT 0,
    scan_engine TEXT NOT NULL,
    scan_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_scans_started_at ON scans(started_at DESC);

-- Persistent device identity across scans. `device_key` is the MAC when
-- known (survives DHCP lease changes) and falls back to the IP.
CREATE TABLE IF NOT EXISTS devices (
    device_key TEXT PRIMARY KEY,
    mac_address TEXT,
    ip_address TEXT NOT NULL,
    hostname TEXT,
    vendor TEXT,
    model TEXT,
    device_type TEXT NOT NULL DEFAULT 'Unknown',
    camera_confidence INTEGER NOT NULL DEFAULT 0,
    risk_score INTEGER NOT NULL DEFAULT 0,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    sighting_count INTEGER NOT NULL DEFAULT 1,
    last_scan_id TEXT,
    evidence_json TEXT
);

CREATE INDEX IF NOT EXISTS idx_devices_last_seen ON devices(last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_devices_ip ON devices(ip_address);
"""

_initialized = False


@contextmanager
def connection() -> Iterator[sqlite3.Connection]:
    """Open a SQLite connection and guarantee it is closed.

    ``sqlite3.Connection.__exit__`` only ends the transaction, so the close
    has to be explicit - this is the leak the original code had at six call
    sites.
    """
    settings.database_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(settings.database_path, check_same_thread=False, timeout=10.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(force: bool = False) -> None:
    """Create tables if they do not exist."""
    global _initialized
    if _initialized and not force:
        return
    with connection() as conn:
        conn.executescript(SCHEMA)
    _initialized = True


def ensure_initialized() -> None:
    if not _initialized:
        init_db()


def reset_for_tests(path: Path) -> None:
    """Point storage at a temporary database (used by the test suite)."""
    global _initialized
    settings.database_path = path
    _initialized = False
    init_db(force=True)


# ---------------------------------------------------------------------------
# Scans
# ---------------------------------------------------------------------------

def save_scan(scan: Dict[str, Any]) -> None:
    """Insert or replace a scan record.

    REPLACE rather than INSERT so a scan can be persisted while running and
    updated on completion, which is what stops failed scans living forever
    in memory.
    """
    ensure_initialized()
    with connection() as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO scans (
                id, subnet, interface, started_at, completed_at, status,
                total_devices, cameras_found, high_risk_count, scan_engine, scan_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan["id"],
                scan["subnet"],
                scan.get("interface") or "auto",
                scan["started_at"],
                scan.get("completed_at"),
                scan["status"],
                scan.get("total_devices", 0),
                scan.get("cameras_found", 0),
                scan.get("high_risk_count", 0),
                scan.get("scan_engine", "tcp"),
                json.dumps(scan),
            ),
        )


def get_scan(scan_id: str) -> Optional[Dict[str, Any]]:
    ensure_initialized()
    with connection() as conn:
        row = conn.execute(
            "SELECT scan_json FROM scans WHERE id = ?", (scan_id,)
        ).fetchone()
    return json.loads(row["scan_json"]) if row else None


def list_scans(limit: int = 100) -> List[Dict[str, Any]]:
    ensure_initialized()
    with connection() as conn:
        rows = conn.execute(
            "SELECT scan_json FROM scans ORDER BY started_at DESC LIMIT ?", (limit,)
        ).fetchall()
    return [json.loads(row["scan_json"]) for row in rows]


def delete_scan(scan_id: str) -> bool:
    ensure_initialized()
    with connection() as conn:
        cursor = conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        return cursor.rowcount > 0


def stats() -> Dict[str, Any]:
    ensure_initialized()
    with connection() as conn:
        totals = conn.execute(
            """
            SELECT COUNT(*) AS total_scans,
                   COALESCE(SUM(total_devices), 0) AS total_devices_found,
                   COALESCE(SUM(cameras_found), 0) AS total_cameras_found,
                   COALESCE(SUM(high_risk_count), 0) AS total_high_risk
            FROM scans WHERE status = 'completed'
            """
        ).fetchone()
        recent = conn.execute(
            """
            SELECT id, subnet, interface, started_at, completed_at, status,
                   total_devices, cameras_found, high_risk_count, scan_engine
            FROM scans ORDER BY started_at DESC LIMIT 5
            """
        ).fetchall()
        known = conn.execute("SELECT COUNT(*) AS c FROM devices").fetchone()

    return {
        "total_scans": totals["total_scans"] if totals else 0,
        "total_devices_found": totals["total_devices_found"] if totals else 0,
        "total_cameras_found": totals["total_cameras_found"] if totals else 0,
        "total_high_risk": totals["total_high_risk"] if totals else 0,
        "known_devices": known["c"] if known else 0,
        "recent_scans": [dict(row) for row in recent],
    }


# ---------------------------------------------------------------------------
# Device history
# ---------------------------------------------------------------------------

def device_key_for(mac: Optional[str], ip: str) -> str:
    """Stable identity for a device.

    MAC is preferred because it survives a DHCP lease change; IP is the
    fallback for hosts whose MAC we could not read (e.g. across a router).
    """
    if mac and mac != "Unknown":
        return f"mac:{mac.upper()}"
    return f"ip:{ip}"


def record_sighting(device: Dict[str, Any], scan_id: str, seen_at: str) -> Dict[str, Any]:
    """Persist a device observation and return its history.

    ``first_seen`` is only written when the row is created; subsequent scans
    update ``last_seen`` and increment ``sighting_count``. This is the fix
    for first_seen being regenerated on every scan.
    """
    ensure_initialized()
    key = device_key_for(device.get("mac"), device["ip"])
    evidence = json.dumps(device.get("evidence", []))

    with connection() as conn:
        existing = conn.execute(
            "SELECT first_seen, sighting_count FROM devices WHERE device_key = ?", (key,)
        ).fetchone()

        if existing:
            first_seen = existing["first_seen"]
            sighting_count = existing["sighting_count"] + 1
            conn.execute(
                """
                UPDATE devices SET
                    ip_address = ?, hostname = ?, vendor = ?, model = ?,
                    device_type = ?, camera_confidence = ?, risk_score = ?,
                    last_seen = ?, sighting_count = ?, last_scan_id = ?,
                    evidence_json = ?, mac_address = COALESCE(?, mac_address)
                WHERE device_key = ?
                """,
                (
                    device["ip"], device.get("hostname"), device.get("vendor"),
                    device.get("model"), device.get("device_type", "Unknown"),
                    device.get("camera_confidence", 0), device.get("risk_score", 0),
                    seen_at, sighting_count, scan_id, evidence,
                    device.get("mac") if device.get("mac") != "Unknown" else None,
                    key,
                ),
            )
        else:
            first_seen = seen_at
            sighting_count = 1
            conn.execute(
                """
                INSERT INTO devices (
                    device_key, mac_address, ip_address, hostname, vendor, model,
                    device_type, camera_confidence, risk_score,
                    first_seen, last_seen, sighting_count, last_scan_id, evidence_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    key,
                    device.get("mac") if device.get("mac") != "Unknown" else None,
                    device["ip"], device.get("hostname"), device.get("vendor"),
                    device.get("model"), device.get("device_type", "Unknown"),
                    device.get("camera_confidence", 0), device.get("risk_score", 0),
                    first_seen, seen_at, sighting_count, scan_id, evidence,
                ),
            )

    return {
        "first_seen": first_seen,
        "last_seen": seen_at,
        "sighting_count": sighting_count,
        "is_new": not existing,
    }


def list_known_devices(limit: int = 500) -> List[Dict[str, Any]]:
    """Every device ever seen, most recently seen first."""
    ensure_initialized()
    with connection() as conn:
        rows = conn.execute(
            """
            SELECT device_key, mac_address, ip_address, hostname, vendor, model,
                   device_type, camera_confidence, risk_score,
                   first_seen, last_seen, sighting_count, last_scan_id
            FROM devices ORDER BY last_seen DESC LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [dict(row) for row in rows]
