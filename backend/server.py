"""SpyCam Scanner API.

Thin HTTP layer over ``scanner.engine``. All scanning logic lives in the
scanner package; this module owns the scan lifecycle, persistence and the
response schema.

Scan lifecycle: queued -> running -> completed | failed | cancelled.
Every terminal state is persisted and removed from memory, which is the fix
for failed scans living in ``active_scans`` forever.
"""
from __future__ import annotations

import asyncio
import logging

from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from dotenv import load_dotenv
from fastapi import APIRouter, FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from starlette.middleware.cors import CORSMiddleware

ROOT_DIR = Path(__file__).parent
load_dotenv(ROOT_DIR / ".env")

import db  # noqa: E402  (after load_dotenv so DATABASE_PATH is honoured)
from config import settings  # noqa: E402
from scanner import net  # noqa: E402
from scanner.engine import ScanCancelled, run_scan  # noqa: E402
from scanner.models import ScanPhase, ScanStatus, utc_now  # noqa: E402

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger("spycam")

app = FastAPI(title="SpyCam Scanner API", version="2.0.0")
api_router = APIRouter(prefix="/api")


class ScanRun:
    """In-memory state for a scan that is still running."""

    def __init__(self, scan_id: str, subnet: str, interface: str) -> None:
        self.id = scan_id
        self.subnet = subnet
        self.interface = interface
        self.started_at = utc_now()
        self.status = ScanStatus.QUEUED
        self.phase = ScanPhase.QUEUED
        self.progress = 0
        self.logs: List[str] = []
        self.cancel_event = asyncio.Event()
        self.task: Optional[asyncio.Task] = None
        self.error: Optional[str] = None

    def log(self, message: str) -> None:
        stamp = datetime.now().strftime("%H:%M:%S")
        self.logs.append(f"[{stamp}] {message}")
        if len(self.logs) > settings.max_log_lines:
            del self.logs[: len(self.logs) - settings.max_log_lines]

    def snapshot(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "subnet": self.subnet,
            "interface": self.interface,
            "started_at": self.started_at,
            "completed_at": None,
            "status": self.status.value,
            "phase": self.phase.value,
            "progress": self.progress,
            "total_devices": 0,
            "cameras_found": 0,
            "high_risk_count": 0,
            "devices": [],
            "scan_engine": "pipeline",
            "capabilities": [],
            "logs": list(self.logs),
            "error": self.error,
        }


# Active scans, keyed by id. Entries are removed the moment a scan reaches a
# terminal state and is persisted.
active_scans: Dict[str, ScanRun] = {}


# ---------------------------------------------------------------------------
# Response models
# ---------------------------------------------------------------------------

class EvidenceOut(BaseModel):
    source: str
    signal: str
    detail: str
    weight: float = 0.0


class RiskFindingOut(BaseModel):
    code: str
    detail: str
    score: int
    severity: str
    port: Optional[int] = None


class ServiceOut(BaseModel):
    model_config = ConfigDict(extra="ignore")
    port: int
    protocol: str = "tcp"
    service: str
    state: str = "open"
    product: Optional[str] = None
    version: Optional[str] = None
    banner: Optional[str] = None
    auth_realm: Optional[str] = None
    requires_auth: Optional[bool] = None
    notes: List[str] = Field(default_factory=list)


class DeviceOut(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str
    ip: str
    mac: str = "Unknown"
    mac_is_randomized: bool = False
    hostname: Optional[str] = None
    vendor: str = "Unknown"
    vendor_source: Optional[str] = None
    model: Optional[str] = None
    manufacturer: Optional[str] = None
    friendly_name: Optional[str] = None

    device_type: str = "Unknown"
    camera_confidence: int = 0
    camera_verdict: str = "not a camera"
    risk_score: int = 0
    risk_level: str = "none"

    open_ports: List[int] = Field(default_factory=list)
    filtered_ports: List[int] = Field(default_factory=list)
    closed_ports: List[int] = Field(default_factory=list)
    services: List[ServiceOut] = Field(default_factory=list)
    evidence: List[EvidenceOut] = Field(default_factory=list)
    risk_findings: List[RiskFindingOut] = Field(default_factory=list)
    protocols: Dict[str, bool] = Field(default_factory=dict)
    discovery_sources: List[str] = Field(default_factory=list)
    responded_to_ping: bool = False

    first_seen: str
    last_seen: str
    sighting_count: int = 1

    # Retained so an older frontend build keeps working.
    risk_factors: List[str] = Field(default_factory=list)
    rtsp_open: bool = False
    web_ports_open: bool = False
    scan_engine: str = "tcp"


class CapabilityOut(BaseModel):
    name: str
    available: bool
    detail: str = ""


class ScanOut(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str
    subnet: str
    interface: str
    started_at: str
    completed_at: Optional[str] = None
    status: str
    phase: str = "queued"
    progress: int = 0
    total_devices: int = 0
    cameras_found: int = 0
    high_risk_count: int = 0
    devices: List[DeviceOut] = Field(default_factory=list)
    scan_engine: str = "pipeline"
    capabilities: List[CapabilityOut] = Field(default_factory=list)
    logs: List[str] = Field(default_factory=list)
    error: Optional[str] = None


class ScanStartRequest(BaseModel):
    subnet: Optional[str] = Field(
        default=None,
        description="CIDR to scan. Omit or use 'auto' to detect the local LAN.",
    )
    interface: Optional[str] = Field(
        default=None,
        description="Interface name or IP. Omit or use 'auto' to detect.",
    )


class StatsOut(BaseModel):
    total_scans: int
    total_devices_found: int
    total_cameras_found: int
    total_high_risk: int
    known_devices: int = 0
    recent_scans: List[dict] = Field(default_factory=list)


class NetworkInfoOut(BaseModel):
    detected_subnet: Optional[str] = None
    interfaces: List[dict] = Field(default_factory=list)
    gateway: Optional[str] = None
    default_interface: Optional[str] = None


# ---------------------------------------------------------------------------
# Scan execution
# ---------------------------------------------------------------------------

async def _execute_scan(run: ScanRun) -> None:
    """Run one scan to a terminal state, persisting the outcome."""
    run.status = ScanStatus.RUNNING
    run.log(f"Scan started on {run.subnet}")

    def on_progress(phase: ScanPhase, progress: int, message: str) -> None:
        run.phase = phase
        run.progress = progress
        run.log(message)

    completed_at: Optional[str] = None
    scan_doc: Optional[Dict[str, Any]] = None

    try:
        devices, context = await run_scan(
            subnet=run.subnet,
            interface_name=run.interface,
            cancel_event=run.cancel_event,
            progress_cb=on_progress,
        )

        completed_at = utc_now()
        run.phase = ScanPhase.PERSISTENCE
        run.progress = 96

        # Persist history and attach first_seen / last_seen / sightings.
        payloads: List[Dict[str, Any]] = []
        new_devices = 0
        for device in devices:
            payload = device.to_dict()
            history = await asyncio.to_thread(
                db.record_sighting, payload, run.id, completed_at
            )
            payload["first_seen"] = history["first_seen"]
            payload["last_seen"] = history["last_seen"]
            payload["sighting_count"] = history["sighting_count"]
            if history["is_new"]:
                new_devices += 1
            payloads.append(payload)

        if new_devices:
            run.log(f"{new_devices} device(s) seen on this network for the first time")

        cameras = [d for d in payloads if d["camera_confidence"] >= 60]
        high_risk = [d for d in payloads if d["risk_score"] >= 45]

        run.progress = 100
        run.phase = ScanPhase.DONE
        run.status = ScanStatus.COMPLETED
        run.log(
            f"Scan complete: {len(payloads)} devices, {len(cameras)} likely camera(s), "
            f"{len(high_risk)} with elevated risk"
        )

        scan_doc = {
            "id": run.id,
            "subnet": context.subnet,
            "interface": context.interface.name if context.interface else (run.interface or "auto"),
            "started_at": run.started_at,
            "completed_at": completed_at,
            "status": ScanStatus.COMPLETED.value,
            "phase": ScanPhase.DONE.value,
            "progress": 100,
            "total_devices": len(payloads),
            "cameras_found": len(cameras),
            "high_risk_count": len(high_risk),
            "devices": payloads,
            "scan_engine": "pipeline",
            "capabilities": [cap.to_dict() for cap in context.capabilities.values()],
            "logs": list(run.logs),
            "error": None,
        }

    except ScanCancelled:
        run.status = ScanStatus.CANCELLED
        run.log("Scan cancelled by user")
        scan_doc = _terminal_doc(run, ScanStatus.CANCELLED, utc_now())

    except net.TargetValidationError as exc:
        run.status = ScanStatus.FAILED
        run.error = str(exc)
        run.log(f"Scan rejected: {exc}")
        scan_doc = _terminal_doc(run, ScanStatus.FAILED, utc_now(), str(exc))

    except asyncio.CancelledError:
        run.status = ScanStatus.CANCELLED
        run.log("Scan task cancelled")
        scan_doc = _terminal_doc(run, ScanStatus.CANCELLED, utc_now())
        raise

    except Exception as exc:  # noqa: BLE001 - any scan error must be recorded
        logger.exception("Scan %s failed", run.id)
        run.status = ScanStatus.FAILED
        run.error = str(exc)
        run.log(f"Scan failed: {exc}")
        scan_doc = _terminal_doc(run, ScanStatus.FAILED, utc_now(), str(exc))

    finally:
        # Always persist and always drop the in-memory entry. The old code
        # left failed scans in the dict permanently.
        if scan_doc is not None:
            try:
                await asyncio.to_thread(db.save_scan, scan_doc)
            except Exception:
                logger.exception("Could not persist scan %s", run.id)
        active_scans.pop(run.id, None)


def _terminal_doc(
    run: ScanRun, status: ScanStatus, completed_at: str, error: Optional[str] = None
) -> Dict[str, Any]:
    return {
        "id": run.id,
        "subnet": run.subnet,
        "interface": run.interface or "auto",
        "started_at": run.started_at,
        "completed_at": completed_at,
        "status": status.value,
        "phase": run.phase.value,
        "progress": run.progress,
        "total_devices": 0,
        "cameras_found": 0,
        "high_risk_count": 0,
        "devices": [],
        "scan_engine": "pipeline",
        "capabilities": [],
        "logs": list(run.logs),
        "error": error,
    }


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@api_router.get("/")
async def root() -> dict:
    return {"message": "SpyCam Scanner API", "version": "2.0.0"}


@api_router.get("/network", response_model=NetworkInfoOut)
async def network_info() -> NetworkInfoOut:
    """Local network details, so the UI can default to the real LAN."""
    interfaces = await asyncio.to_thread(net.list_interfaces)
    default = await asyncio.to_thread(net.detect_default_interface)
    gateway = await asyncio.to_thread(net.detect_gateway)
    return NetworkInfoOut(
        detected_subnet=default.cidr if default else None,
        interfaces=[iface.to_dict() for iface in interfaces],
        gateway=gateway,
        default_interface=default.name if default else None,
    )


@api_router.post("/scans/start", response_model=ScanOut)
async def start_scan(request: ScanStartRequest) -> ScanOut:
    """Start a scan. Validates the target before doing anything."""
    running = [r for r in active_scans.values() if r.status in {ScanStatus.QUEUED, ScanStatus.RUNNING}]
    if len(running) >= settings.max_concurrent_scans:
        raise HTTPException(
            status_code=429,
            detail=f"{len(running)} scan(s) already running (limit {settings.max_concurrent_scans}). "
                   "Wait for one to finish or cancel it.",
        )

    requested = (request.subnet or "").strip()
    if not requested or requested.lower() == "auto":
        detected = await asyncio.to_thread(net.default_subnet)
        if not detected:
            raise HTTPException(
                status_code=400,
                detail="Could not detect a local network. Specify a subnet explicitly.",
            )
        requested = detected

    try:
        network = net.validate_subnet(requested)
    except net.TargetValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    interface, iface_error = await asyncio.to_thread(net.resolve_interface, request.interface)
    if iface_error and request.interface:
        raise HTTPException(status_code=400, detail=iface_error)

    from scanner.models import new_id

    run = ScanRun(
        scan_id=new_id(),
        subnet=str(network),
        interface=interface.name if interface else "auto",
    )
    run.log(f"Scan queued for {network}")
    if interface:
        run.log(f"Using interface {interface.name} ({interface.ip})")
    active_scans[run.id] = run

    # Keep a strong reference: a bare create_task can be garbage-collected
    # mid-flight, which was a real hazard in the original code.
    run.task = asyncio.create_task(_execute_scan(run))

    return ScanOut(**run.snapshot())


@api_router.get("/scans", response_model=List[ScanOut])
async def list_scans() -> List[ScanOut]:
    stored = await asyncio.to_thread(db.list_scans)
    live = [run.snapshot() for run in active_scans.values()]
    combined = sorted([*live, *stored], key=lambda s: s["started_at"], reverse=True)
    return [ScanOut(**scan) for scan in combined]


@api_router.get("/scans/{scan_id}", response_model=ScanOut)
async def get_scan(scan_id: str) -> ScanOut:
    run = active_scans.get(scan_id)
    if run:
        return ScanOut(**run.snapshot())
    scan = await asyncio.to_thread(db.get_scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return ScanOut(**scan)


@api_router.post("/scans/{scan_id}/cancel", response_model=ScanOut)
async def cancel_scan(scan_id: str) -> ScanOut:
    """Signal a running scan to stop at its next checkpoint."""
    run = active_scans.get(scan_id)
    if not run:
        stored = await asyncio.to_thread(db.get_scan, scan_id)
        if stored:
            raise HTTPException(status_code=409, detail="Scan has already finished")
        raise HTTPException(status_code=404, detail="Scan not found")

    run.cancel_event.set()
    run.log("Cancellation requested")
    return ScanOut(**run.snapshot())


@api_router.delete("/scans/{scan_id}")
async def delete_scan(scan_id: str) -> dict:
    if scan_id in active_scans:
        raise HTTPException(status_code=409, detail="Cancel the scan before deleting it")
    deleted = await asyncio.to_thread(db.delete_scan, scan_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Scan not found")
    return {"message": "Scan deleted"}


@api_router.get("/scans/{scan_id}/export")
async def export_scan(scan_id: str) -> dict:
    scan = await asyncio.to_thread(db.get_scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan


@api_router.get("/devices")
async def known_devices() -> dict:
    """Every device ever seen, with its first_seen / sighting history."""
    devices = await asyncio.to_thread(db.list_known_devices)
    return {"devices": devices, "count": len(devices)}


@api_router.get("/stats", response_model=StatsOut)
async def get_stats() -> StatsOut:
    payload = await asyncio.to_thread(db.stats)
    return StatsOut(**payload)


@app.on_event("startup")
async def on_startup() -> None:
    await asyncio.to_thread(db.init_db)
    logger.info("Database ready at %s", settings.database_path)


@app.on_event("shutdown")
async def on_shutdown() -> None:
    """Cancel in-flight scans so the process can exit cleanly."""
    for run in list(active_scans.values()):
        run.cancel_event.set()
        if run.task and not run.task.done():
            run.task.cancel()
    await asyncio.gather(
        *(run.task for run in active_scans.values() if run.task),
        return_exceptions=True,
    )


app.include_router(api_router)

_origins = settings.cors_origins
if "*" in _origins:
    logger.warning(
        "CORS_ORIGINS is '*'. Set it to your frontend URL before deploying."
    )
app.add_middleware(
    CORSMiddleware,
    allow_origins=_origins,
    # Wildcard origins and credentials cannot be combined by browsers.
    allow_credentials="*" not in _origins,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)
