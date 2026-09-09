"""SpyCam Scanner cloud API.

Thin HTTP layer over the scanner package. Owns scan sessions, storage,
history and dashboard data.

Deployment matters here. When this process runs in a hosting environment it
sits in the provider's datacenter, not on the user's Wi-Fi, so it physically
cannot see their LAN. Rather than scanning its own container and reporting an
empty result, it refuses the scan and says why - the browser is expected to
drive the local scanner agent instead and POST the results back to
``/api/scans/import`` for history.

Scan lifecycle: queued -> running -> completed | failed | cancelled.
"""
from __future__ import annotations

import asyncio
import logging
from pathlib import Path
from typing import Any, Dict, List

from dotenv import load_dotenv
from fastapi import APIRouter, FastAPI, HTTPException
from starlette.middleware.cors import CORSMiddleware

ROOT_DIR = Path(__file__).parent
load_dotenv(ROOT_DIR / ".env")

import db  # noqa: E402  (after load_dotenv so DATABASE_PATH is honoured)
import environment  # noqa: E402
from config import settings  # noqa: E402
from scan_runner import ScanLimitError, ScanManager  # noqa: E402
from scanner import net  # noqa: E402
from schemas import (  # noqa: E402
    NetworkInfoOut,
    ScanOut,
    ScanStartRequest,
    StatsOut,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger("spycam")

app = FastAPI(title="SpyCam Scanner API", version="2.1.0")
api_router = APIRouter(prefix="/api")

manager = ScanManager(source="cloud")

# Kept as a module-level alias because the test suite and older tooling reach
# for `server.active_scans`.
active_scans = manager.active


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@api_router.get("/")
async def root() -> dict:
    return {"message": "SpyCam Scanner API", "version": app.version}


@api_router.get("/environment")
async def environment_info() -> dict:
    """Whether this backend can scan a LAN, and if not, why not.

    The frontend uses this to decide between driving the local agent and
    offering a direct cloud scan.
    """
    info = await asyncio.to_thread(environment.describe)
    payload = info.to_dict()
    payload["agent_required"] = not info.can_scan_lan
    return payload


@api_router.get("/network", response_model=NetworkInfoOut)
async def network_info() -> NetworkInfoOut:
    """Network details of the host running this API.

    On a cloud deployment this describes the container, not the user's LAN -
    ``/api/environment`` is the endpoint that says which.
    """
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
    """Start a scan from this backend.

    Refused on a cloud deployment: scanning the datacenter subnet would
    produce a result that looks like the user's network but is not.
    """
    info = await asyncio.to_thread(environment.describe)
    if not info.can_scan_lan:
        raise HTTPException(
            status_code=409,
            detail={
                "error": "lan_scan_unavailable",
                "message": (
                    "This backend is running in the cloud and has no route to your "
                    "local network, so it cannot scan it. Run the LAN Sentinel "
                    "Scanner on your own machine to discover devices on your Wi-Fi."
                ),
                "reason": info.reason,
                "mode": info.mode,
                "detected_subnet": info.detected_subnet,
            },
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
    if iface_error and request.interface and request.interface.lower() != "auto":
        raise HTTPException(status_code=400, detail=iface_error)

    try:
        run = manager.start(str(network), interface.name if interface else None)
    except ScanLimitError as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc

    if interface:
        run.log(f"Using interface {interface.name} ({interface.ip})")
    return ScanOut(**run.snapshot())


@api_router.post("/scans/import", response_model=ScanOut)
async def import_scan(scan: Dict[str, Any]) -> ScanOut:
    """Store a scan performed by the local agent.

    This is how LAN results reach cloud history: the agent scans, the browser
    relays the finished scan here. Marked ``source: "agent"`` so history can
    show where it ran.
    """
    if not isinstance(scan, dict) or not scan.get("id"):
        raise HTTPException(status_code=400, detail="Scan payload must include an id")
    if scan.get("status") != "completed":
        raise HTTPException(status_code=400, detail="Only completed scans can be imported")

    record = dict(scan)
    record["source"] = "agent"
    # Trust nothing about the counts; recompute from the devices supplied.
    devices = record.get("devices") or []
    record["total_devices"] = len(devices)
    record["cameras_found"] = sum(
        1 for d in devices if (d or {}).get("camera_confidence", 0) >= 60
    )
    record["high_risk_count"] = sum(
        1 for d in devices if (d or {}).get("risk_score", 0) >= 45
    )

    try:
        await asyncio.to_thread(db.save_scan, record)
    except Exception as exc:  # noqa: BLE001
        logger.exception("Could not import scan %s", record.get("id"))
        raise HTTPException(status_code=500, detail=f"Could not store scan: {exc}") from exc

    logger.info(
        "Imported agent scan %s (%s devices)", record["id"], record["total_devices"]
    )
    return ScanOut(**record)


@api_router.get("/scans", response_model=List[ScanOut])
async def list_scans() -> List[ScanOut]:
    stored = await asyncio.to_thread(db.list_scans)
    live = [run.snapshot() for run in manager.active.values()]
    combined = sorted([*live, *stored], key=lambda s: s["started_at"], reverse=True)
    return [ScanOut(**scan) for scan in combined]


@api_router.get("/scans/{scan_id}", response_model=ScanOut)
async def get_scan(scan_id: str) -> ScanOut:
    run = manager.get(scan_id)
    if run:
        return ScanOut(**run.snapshot())
    scan = await asyncio.to_thread(db.get_scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return ScanOut(**scan)


@api_router.post("/scans/{scan_id}/cancel", response_model=ScanOut)
async def cancel_scan(scan_id: str) -> ScanOut:
    """Signal a running scan to stop at its next checkpoint."""
    run = manager.cancel(scan_id)
    if not run:
        stored = await asyncio.to_thread(db.get_scan, scan_id)
        if stored:
            raise HTTPException(status_code=409, detail="Scan has already finished")
        raise HTTPException(status_code=404, detail="Scan not found")
    return ScanOut(**run.snapshot())


@api_router.delete("/scans/{scan_id}")
async def delete_scan(scan_id: str) -> dict:
    if scan_id in manager.active:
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
    info = await asyncio.to_thread(environment.describe)
    logger.info("Database ready at %s", settings.database_path)
    logger.info("Deployment mode: %s - %s", info.mode, info.reason)
    if not info.can_scan_lan:
        logger.info(
            "LAN scanning is disabled on this host. Clients should use the "
            "local scanner agent and POST results to /api/scans/import."
        )


@app.on_event("shutdown")
async def on_shutdown() -> None:
    await manager.shutdown()


app.include_router(api_router)

_origins = settings.cors_origins
if "*" in _origins:
    logger.warning("CORS_ORIGINS is '*'. Set it to your frontend URL before deploying.")
app.add_middleware(
    CORSMiddleware,
    allow_origins=_origins,
    # Wildcard origins and credentials cannot be combined by browsers.
    allow_credentials="*" not in _origins,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)
