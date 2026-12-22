"""LAN Sentinel local scanner agent.

Runs on the user's own machine and exposes a small, authenticated interface on
loopback so the website can drive a scan of the network the user is actually
on. The scanner engine is unchanged - this is purely about *where* it executes.

    Browser (https://…)  ->  http://127.0.0.1:8765  ->  this process  ->  LAN

Security model, in layers:

* **Loopback only.** The socket binds 127.0.0.1, so nothing off-machine can
  reach it.
* **Origin allowlist.** Requests must carry an ``Origin`` from the configured
  list. Browsers set this header and refuse to let a page forge it, so a
  random site the user visits cannot drive the scanner.
* **Pairing token.** Every scan endpoint needs a bearer token, obtained once by
  entering the pairing code this process prints at startup. A non-browser
  client that fakes an Origin still cannot scan without it.
* **Private ranges only**, bounded concurrency, and a hard scan timeout - all
  inherited from the existing scanner configuration.

Run it with::

    python -m agent          # or: python agent.py
"""
from __future__ import annotations

import argparse
import asyncio
import logging
import os
import secrets
import socket
import sys
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Dict, List, Optional

# Support both `python agent.py` and `python -m agent` from any directory.
sys.path.insert(0, str(Path(__file__).parent))

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response  # noqa: E402
from fastapi.responses import JSONResponse  # noqa: E402
from pydantic import BaseModel  # noqa: E402

import db  # noqa: E402
from config import settings  # noqa: E402
from scan_runner import ScanLimitError, ScanManager  # noqa: E402
from scanner import net  # noqa: E402
from scanner.capabilities import detect_capabilities  # noqa: E402
from schemas import NetworkInfoOut, ScanOut, ScanStartRequest  # noqa: E402

AGENT_NAME = "LAN Sentinel Scanner"
AGENT_VERSION = "1.1.0"
# Shown in the startup banner so a user who double-clicked the exe knows where
# to go next. Must also be in AGENT_ALLOWED_ORIGINS for pairing to work.
WEB_APP_URL = os.environ.get("WEB_APP_URL", "https://spy-camera-scanner-1.onrender.com")
# True when running as the packaged Windows executable (PyInstaller).
FROZEN = bool(getattr(sys, "frozen", False))
# Ports the website probes, in order. Keeping this list short keeps detection
# fast; the agent falls forward through them if one is taken.
CANDIDATE_PORTS = [8765, 8766, 8767]

logger = logging.getLogger("lan-sentinel")


# ---------------------------------------------------------------------------
# Pairing state
# ---------------------------------------------------------------------------

class AgentState:
    """Persistent pairing token plus the per-run pairing code."""

    def __init__(self, state_dir: Path) -> None:
        self.state_dir = state_dir
        self.token_file = state_dir / "agent-token"
        self.token = self._load_or_create_token()
        # Regenerated every start: a new pairing needs physical access to this
        # terminal. An already-paired browser keeps working via its token.
        self.pairing_code = self._generate_code()

    def _load_or_create_token(self) -> str:
        try:
            self.state_dir.mkdir(parents=True, exist_ok=True)
            if self.token_file.exists():
                existing = self.token_file.read_text(encoding="utf-8").strip()
                if existing:
                    return existing
            token = secrets.token_urlsafe(32)
            self.token_file.write_text(token, encoding="utf-8")
            try:
                os.chmod(self.token_file, 0o600)
            except OSError:
                pass  # best effort; Windows ACLs differ
            return token
        except OSError as exc:
            logger.warning("Could not persist agent token (%s); using in-memory token", exc)
            return secrets.token_urlsafe(32)

    @staticmethod
    def _generate_code() -> str:
        # Unambiguous alphabet: no O/0, I/1.
        alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
        return "-".join(
            "".join(secrets.choice(alphabet) for _ in range(4)) for _ in range(2)
        )

    def verify_code(self, code: str) -> bool:
        return secrets.compare_digest(
            (code or "").strip().upper().replace(" ", ""), self.pairing_code
        )

    def verify_token(self, token: str) -> bool:
        return secrets.compare_digest((token or "").strip(), self.token)


state: Optional[AgentState] = None
manager = ScanManager(source="agent")

app = FastAPI(title=AGENT_NAME, version=AGENT_VERSION)


# ---------------------------------------------------------------------------
# Origin allowlist + CORS
# ---------------------------------------------------------------------------

def _allowed_origins() -> List[str]:
    return [origin.rstrip("/") for origin in settings.agent_allowed_origins]


def _origin_allowed(origin: Optional[str]) -> bool:
    if not origin:
        # Non-browser clients (curl, the CLI self-test) send no Origin. They
        # still need the bearer token for anything that scans.
        return True
    return origin.rstrip("/") in _allowed_origins()


def _cors_headers(origin: Optional[str]) -> Dict[str, str]:
    if not origin or not _origin_allowed(origin):
        return {}
    return {
        "Access-Control-Allow-Origin": origin,
        "Access-Control-Allow-Credentials": "false",
        "Access-Control-Allow-Headers": "Authorization, Content-Type",
        "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
        "Access-Control-Max-Age": "600",
        # Chrome's Private Network Access check: a public HTTPS page reaching a
        # loopback address must be explicitly opted into by the local server.
        "Access-Control-Allow-Private-Network": "true",
        "Vary": "Origin",
    }


@app.middleware("http")
async def cors_and_origin_guard(request: Request, call_next):
    origin = request.headers.get("origin")

    # Preflight is answered here so the PNA header is always present.
    if request.method == "OPTIONS":
        if not _origin_allowed(origin):
            return JSONResponse(
                status_code=403, content={"detail": "Origin not allowed"}
            )
        return Response(status_code=204, headers=_cors_headers(origin))

    if not _origin_allowed(origin):
        logger.warning("Refused request from disallowed origin: %s", origin)
        return JSONResponse(
            status_code=403,
            content={
                "detail": (
                    "This scanner only accepts requests from the LAN Sentinel web app. "
                    f"Origin '{origin}' is not on the allowlist."
                )
            },
        )

    response = await call_next(request)
    for key, value in _cors_headers(origin).items():
        response.headers[key] = value
    return response


# ---------------------------------------------------------------------------
# Auth dependency
# ---------------------------------------------------------------------------

async def require_token(authorization: Optional[str] = Header(default=None)) -> None:
    """Bearer-token gate for anything that touches the network."""
    if state is None:  # pragma: no cover - set during startup
        raise HTTPException(status_code=503, detail="Agent not ready")

    token = ""
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization[7:]

    if not token or not state.verify_token(token):
        raise HTTPException(
            status_code=401,
            detail="Not paired. Enter the pairing code shown in the scanner terminal.",
        )


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------

class PairRequest(BaseModel):
    code: str


class PairResponse(BaseModel):
    token: str
    agent: str = AGENT_NAME
    version: str = AGENT_VERSION


class AgentStatus(BaseModel):
    agent: str = AGENT_NAME
    version: str = AGENT_VERSION
    status: str = "online"
    paired: bool = False
    scanning: bool = False
    active_scan_id: Optional[str] = None
    network: NetworkInfoOut = NetworkInfoOut()
    capabilities: List[dict] = []
    can_scan_lan: bool = True
    reason: str = ""


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.get("/agent/status", response_model=AgentStatus)
async def agent_status(authorization: Optional[str] = Header(default=None)) -> AgentStatus:
    """Presence probe. Unauthenticated so the website can detect the agent.

    Network details are only disclosed to a paired caller - an allowed origin
    alone should not learn the user's subnet.
    """
    paired = bool(
        state
        and authorization
        and authorization.lower().startswith("bearer ")
        and state.verify_token(authorization[7:])
    )

    running = manager.running()
    status = AgentStatus(
        paired=paired,
        scanning=bool(running),
        active_scan_id=running[0].id if running else None,
    )

    if not paired:
        return status

    interfaces = await asyncio.to_thread(net.list_interfaces)
    default = await asyncio.to_thread(net.detect_default_interface)
    gateway = await asyncio.to_thread(net.detect_gateway)
    capabilities = await asyncio.to_thread(detect_capabilities)

    status.network = NetworkInfoOut(
        detected_subnet=default.cidr if default else None,
        interfaces=[iface.to_dict() for iface in interfaces],
        gateway=gateway,
        default_interface=default.name if default else None,
    )
    status.capabilities = [cap.to_dict() for cap in capabilities.values()]
    status.can_scan_lan = default is not None
    status.reason = (
        f"Ready to scan {default.cidr} via {default.name}" if default
        else "No usable network interface detected"
    )
    return status


@app.post("/agent/pair", response_model=PairResponse)
async def pair(request: PairRequest) -> PairResponse:
    """Exchange the printed pairing code for a long-lived token."""
    if state is None:  # pragma: no cover
        raise HTTPException(status_code=503, detail="Agent not ready")
    if not state.verify_code(request.code):
        raise HTTPException(status_code=401, detail="Incorrect pairing code")
    logger.info("Paired with web app")
    return PairResponse(token=state.token)


@app.post("/agent/scans", response_model=ScanOut, dependencies=[Depends(require_token)])
async def start_scan(request: ScanStartRequest) -> ScanOut:
    """Start a scan of the user's LAN."""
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

    # Hard stop so a scan can never run unbounded.
    asyncio.create_task(_enforce_timeout(run.id))
    return ScanOut(**run.snapshot())


async def _enforce_timeout(scan_id: str) -> None:
    await asyncio.sleep(settings.agent_max_scan_seconds)
    run = manager.get(scan_id)
    if run is not None:
        logger.warning("Scan %s exceeded the time limit; cancelling", scan_id)
        manager.cancel(scan_id)


@app.get("/agent/scans/{scan_id}", response_model=ScanOut, dependencies=[Depends(require_token)])
async def get_scan(scan_id: str) -> ScanOut:
    run = manager.get(scan_id)
    if run:
        return ScanOut(**run.snapshot())
    scan = await asyncio.to_thread(db.get_scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return ScanOut(**scan)


@app.post(
    "/agent/scans/{scan_id}/cancel",
    response_model=ScanOut,
    dependencies=[Depends(require_token)],
)
async def cancel_scan(scan_id: str) -> ScanOut:
    run = manager.cancel(scan_id)
    if not run:
        stored = await asyncio.to_thread(db.get_scan, scan_id)
        if stored:
            raise HTTPException(status_code=409, detail="Scan has already finished")
        raise HTTPException(status_code=404, detail="Scan not found")
    return ScanOut(**run.snapshot())


@app.get("/agent/scans", dependencies=[Depends(require_token)])
async def list_scans() -> Dict[str, Any]:
    """Local scan history held by this agent."""
    stored = await asyncio.to_thread(db.list_scans, 25)
    live = [run.snapshot() for run in manager.active.values()]
    return {"scans": [*live, *stored]}


@app.get("/agent/devices", dependencies=[Depends(require_token)])
async def known_devices() -> Dict[str, Any]:
    devices = await asyncio.to_thread(db.list_known_devices)
    return {"devices": devices, "count": len(devices)}


@asynccontextmanager
async def lifespan(_: FastAPI):
    await asyncio.to_thread(db.init_db)
    yield
    await manager.shutdown()


app.router.lifespan_context = lifespan


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _port_is_free(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((host, port))
            return True
        except OSError:
            return False


def _pick_port(host: str, preferred: int) -> int:
    candidates = [preferred] + [p for p in CANDIDATE_PORTS if p != preferred]
    for port in candidates:
        if _port_is_free(host, port):
            return port
    raise SystemExit(
        f"None of the scanner ports {candidates} are free. "
        "Close the other instance or set AGENT_PORT."
    )


def _banner(host: str, port: int, code: str) -> str:
    """Startup banner.

    Deliberately plain ASCII: the Windows console defaults to cp1252 and
    raises UnicodeEncodeError on box-drawing characters, which would crash the
    agent before it ever served a request.
    """
    width = 60
    rule = "  +" + "-" * width + "+"

    def row(text: str = "") -> str:
        return "  |" + f" {text}".ljust(width) + "|"

    return "\n".join([
        "",
        rule,
        row(f"{AGENT_NAME}  v{AGENT_VERSION}"),
        rule,
        row(f"Listening on   http://{host}:{port}"),
        row(f"Pairing code   {code}"),
        row(),
        row("1. Open the LAN Sentinel web app:"),
        row(f"   {WEB_APP_URL}"),
        row("2. Enter the pairing code shown above"),
        row('3. Click "Scan My Network"'),
        row(),
        row("Keep this window open while scanning."),
        row("Press Ctrl+C to stop the scanner."),
        rule,
        "",
    ])


def _safe_print(text: str) -> None:
    """Print without dying on a console that cannot encode the text."""
    try:
        print(text, flush=True)
    except UnicodeEncodeError:  # pragma: no cover - console dependent
        encoding = sys.stdout.encoding or "ascii"
        sys.stdout.write(text.encode(encoding, errors="replace").decode(encoding) + "\n")
        sys.stdout.flush()


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="lan-sentinel",
        description=f"{AGENT_NAME} - scans the network this machine is on.",
    )
    parser.add_argument("--port", type=int, default=settings.agent_port)
    parser.add_argument(
        "--host", default=settings.agent_host,
        help="Bind address. Loopback only unless you really know why.",
    )
    parser.add_argument(
        "--allow-origin", action="append", default=[],
        help="Additional web origin permitted to drive the scanner.",
    )
    parser.add_argument(
        "--scan", metavar="SUBNET", nargs="?", const="auto",
        help="Run one scan on the command line and print JSON, without serving.",
    )
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s  %(levelname)-7s %(message)s",
        datefmt="%H:%M:%S",
    )

    # The agent keeps its own history database next to its token.
    settings.agent_state_dir.mkdir(parents=True, exist_ok=True)
    if not os.environ.get("DATABASE_PATH"):
        settings.database_path = settings.agent_state_dir / "scans.db"

    if args.allow_origin:
        settings.agent_allowed_origins = [
            *settings.agent_allowed_origins, *args.allow_origin
        ]

    if args.scan is not None:
        return _run_once(args.scan)

    global state
    state = AgentState(settings.agent_state_dir)

    host = args.host
    port = _pick_port(host, args.port)

    _safe_print(_banner(host, port, state.pairing_code))
    logger.info("Allowed origins: %s", ", ".join(_allowed_origins()))
    logger.info("History database: %s", settings.database_path)

    import uvicorn

    uvicorn.run(app, host=host, port=port, log_level="warning")
    return 0


def _run_once(subnet: str) -> int:
    """Headless single scan, useful for testing without a browser."""
    import json

    async def run() -> int:
        await asyncio.to_thread(db.init_db)
        target = subnet
        if target == "auto":
            detected = await asyncio.to_thread(net.default_subnet)
            if not detected:
                print("Could not detect a local network.", file=sys.stderr)
                return 1
            target = detected

        try:
            network = net.validate_subnet(target)
        except net.TargetValidationError as exc:
            print(f"Refusing to scan: {exc}", file=sys.stderr)
            return 1

        print(f"Scanning {network} …", file=sys.stderr)
        run_obj = manager.start(str(network), None)
        while manager.get(run_obj.id) is not None:
            await asyncio.sleep(0.5)

        scan = await asyncio.to_thread(db.get_scan, run_obj.id)
        print(json.dumps(scan, indent=2))
        return 0

    return asyncio.run(run())


def _run_cli() -> int:
    """Entry point that keeps a double-clicked exe's window readable on failure.

    A packaged exe launched from Explorer gets its own console, which closes the
    instant the process exits - so an error such as "port in use" would flash
    and vanish. When frozen, hold the window open until the user has read it.
    """
    try:
        code = main()
    except SystemExit as exc:
        code = exc.code
        if isinstance(code, str):
            _safe_print(f"\n{code}")
            code = 1
    except Exception:  # noqa: BLE001 - last-resort report for the end user
        logger.exception("The scanner stopped unexpectedly")
        code = 1

    if FROZEN and code:
        try:
            input("\nPress Enter to close this window...")
        except (EOFError, KeyboardInterrupt):
            pass
    return code or 0


if __name__ == "__main__":
    raise SystemExit(_run_cli())
