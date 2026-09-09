"""Centralised configuration for the SpyCam scanner.

Every tunable lives here so scan behaviour can be adjusted without hunting
through the scanner modules. Values are read from the environment once at
import time; `Settings.reload()` exists for tests.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import List

ROOT_DIR = Path(__file__).parent


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


def _env_list(name: str, default: List[str]) -> List[str]:
    raw = os.environ.get(name)
    if not raw:
        return list(default)
    return [item.strip() for item in raw.split(",") if item.strip()]


# --------------------------------------------------------------------------
# Port profiles
# --------------------------------------------------------------------------
# Ports probed during the discovery sweep. Kept deliberately small: this is a
# liveness question, not a service inventory.
DEFAULT_DISCOVERY_PORTS = [80, 443, 554, 8080, 8000, 445, 22, 37777]

# Full service sweep. Anything a LAN device (camera or otherwise) commonly
# exposes. Camera-relevant additions over the original list: 81, 8081, 8090,
# 8554, 8899, 1935, 34567, 3702.
DEFAULT_SCAN_PORTS = [
    21, 22, 23, 53, 80, 81, 88, 139, 443, 445, 554, 631, 1935, 2020,
    3702, 5000, 5001, 5060, 8000, 8080, 8081, 8090, 8200, 8443, 8554,
    8888, 8899, 9000, 9100, 9295, 9296, 34567, 37777, 49152, 62078,
]

# Ports that suggest (never prove) a surveillance device.
CAMERA_HINT_PORTS = {554, 8554, 2020, 8200, 9000, 34567, 37777, 8899, 1935, 3702}

HTTP_PORTS = {80, 81, 88, 443, 8000, 8080, 8081, 8090, 8443, 8888, 49152}
TLS_PORTS = {443, 8443}
RTSP_PORTS = {554, 8554, 10554}

PORT_LABELS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 53: "DNS", 80: "HTTP", 81: "HTTP-ALT",
    88: "HTTP-ALT", 139: "NetBIOS", 443: "HTTPS", 445: "SMB", 554: "RTSP",
    631: "IPP", 1900: "SSDP", 1935: "RTMP", 2020: "Camera-P2P", 3702: "ONVIF-WSD",
    5000: "NAS-UI", 5001: "NAS-SSL", 5060: "SIP", 5353: "mDNS", 8000: "HTTP-ALT",
    8080: "HTTP-ALT", 8081: "HTTP-ALT", 8090: "HTTP-ALT", 8200: "Hikvision-SDK",
    8443: "HTTPS-ALT", 8554: "RTSP-ALT", 8888: "HTTP-ALT", 8899: "Camera-HTTP",
    9000: "Camera-Control", 9100: "JetDirect", 9295: "Remote", 9296: "Remote",
    10554: "RTSP-ALT", 34567: "XMeye-DVR", 37777: "Dahua-DVR", 49152: "UPnP-HTTP",
    62078: "iDevice",
}

# Multicast endpoints for the UDP discovery protocols.
SSDP_ADDRESS = ("239.255.255.250", 1900)
WSD_ADDRESS = ("239.255.255.250", 3702)
MDNS_ADDRESS = ("224.0.0.251", 5353)


@dataclass
class Settings:
    """Runtime settings. Instantiated once as `settings` below."""

    # Storage
    database_path: Path = field(
        default_factory=lambda: Path(
            os.environ.get("DATABASE_PATH", ROOT_DIR / "spy_scanner.db")
        ).expanduser()
    )

    # Probe timeouts, in seconds. Split by probe class: a TCP handshake on a
    # LAN is fast, but an embedded camera's HTTP stack can be very slow.
    tcp_connect_timeout: float = field(
        default_factory=lambda: _env_float("TCP_CONNECT_TIMEOUT", 1.0)
    )
    tcp_retry_timeout: float = field(
        default_factory=lambda: _env_float("TCP_RETRY_TIMEOUT", 2.0)
    )
    tcp_retries: int = field(default_factory=lambda: _env_int("TCP_RETRIES", 1))
    banner_read_timeout: float = field(
        default_factory=lambda: _env_float("BANNER_READ_TIMEOUT", 2.5)
    )
    http_timeout: float = field(default_factory=lambda: _env_float("HTTP_TIMEOUT", 3.5))
    rtsp_timeout: float = field(default_factory=lambda: _env_float("RTSP_TIMEOUT", 3.0))
    udp_discovery_timeout: float = field(
        default_factory=lambda: _env_float("UDP_DISCOVERY_TIMEOUT", 4.0)
    )
    ping_timeout: float = field(default_factory=lambda: _env_float("PING_TIMEOUT", 1.0))
    nmap_timeout: float = field(default_factory=lambda: _env_float("NMAP_TIMEOUT", 300.0))

    # Concurrency. `max_sockets` is a global ceiling across all hosts so a /22
    # sweep cannot exhaust the ephemeral port range.
    max_sockets: int = field(default_factory=lambda: _env_int("MAX_SOCKETS", 192))
    host_concurrency: int = field(default_factory=lambda: _env_int("HOST_CONCURRENCY", 24))
    max_concurrent_scans: int = field(
        default_factory=lambda: _env_int("MAX_CONCURRENT_SCANS", 2)
    )

    # Safety limits
    max_hosts_per_scan: int = field(default_factory=lambda: _env_int("MAX_HOSTS_PER_SCAN", 1024))
    allow_public_subnets: bool = field(
        default_factory=lambda: _env_bool("ALLOW_PUBLIC_SUBNETS", False)
    )
    max_log_lines: int = field(default_factory=lambda: _env_int("MAX_LOG_LINES", 500))
    max_http_body_bytes: int = field(
        default_factory=lambda: _env_int("MAX_HTTP_BODY_BYTES", 65536)
    )

    # Feature switches
    enable_nmap: bool = field(default_factory=lambda: _env_bool("ENABLE_NMAP", True))
    enable_udp_discovery: bool = field(
        default_factory=lambda: _env_bool("ENABLE_UDP_DISCOVERY", True)
    )
    expose_raw_evidence: bool = field(
        default_factory=lambda: _env_bool("EXPOSE_RAW_EVIDENCE", False)
    )

    # API
    cors_origins: List[str] = field(
        default_factory=lambda: _env_list("CORS_ORIGINS", ["http://localhost:3000"])
    )

    # Deployment mode: "local" (runs on the LAN being scanned) or "cloud"
    # (hosting only). Auto-detected when unset - see `resolve_deployment_mode`.
    deployment_mode: str = field(
        default_factory=lambda: os.environ.get("DEPLOYMENT_MODE", "auto").strip().lower()
    )

    # --- Local scanner agent ---
    agent_port: int = field(default_factory=lambda: _env_int("AGENT_PORT", 8765))
    agent_host: str = field(default_factory=lambda: os.environ.get("AGENT_HOST", "127.0.0.1"))
    agent_state_dir: Path = field(
        default_factory=lambda: Path(
            os.environ.get("AGENT_STATE_DIR", Path.home() / ".lan-sentinel")
        ).expanduser()
    )
    # Origins permitted to drive the agent. Anything else is refused, so a
    # random site the user visits cannot start scans on their network.
    agent_allowed_origins: List[str] = field(
        default_factory=lambda: _env_list(
            "AGENT_ALLOWED_ORIGINS",
            [
                "https://spy-camera-scanner-1.onrender.com",
                "http://localhost:3000",
                "http://127.0.0.1:3000",
            ],
        )
    )
    # Hard ceiling on how long one agent scan may run.
    agent_max_scan_seconds: float = field(
        default_factory=lambda: _env_float("AGENT_MAX_SCAN_SECONDS", 900.0)
    )

    # Ports
    discovery_ports: List[int] = field(
        default_factory=lambda: [
            int(p) for p in _env_list("DISCOVERY_PORTS", [str(p) for p in DEFAULT_DISCOVERY_PORTS])
        ]
    )
    scan_ports: List[int] = field(
        default_factory=lambda: sorted(
            {int(p) for p in _env_list("SCAN_PORTS", [str(p) for p in DEFAULT_SCAN_PORTS])}
        )
    )

    def reload(self) -> "Settings":
        """Rebuild from the current environment (used by tests)."""
        fresh = Settings()
        self.__dict__.update(fresh.__dict__)
        return self


settings = Settings()


# Environment variables set by common PaaS providers. Their presence means the
# process is running in a datacenter, not on the user's LAN.
_CLOUD_ENV_MARKERS = (
    "RENDER", "RENDER_SERVICE_ID", "DYNO", "FLY_APP_NAME", "K_SERVICE",
    "WEBSITE_INSTANCE_ID", "AWS_EXECUTION_ENV", "KUBERNETES_SERVICE_HOST",
    "RAILWAY_ENVIRONMENT", "VERCEL",
)


def looks_like_cloud_host() -> bool:
    """Heuristic: is this process running in a hosting environment?

    Checked before falling back to network shape, because the env markers are
    unambiguous when present.
    """
    return any(os.environ.get(marker) for marker in _CLOUD_ENV_MARKERS)

