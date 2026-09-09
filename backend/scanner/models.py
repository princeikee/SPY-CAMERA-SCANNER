"""Domain models for discovery, correlation and classification.

These are plain dataclasses rather than pydantic models: they are mutated
heavily during correlation. The API layer converts them to pydantic response
models at the boundary.
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Dict, List, Optional


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def new_id() -> str:
    return str(uuid.uuid4())


class DiscoverySource(str, Enum):
    """Where a piece of information about a device came from."""

    ARP = "arp"
    ICMP = "icmp"
    TCP = "tcp"
    UDP = "udp"
    NMAP = "nmap"
    SSDP = "ssdp"
    MDNS = "mdns"
    ONVIF = "onvif"
    RTSP = "rtsp"
    HTTP = "http"
    OUI = "oui"
    HOSTNAME = "hostname"


class PortState(str, Enum):
    """Outcome of a TCP probe.

    FILTERED and CLOSED are deliberately distinct: a silently dropped SYN
    means a firewall, a RST means nothing is listening. Collapsing them
    loses real information.
    """

    OPEN = "open"
    CLOSED = "closed"
    FILTERED = "filtered"
    UNREACHABLE = "unreachable"
    ERROR = "error"


class DeviceType(str, Enum):
    IP_CAMERA = "IP Camera"
    DVR_NVR = "DVR/NVR"
    ROUTER = "Router"
    ACCESS_POINT = "Access Point"
    COMPUTER = "Computer"
    PHONE = "Phone"
    PRINTER = "Printer"
    NAS = "NAS"
    IOT = "IoT Device"
    UNKNOWN = "Unknown"


class RiskLevel(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    NONE = "none"


class ScanStatus(str, Enum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class ScanPhase(str, Enum):
    """Ordered scan phases.

    Progress is derived from these, so it always reflects work actually done
    rather than an invented percentage.
    """

    QUEUED = "queued"
    CAPABILITIES = "capabilities"
    DISCOVERY = "discovery"
    PROTOCOL_DISCOVERY = "protocol_discovery"
    CORRELATION = "correlation"
    SERVICE_DISCOVERY = "service_discovery"
    FINGERPRINTING = "fingerprinting"
    CLASSIFICATION = "classification"
    RISK_ASSESSMENT = "risk_assessment"
    PERSISTENCE = "persistence"
    DONE = "done"


# Weight of each phase in the overall progress bar. Sums to 100.
PHASE_WEIGHTS: Dict[ScanPhase, int] = {
    ScanPhase.QUEUED: 0,
    ScanPhase.CAPABILITIES: 2,
    ScanPhase.DISCOVERY: 33,
    ScanPhase.PROTOCOL_DISCOVERY: 15,
    ScanPhase.CORRELATION: 3,
    ScanPhase.SERVICE_DISCOVERY: 22,
    ScanPhase.FINGERPRINTING: 15,
    ScanPhase.CLASSIFICATION: 3,
    ScanPhase.RISK_ASSESSMENT: 3,
    ScanPhase.PERSISTENCE: 4,
    ScanPhase.DONE: 0,
}

PHASE_LABELS: Dict[ScanPhase, str] = {
    ScanPhase.QUEUED: "Queued",
    ScanPhase.CAPABILITIES: "Checking scanner capabilities",
    ScanPhase.DISCOVERY: "Discovering devices",
    ScanPhase.PROTOCOL_DISCOVERY: "Querying ONVIF / SSDP / mDNS",
    ScanPhase.CORRELATION: "Correlating discovery sources",
    ScanPhase.SERVICE_DISCOVERY: "Scanning services",
    ScanPhase.FINGERPRINTING: "Fingerprinting protocols",
    ScanPhase.CLASSIFICATION: "Identifying cameras",
    ScanPhase.RISK_ASSESSMENT: "Assessing security exposure",
    ScanPhase.PERSISTENCE: "Recording device history",
    ScanPhase.DONE: "Complete",
}

# Ordered list used to compute cumulative progress.
PHASE_ORDER: List[ScanPhase] = list(PHASE_WEIGHTS.keys())


@dataclass
class Evidence:
    """One concrete observation supporting a conclusion.

    ``weight`` is the probability (0..1) that this signal alone implies a
    camera. Combined with noisy-OR in ``classification.camera``, so weak
    signals accumulate without ever fabricating certainty.
    """

    source: DiscoverySource
    signal: str          # stable machine key, e.g. "onvif.network_video_transmitter"
    detail: str          # short human-readable explanation
    weight: float = 0.0
    raw: Optional[str] = None   # raw protocol data, withheld from the API by default

    def to_dict(self, include_raw: bool = False) -> dict:
        payload = {
            "source": self.source.value,
            "signal": self.signal,
            "detail": self.detail,
            "weight": round(self.weight, 3),
        }
        if include_raw and self.raw:
            payload["raw"] = self.raw
        return payload


@dataclass
class RiskFinding:
    """A security exposure, entirely separate from camera identification."""

    code: str
    detail: str
    score: int
    severity: RiskLevel = RiskLevel.MEDIUM
    port: Optional[int] = None

    def to_dict(self) -> dict:
        return {
            "code": self.code,
            "detail": self.detail,
            "score": self.score,
            "severity": self.severity.value,
            "port": self.port,
        }


@dataclass
class ServiceInfo:
    """A service observed on a port, with whatever the fingerprinter learned."""

    port: int
    protocol: str = "tcp"
    service: str = "unknown"
    state: PortState = PortState.OPEN
    product: Optional[str] = None
    version: Optional[str] = None
    banner: Optional[str] = None
    auth_realm: Optional[str] = None
    requires_auth: Optional[bool] = None
    notes: List[str] = field(default_factory=list)
    raw: Optional[str] = None

    def to_dict(self, include_raw: bool = False) -> dict:
        payload = {
            "port": self.port,
            "protocol": self.protocol,
            "service": self.service,
            "state": self.state.value,
            "product": self.product,
            "version": self.version,
            "banner": self.banner,
            "auth_realm": self.auth_realm,
            "requires_auth": self.requires_auth,
            "notes": list(self.notes),
        }
        if include_raw and self.raw:
            payload["raw"] = self.raw
        return payload


@dataclass
class Observation:
    """Raw output of a single discovery layer, before correlation.

    Every discovery module returns these. The correlator is the only thing
    that turns them into ``Device`` records, which is what keeps the pipeline
    identical regardless of which layers were available.
    """

    ip: str
    source: DiscoverySource
    mac: Optional[str] = None
    hostname: Optional[str] = None
    vendor: Optional[str] = None
    model: Optional[str] = None
    manufacturer: Optional[str] = None
    friendly_name: Optional[str] = None
    interface: Optional[str] = None
    alive: bool = True
    open_ports: List[int] = field(default_factory=list)
    port_states: Dict[int, PortState] = field(default_factory=dict)
    services: List[ServiceInfo] = field(default_factory=list)
    evidence: List[Evidence] = field(default_factory=list)
    protocol_data: Dict[str, object] = field(default_factory=dict)


@dataclass
class Device:
    """A correlated device: the single record all sources merge into."""

    ip: str
    id: str = field(default_factory=new_id)
    mac: Optional[str] = None
    mac_is_randomized: bool = False
    hostname: Optional[str] = None
    vendor: Optional[str] = None
    vendor_source: Optional[str] = None
    model: Optional[str] = None
    manufacturer: Optional[str] = None
    friendly_name: Optional[str] = None
    interface: Optional[str] = None

    device_type: DeviceType = DeviceType.UNKNOWN
    camera_confidence: int = 0
    camera_verdict: str = "not a camera"
    risk_score: int = 0
    risk_level: RiskLevel = RiskLevel.NONE

    open_ports: List[int] = field(default_factory=list)
    filtered_ports: List[int] = field(default_factory=list)
    closed_ports: List[int] = field(default_factory=list)
    services: List[ServiceInfo] = field(default_factory=list)
    evidence: List[Evidence] = field(default_factory=list)
    risk_findings: List[RiskFinding] = field(default_factory=list)

    protocols: Dict[str, bool] = field(default_factory=dict)
    protocol_data: Dict[str, object] = field(default_factory=dict)
    discovery_sources: List[str] = field(default_factory=list)
    responded_to_ping: bool = False

    # History, populated by the repository from persisted state.
    first_seen: str = field(default_factory=utc_now)
    last_seen: str = field(default_factory=utc_now)
    sighting_count: int = 1

    def evidence_signals(self) -> List[str]:
        return [item.signal for item in self.evidence]

    def add_evidence(self, item: Evidence) -> None:
        """Add evidence, keeping the strongest instance of each signal."""
        for existing in self.evidence:
            if existing.signal == item.signal:
                if item.weight > existing.weight:
                    existing.weight = item.weight
                    existing.detail = item.detail
                    existing.raw = item.raw or existing.raw
                return
        self.evidence.append(item)

    def service_for(self, port: int) -> Optional[ServiceInfo]:
        for svc in self.services:
            if svc.port == port:
                return svc
        return None

    def to_dict(self, include_raw: bool = False) -> dict:
        return {
            "id": self.id,
            "ip": self.ip,
            # Legacy clients expect the string "Unknown" rather than null.
            "mac": self.mac or "Unknown",
            "mac_is_randomized": self.mac_is_randomized,
            "hostname": self.hostname,
            "vendor": self.vendor or "Unknown",
            "vendor_source": self.vendor_source,
            "model": self.model,
            "manufacturer": self.manufacturer,
            "friendly_name": self.friendly_name,
            "interface": self.interface,
            "device_type": self.device_type.value,
            "camera_confidence": self.camera_confidence,
            "camera_verdict": self.camera_verdict,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level.value,
            "open_ports": sorted(self.open_ports),
            "filtered_ports": sorted(self.filtered_ports),
            "closed_ports": sorted(self.closed_ports),
            "services": [svc.to_dict(include_raw) for svc in self.services],
            "evidence": [item.to_dict(include_raw) for item in self.evidence],
            "risk_findings": [finding.to_dict() for finding in self.risk_findings],
            "protocols": dict(self.protocols),
            "discovery_sources": sorted(set(self.discovery_sources)),
            "responded_to_ping": self.responded_to_ping,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "sighting_count": self.sighting_count,
            # --- Backwards-compatible fields for the previous API shape ---
            "risk_factors": [finding.detail for finding in self.risk_findings],
            "rtsp_open": bool(self.protocols.get("rtsp")),
            "web_ports_open": bool(self.protocols.get("http")),
            "scan_engine": ",".join(sorted(set(self.discovery_sources))) or "tcp",
        }


@dataclass
class Capability:
    """Whether a scanner capability is usable on this host, and why not."""

    name: str
    available: bool
    detail: str = ""

    def to_dict(self) -> dict:
        return {"name": self.name, "available": self.available, "detail": self.detail}
