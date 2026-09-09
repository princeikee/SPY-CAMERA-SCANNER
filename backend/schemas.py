"""Pydantic response models shared by the cloud API and the local agent.

Both surfaces return the identical device/scan shape, so the frontend renders
agent results and cloud history with the same components.
"""
from __future__ import annotations

from typing import Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field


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
    # Where the scan physically ran: "agent" (user's LAN) or "cloud".
    source: str = "local"
    capabilities: List[CapabilityOut] = Field(default_factory=list)
    logs: List[str] = Field(default_factory=list)
    error: Optional[str] = None


class ScanStartRequest(BaseModel):
    subnet: Optional[str] = Field(
        default=None, description="CIDR to scan. Omit or use 'auto' to detect the local LAN."
    )
    interface: Optional[str] = Field(
        default=None, description="Interface name or IP. Omit or use 'auto' to detect."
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
