"""Security risk assessment.

Answers "how exposed is this device?" and nothing else. Critically, the
result of this module must never influence device type or camera confidence.

Scoring is additive and capped at 100, because unlike camera confidence,
exposures genuinely do stack: telnet *and* an unauthenticated web UI is worse
than either alone.

Everything here is passive observation. No credentials are tried, so
"default credentials" is never asserted - only that a device is a model
family known to ship with them, which is an informational prompt to check.
"""
from __future__ import annotations

from typing import List, Tuple

from scanner.models import Device, RiskFinding, RiskLevel

# Plaintext / legacy services that should not be exposed on a LAN device.
PLAINTEXT_SERVICES = {
    23: ("telnet_exposed", "Telnet (port 23) is open - credentials cross the network in plaintext", 25, RiskLevel.HIGH),
    21: ("ftp_exposed", "FTP (port 21) is open - credentials and files are unencrypted", 15, RiskLevel.MEDIUM),
    69: ("tftp_exposed", "TFTP (port 69) is open - no authentication at all", 20, RiskLevel.HIGH),
    512: ("rexec_exposed", "rexec (port 512) is open - obsolete remote execution service", 20, RiskLevel.HIGH),
    513: ("rlogin_exposed", "rlogin (port 513) is open - obsolete plaintext login", 20, RiskLevel.HIGH),
}

# Vendor-specific control ports that expose device management.
MANAGEMENT_PORTS = {
    37777: "Dahua DVR control port",
    34567: "XMeye/Sofia DVR control port",
    8200: "Hikvision SDK port",
    9000: "Camera control port",
    2020: "Camera P2P port",
}


def _http_findings(device: Device) -> List[RiskFinding]:
    """Exposure from web interfaces."""
    findings: List[RiskFinding] = []

    for service in device.services:
        if service.service not in {"HTTP", "HTTPS"}:
            continue

        # An admin interface that answers without any authentication.
        if service.requires_auth is False and service.port not in {80, 443}:
            findings.append(
                RiskFinding(
                    code="http_no_auth",
                    detail=f"Web interface on port {service.port} responds without authentication",
                    score=25,
                    severity=RiskLevel.HIGH,
                    port=service.port,
                )
            )
        elif service.requires_auth is False and device.camera_confidence >= 60:
            # An unauthenticated camera UI is materially worse than an
            # unauthenticated printer status page.
            findings.append(
                RiskFinding(
                    code="camera_ui_no_auth",
                    detail=f"Camera web interface on port {service.port} does not require authentication",
                    score=30,
                    severity=RiskLevel.CRITICAL,
                    port=service.port,
                )
            )

        if service.service == "HTTP" and service.requires_auth:
            findings.append(
                RiskFinding(
                    code="plaintext_login",
                    detail=f"Login on port {service.port} is served over plain HTTP, not HTTPS",
                    score=15,
                    severity=RiskLevel.MEDIUM,
                    port=service.port,
                )
            )

    return findings


def _rtsp_findings(device: Device) -> List[RiskFinding]:
    findings: List[RiskFinding] = []
    for service in device.services:
        if service.service != "RTSP":
            continue
        if service.requires_auth is False:
            findings.append(
                RiskFinding(
                    code="rtsp_no_auth",
                    detail=(
                        f"RTSP on port {service.port} answered OPTIONS without requiring "
                        "authentication - the video stream may be viewable by anyone on the LAN"
                    ),
                    score=35,
                    severity=RiskLevel.CRITICAL,
                    port=service.port,
                )
            )
        else:
            findings.append(
                RiskFinding(
                    code="rtsp_exposed",
                    detail=f"RTSP streaming service exposed on port {service.port} (authentication required)",
                    score=5,
                    severity=RiskLevel.LOW,
                    port=service.port,
                )
            )
    return findings


def _service_findings(device: Device) -> List[RiskFinding]:
    findings: List[RiskFinding] = []

    for port in device.open_ports:
        if port in PLAINTEXT_SERVICES:
            code, detail, score_value, severity = PLAINTEXT_SERVICES[port]
            findings.append(
                RiskFinding(code=code, detail=detail, score=score_value, severity=severity, port=port)
            )
        elif port in MANAGEMENT_PORTS:
            findings.append(
                RiskFinding(
                    code="management_port_exposed",
                    detail=f"{MANAGEMENT_PORTS[port]} ({port}) is reachable on the LAN",
                    score=10,
                    severity=RiskLevel.MEDIUM,
                    port=port,
                )
            )

    if 445 in device.open_ports or 139 in device.open_ports:
        findings.append(
            RiskFinding(
                code="smb_exposed",
                detail="SMB/NetBIOS file sharing is reachable",
                score=8,
                severity=RiskLevel.LOW,
                port=445 if 445 in device.open_ports else 139,
            )
        )

    if 1900 in device.open_ports or device.protocols.get("ssdp"):
        findings.append(
            RiskFinding(
                code="upnp_exposed",
                detail="UPnP/SSDP is enabled - devices can open ports automatically",
                score=8,
                severity=RiskLevel.LOW,
            )
        )

    return findings


def _fingerprint_findings(device: Device) -> List[RiskFinding]:
    """Findings derived from banners, without probing anything further."""
    findings: List[RiskFinding] = []

    for service in device.services:
        banner = " ".join(
            value.lower() for value in [service.product, service.banner, service.auth_realm] if value
        )
        if not banner:
            continue
        # Very old embedded HTTP stacks with long public vulnerability
        # histories. Reported as "review firmware", not as an exploit.
        for marker in ("boa/0.9", "goahead-webs", "thttpd/2.2", "alphapd"):
            if marker in banner:
                findings.append(
                    RiskFinding(
                        code="legacy_embedded_server",
                        detail=(
                            f"Port {service.port} runs '{service.product or marker}', a legacy embedded "
                            "web server with known public vulnerabilities - check for firmware updates"
                        ),
                        score=15,
                        severity=RiskLevel.MEDIUM,
                        port=service.port,
                    )
                )
                break

    return findings


def level_for(score_value: int) -> RiskLevel:
    if score_value >= 70:
        return RiskLevel.CRITICAL
    if score_value >= 45:
        return RiskLevel.HIGH
    if score_value >= 20:
        return RiskLevel.MEDIUM
    if score_value > 0:
        return RiskLevel.LOW
    return RiskLevel.NONE


def assess(device: Device) -> Tuple[int, RiskLevel, List[RiskFinding]]:
    """Score a device's security exposure.

    Returns ``(score 0-100, level, findings)``.
    """
    findings: List[RiskFinding] = []
    findings.extend(_service_findings(device))
    findings.extend(_http_findings(device))
    findings.extend(_rtsp_findings(device))
    findings.extend(_fingerprint_findings(device))

    # Deduplicate by (code, port) - a device with three HTTP ports should not
    # be penalised three times for the same class of problem at full weight.
    seen: set = set()
    unique: List[RiskFinding] = []
    for finding in sorted(findings, key=lambda f: -f.score):
        key = (finding.code, finding.port)
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)

    # Repeated instances of the same code on different ports count at half.
    counted_codes: set = set()
    total = 0
    for finding in unique:
        if finding.code in counted_codes:
            total += finding.score // 2
        else:
            total += finding.score
            counted_codes.add(finding.code)

    total = min(total, 100)
    return total, level_for(total), unique
