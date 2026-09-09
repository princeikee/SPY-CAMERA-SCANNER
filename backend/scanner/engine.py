"""Scan engine - the single normalized pipeline.

    DISCOVER  ->  CORRELATE  ->  FINGERPRINT  ->  CLASSIFY TYPE
              ->  CAMERA CONFIDENCE  ->  SECURITY RISK

Discovery is deliberately camera-agnostic: ARP, ICMP, a general TCP port set
and the UDP protocols all feed the correlator, and *every* host that answers
any of them appears in the results. Camera identification happens afterwards
on the correlated device, so a laptop with 0% camera confidence is still
reported.

There is exactly one path through this pipeline. nmap, ARP and multicast are
enrichments that add detail when available and are reported as unavailable
when not; none of them changes the shape of the result.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional

from config import HTTP_PORTS, PORT_LABELS, RTSP_PORTS, settings
from scanner import correlation, net
from scanner.capabilities import detect_capabilities
from scanner.classification import camera as camera_classifier
from scanner.classification import device as device_classifier
from scanner.classification import risk as risk_assessor
from scanner.discovery import arp, icmp, mdns, nmap, onvif, ssdp
from scanner.discovery import tcp as tcp_discovery
from scanner.fingerprinting import http as http_fp
from scanner.fingerprinting import rtsp as rtsp_fp
from scanner.models import (

    PHASE_ORDER,
    PHASE_WEIGHTS,
    Capability,
    Device,
    DiscoverySource,
    Evidence,
    Observation,
    PortState,
    ScanPhase,
    ServiceInfo,

)
from scanner.probe import SocketBudget

logger = logging.getLogger(__name__)

ProgressCallback = Callable[[ScanPhase, int, str], None]


class ScanCancelled(Exception):
    """Raised internally when a scan is cancelled part-way through."""


def classify_devices(devices: List[Device], gateway: Optional[str] = None) -> List[Device]:
    """Apply the classification stages to already-correlated devices.

    Order is deliberate and is the core of the redesign:

    1. camera confidence, from positive evidence only
    2. device type, which may consult confidence but never risk
    3. security risk, which consults type/confidence but feeds back into
       neither

    Every device passed in is returned, whatever it scores - discovery
    results are never filtered by camera-ness.
    """
    for device in devices:
        # The host holding the default route is the router. Recorded as a
        # device-type hint so it damps camera confidence through the normal
        # negative-evidence path rather than as a special case.
        if gateway and device.ip == gateway:
            device.add_evidence(
                Evidence(
                    source=DiscoverySource.ICMP,
                    signal="route.device_type.router",
                    detail="This host is the network default gateway",
                    weight=0.0,
                )
            )

        confidence, verdict, _ = camera_classifier.score(device)
        device.camera_confidence = confidence
        device.camera_verdict = verdict

        device.device_type = device_classifier.classify(device, gateway)

        score, level, findings = risk_assessor.assess(device)
        device.risk_score = score
        device.risk_level = level
        device.risk_findings = findings

    return devices


@dataclass
class ScanContext:
    """Mutable state for one scan run."""

    subnet: str
    network: ipaddress.IPv4Network
    interface: Optional[net.InterfaceInfo] = None
    gateway: Optional[str] = None
    cancel_event: Optional[asyncio.Event] = None
    progress_cb: Optional[ProgressCallback] = None
    capabilities: Dict[str, Capability] = field(default_factory=dict)
    logs: List[str] = field(default_factory=list)

    def cancelled(self) -> bool:
        return self.cancel_event is not None and self.cancel_event.is_set()

    def check_cancelled(self) -> None:
        if self.cancelled():
            raise ScanCancelled()


class ScanEngine:
    """Runs the discovery pipeline for one subnet."""

    def __init__(self, context: ScanContext) -> None:
        self.ctx = context
        self.budget = SocketBudget()
        self.host_semaphore = asyncio.Semaphore(settings.host_concurrency)
        self.correlator = correlation.DeviceCorrelator()
        self._phase_index = 0

    # -- progress / logging ---------------------------------------------
    def _emit(self, phase: ScanPhase, fraction: float, message: str) -> None:
        """Report progress derived from real phase weights.

        ``fraction`` is completion within the current phase (0..1), so the
        bar reflects work actually done rather than the old 15 -> 95 jump.
        """
        completed = 0
        for candidate in PHASE_ORDER:
            if candidate is phase:
                break
            completed += PHASE_WEIGHTS[candidate]
        progress = completed + int(PHASE_WEIGHTS[phase] * max(0.0, min(fraction, 1.0)))
        progress = max(0, min(progress, 100))

        self.ctx.logs.append(message)
        if len(self.ctx.logs) > settings.max_log_lines:
            # Bounded, but keep the most recent rather than dropping the tail.
            del self.ctx.logs[: len(self.ctx.logs) - settings.max_log_lines]

        if self.ctx.progress_cb:
            self.ctx.progress_cb(phase, progress, message)

    # -- phases ----------------------------------------------------------
    async def _phase_capabilities(self) -> None:
        self.ctx.capabilities = await asyncio.to_thread(detect_capabilities)
        available = sorted(name for name, cap in self.ctx.capabilities.items() if cap.available)
        missing = sorted(name for name, cap in self.ctx.capabilities.items() if not cap.available)
        self._emit(
            ScanPhase.CAPABILITIES, 0.5,
            f"Capabilities available: {', '.join(available) or 'none'}",
        )
        if missing:
            self._emit(
                ScanPhase.CAPABILITIES, 1.0,
                f"Unavailable on this host: {', '.join(missing)}",
            )

    def _capable(self, name: str) -> bool:
        cap = self.ctx.capabilities.get(name)
        return bool(cap and cap.available)

    async def _phase_discovery(self) -> None:
        """Find every reachable host. Never camera-specific."""
        hosts = net.hosts_for(self.ctx.network)
        total = len(hosts)
        self._emit(ScanPhase.DISCOVERY, 0.0, f"Scanning {total} addresses in {self.ctx.subnet}")

        # ARP first: it is free and finds hosts that ignore everything else.
        if self._capable("arp"):
            arp_observations = await asyncio.to_thread(arp.discover, self.ctx.network)
            self.correlator.add_all(arp_observations)
            self._emit(
                ScanPhase.DISCOVERY, 0.05,
                f"ARP cache: {len(arp_observations)} known neighbours",
            )

        self.ctx.check_cancelled()

        # ICMP and TCP discovery run together per host.
        ping_semaphore = asyncio.Semaphore(settings.host_concurrency)
        found = 0
        processed = 0

        async def probe_one(ip: str) -> List[Observation]:
            results: List[Observation] = []
            tcp_task = tcp_discovery.discover_host(ip, self.budget, self.host_semaphore)
            if self._capable("icmp"):
                icmp_task = icmp.ping_host(ip, ping_semaphore)
                tcp_obs, icmp_obs = await asyncio.gather(tcp_task, icmp_task)
                if icmp_obs:
                    results.append(icmp_obs)
            else:
                tcp_obs = await tcp_task
            if tcp_obs:
                results.append(tcp_obs)
            return results

        tasks = [asyncio.create_task(probe_one(ip)) for ip in hosts]
        try:
            for coro in asyncio.as_completed(tasks):
                observations = await coro
                processed += 1
                if observations:
                    found += 1
                    self.correlator.add_all(observations)
                if processed % 16 == 0 or processed == total:
                    self._emit(
                        ScanPhase.DISCOVERY, 0.05 + 0.95 * (processed / max(total, 1)),
                        f"Probed {processed}/{total} addresses, {found} responding",
                    )
                if self.ctx.cancelled():
                    raise ScanCancelled()
        finally:
            for task in tasks:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

        self._emit(
            ScanPhase.DISCOVERY, 1.0,
            f"Discovery complete: {len(self.correlator.devices())} devices on the network",
        )

    async def _phase_protocol_discovery(self) -> None:
        """ONVIF / SSDP / mDNS. Adds devices as well as detail."""
        local_ip = self.ctx.interface.ip if self.ctx.interface else None
        runners = []

        if self._capable("onvif"):
            runners.append(("ONVIF WS-Discovery", onvif.discover(local_ip)))
        if self._capable("ssdp"):
            runners.append(("SSDP", ssdp.discover(local_ip)))
        if self._capable("mdns"):
            runners.append(("mDNS", mdns.discover(local_ip)))

        if not runners:
            self._emit(
                ScanPhase.PROTOCOL_DISCOVERY, 1.0,
                "UDP protocol discovery unavailable on this host - skipped",
            )
            return

        self._emit(
            ScanPhase.PROTOCOL_DISCOVERY, 0.1,
            f"Querying {', '.join(name for name, _ in runners)}",
        )

        results = await asyncio.gather(*(coro for _, coro in runners), return_exceptions=True)
        for (name, _), result in zip(runners, results):
            if isinstance(result, Exception):
                self._emit(ScanPhase.PROTOCOL_DISCOVERY, 0.8, f"{name} failed: {result}")
                continue
            observations: List[Observation] = result
            # Only keep responders inside the target network.
            in_scope = [
                obs for obs in observations
                if self._in_network(obs.ip)
            ]
            self.correlator.add_all(in_scope)
            self._emit(
                ScanPhase.PROTOCOL_DISCOVERY, 0.9,
                f"{name}: {len(in_scope)} device(s) responded",
            )

        self.ctx.check_cancelled()
        self._emit(ScanPhase.PROTOCOL_DISCOVERY, 1.0, "Protocol discovery complete")

    def _in_network(self, ip: str) -> bool:
        try:
            return ipaddress.ip_address(ip) in self.ctx.network
        except ValueError:
            return False

    async def _phase_service_discovery(self) -> None:
        """Full port sweep against every discovered device."""
        devices = self.correlator.devices()
        total = len(devices)
        if not total:
            self._emit(ScanPhase.SERVICE_DISCOVERY, 1.0, "No devices to scan")
            return

        self._emit(
            ScanPhase.SERVICE_DISCOVERY, 0.0,
            f"Scanning {len(settings.scan_ports)} ports on {total} devices",
        )

        processed = 0

        async def sweep(device: Device) -> tuple[str, dict]:
            results = await tcp_discovery.scan_services(
                device.ip, self.budget, self.host_semaphore
            )
            return device.ip, results

        tasks = [asyncio.create_task(sweep(device)) for device in devices]
        try:
            for coro in asyncio.as_completed(tasks):
                ip, results = await coro
                processed += 1
                states = {port: r.state for port, r in results.items()}
                self.correlator.add(
                    Observation(
                        ip=ip,
                        source=DiscoverySource.TCP,
                        open_ports=[p for p, s in states.items() if s is PortState.OPEN],
                        port_states=states,
                    )
                )
                if processed % 4 == 0 or processed == total:
                    self._emit(
                        ScanPhase.SERVICE_DISCOVERY, processed / total,
                        f"Port scan {processed}/{total} devices",
                    )
                if self.ctx.cancelled():
                    raise ScanCancelled()
        finally:
            for task in tasks:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

        # Second ARP read: our probes have now populated the neighbour table
        # for hosts that were previously absent from it.
        if self._capable("arp"):
            late_arp = await asyncio.to_thread(arp.discover, self.ctx.network)
            self.correlator.add_all(late_arp)
            self._emit(
                ScanPhase.SERVICE_DISCOVERY, 1.0,
                f"ARP re-read resolved {sum(1 for o in late_arp if o.mac)} MAC addresses",
            )

    async def _phase_fingerprinting(self) -> None:
        """Protocol fingerprinting on the ports that matter."""
        devices = self.correlator.devices()
        targets: List[tuple[Device, int, str]] = []
        for device in devices:
            for port in device.open_ports:
                if port in HTTP_PORTS:
                    targets.append((device, port, "http"))
                elif port in RTSP_PORTS:
                    targets.append((device, port, "rtsp"))

        # nmap enrichment runs alongside, purely additive.
        nmap_task = None
        if nmap.is_available() and devices:
            nmap_task = asyncio.create_task(
                nmap.enrich([d.ip for d in devices])
            )
            self._emit(ScanPhase.FINGERPRINTING, 0.02, "nmap available - running service detection")
        else:
            cap = self.ctx.capabilities.get("nmap")
            self._emit(
                ScanPhase.FINGERPRINTING, 0.02,
                f"nmap enrichment skipped ({cap.detail if cap else 'unavailable'})",
            )

        total = len(targets)
        if total:
            self._emit(ScanPhase.FINGERPRINTING, 0.05, f"Fingerprinting {total} services")

        processed = 0

        async def run_one(device: Device, port: int, kind: str):
            async with self.host_semaphore:
                if kind == "http":
                    return device.ip, await http_fp.fingerprint(device.ip, port)
                return device.ip, await rtsp_fp.fingerprint(device.ip, port)

        tasks = [asyncio.create_task(run_one(d, p, k)) for d, p, k in targets]
        try:
            for coro in asyncio.as_completed(tasks):
                ip, (service, evidence) = await coro
                processed += 1
                self.correlator.add(
                    Observation(
                        ip=ip,
                        source=DiscoverySource.HTTP if service.service.startswith("HTTP") else DiscoverySource.RTSP,
                        services=[service],
                        evidence=evidence,
                    )
                )
                if processed % 4 == 0 or processed == total:
                    self._emit(
                        ScanPhase.FINGERPRINTING, 0.05 + 0.85 * (processed / max(total, 1)),
                        f"Fingerprinted {processed}/{total} services",
                    )
                if self.ctx.cancelled():
                    raise ScanCancelled()
        finally:
            for task in tasks:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

        if nmap_task is not None:
            try:
                nmap_observations = await nmap_task
                in_scope = [o for o in nmap_observations if self._in_network(o.ip)]
                self.correlator.add_all(in_scope)
                self._emit(
                    ScanPhase.FINGERPRINTING, 0.98,
                    f"nmap enriched {len(in_scope)} devices with version detail",
                )
            except Exception as exc:
                self._emit(ScanPhase.FINGERPRINTING, 0.98, f"nmap enrichment failed: {exc}")

        # Fill in labels for open ports nothing fingerprinted, so the UI can
        # still show what each port is.
        for device in self.correlator.devices():
            known = {svc.port for svc in device.services}
            for port in device.open_ports:
                if port not in known:
                    device.services.append(
                        ServiceInfo(
                            port=port,
                            service=PORT_LABELS.get(port, f"Port-{port}"),
                            state=PortState.OPEN,
                        )
                    )
            device.services.sort(key=lambda svc: svc.port)

        self._emit(ScanPhase.FINGERPRINTING, 1.0, "Fingerprinting complete")

    async def _phase_hostnames(self) -> None:
        """Reverse-DNS for devices with no name yet. Part of correlation."""
        devices = [d for d in self.correlator.devices() if not d.hostname]
        if not devices:
            return

        async def resolve(device: Device) -> None:
            import socket
            try:
                host, _, _ = await asyncio.wait_for(
                    asyncio.to_thread(socket.gethostbyaddr, device.ip), timeout=2.0
                )
                device.hostname = host
            except (OSError, asyncio.TimeoutError):
                pass

        await asyncio.gather(*(resolve(d) for d in devices), return_exceptions=True)

    async def _phase_classification(self) -> None:
        """Camera confidence, device type and security risk.

        Runs the shared ``classify_devices`` helper so the pipeline and the
        tests exercise exactly the same logic.
        """
        devices = classify_devices(self.correlator.devices(), self.ctx.gateway)

        cameras = sum(1 for d in devices if d.camera_confidence >= 60)
        self._emit(
            ScanPhase.CLASSIFICATION, 1.0,
            f"Classified {len(devices)} devices, {cameras} likely camera(s)",
        )

        high = sum(1 for d in devices if d.risk_score >= 45)
        self._emit(
            ScanPhase.RISK_ASSESSMENT, 1.0,
            f"Security assessment complete: {high} device(s) with elevated exposure",
        )

    # -- entry point -----------------------------------------------------
    async def run(self) -> List[Device]:
        """Execute the full pipeline and return correlated devices."""
        self.ctx.check_cancelled()
        await self._phase_capabilities()

        self.ctx.check_cancelled()
        await self._phase_discovery()

        self.ctx.check_cancelled()
        await self._phase_protocol_discovery()

        self.ctx.check_cancelled()
        self._emit(ScanPhase.CORRELATION, 0.5, "Correlating discovery sources")
        await self._phase_hostnames()
        self._emit(
            ScanPhase.CORRELATION, 1.0,
            f"{len(self.correlator.devices())} unique devices after correlation",
        )

        self.ctx.check_cancelled()
        await self._phase_service_discovery()

        self.ctx.check_cancelled()
        await self._phase_fingerprinting()

        self.ctx.check_cancelled()
        await self._phase_classification()

        return self.correlator.devices()


async def run_scan(
    subnet: str,
    interface_name: Optional[str] = None,
    cancel_event: Optional[asyncio.Event] = None,
    progress_cb: Optional[ProgressCallback] = None,
) -> tuple[List[Device], ScanContext]:
    """Validate a target and run one scan.

    Raises ``net.TargetValidationError`` for unsafe targets and
    ``ScanCancelled`` if cancelled.
    """
    network = net.validate_subnet(subnet)
    interface, iface_error = net.resolve_interface(interface_name)

    context = ScanContext(
        subnet=str(network),
        network=network,
        interface=interface,
        gateway=await asyncio.to_thread(net.detect_gateway),
        cancel_event=cancel_event,
        progress_cb=progress_cb,
    )
    if iface_error:
        context.logs.append(iface_error)

    engine = ScanEngine(context)
    devices = await engine.run()
    return devices, context
