"""Device correlation.

Every discovery layer emits ``Observation`` objects; this module folds them
into one ``Device`` per physical host. This is what makes the pipeline
behave identically whether or not nmap, ARP or multicast were available -
the old code had nmap return its own device list and skip enrichment
entirely, so results changed with the tooling installed.

Correlation key: MAC address when known (survives DHCP changes), otherwise
IP. When a later observation reveals the MAC for an IP already seen, the two
records are merged rather than duplicated.
"""
from __future__ import annotations

import logging
from typing import Dict, Iterable, List, Optional

from scanner.fingerprinting.oui import (
    VendorCategory,
    is_randomized_mac,
    normalize_mac,
    vendor_category,
    vendor_name,
)
from scanner.models import Device, Observation, PortState

logger = logging.getLogger(__name__)


class DeviceCorrelator:
    """Accumulates observations and produces the merged device list."""

    def __init__(self) -> None:
        self._by_ip: Dict[str, Device] = {}
        self._by_mac: Dict[str, Device] = {}

    # -- lookup ----------------------------------------------------------
    def _find(self, ip: str, mac: Optional[str]) -> Optional[Device]:
        if mac and not is_randomized_mac(mac) and mac in self._by_mac:
            return self._by_mac[mac]
        return self._by_ip.get(ip)

    def _index(self, device: Device) -> None:
        self._by_ip[device.ip] = device
        # Randomised (locally-administered) MACs are not a reliable identity:
        # two different devices can present the same one, so they are never
        # used to merge records across addresses.
        if device.mac and not is_randomized_mac(device.mac):
            self._by_mac[device.mac] = device

    # -- merging ---------------------------------------------------------
    def add(self, observation: Observation) -> Device:
        """Fold one observation into the device set."""
        mac = normalize_mac(observation.mac)
        device = self._find(observation.ip, mac)

        if device is None:
            device = Device(ip=observation.ip)
            self._index(device)

        self._merge_identity(device, observation, mac)
        self._merge_ports(device, observation)
        self._merge_services(device, observation)
        self._merge_evidence(device, observation)

        if observation.source.value not in device.discovery_sources:
            device.discovery_sources.append(observation.source.value)

        # Re-index in case this observation supplied the MAC for the first time.
        self._index(device)
        return device

    def add_all(self, observations: Iterable[Observation]) -> None:
        for observation in observations:
            try:
                self.add(observation)
            except Exception as exc:  # pragma: no cover - defensive
                logger.warning("Failed to correlate observation for %s: %s", observation.ip, exc)

    def _merge_identity(self, device: Device, obs: Observation, mac: Optional[str]) -> None:
        if mac and not device.mac:
            device.mac = mac
            device.mac_is_randomized = is_randomized_mac(mac)

        # Vendor: an explicit vendor string (e.g. from nmap) wins over an OUI
        # lookup, and an OUI lookup wins over nothing. Never overwrite a known
        # vendor with "Unknown" - that bug wiped MACs in the old ARP pass.
        if obs.vendor and not device.vendor:
            device.vendor = obs.vendor
            device.vendor_source = obs.source.value
        if not device.vendor and device.mac:
            resolved = vendor_name(device.mac)
            if resolved:
                device.vendor = resolved
                device.vendor_source = "oui"

        if obs.hostname and not device.hostname:
            device.hostname = obs.hostname
        if obs.model and not device.model:
            device.model = obs.model
        if obs.manufacturer and not device.manufacturer:
            device.manufacturer = obs.manufacturer
        if obs.friendly_name and not device.friendly_name:
            device.friendly_name = obs.friendly_name
        if obs.interface and not device.interface:
            device.interface = obs.interface

        if obs.source.value == "icmp":
            device.responded_to_ping = True

        # Merge protocol payloads (onvif/ssdp/mdns/arp/tcp blocks).
        for key, value in obs.protocol_data.items():
            device.protocol_data[key] = value
            device.protocols[key] = True

    def _merge_ports(self, device: Device, obs: Observation) -> None:
        precedence = {
            PortState.OPEN: 4,
            PortState.CLOSED: 3,
            PortState.UNREACHABLE: 2,
            PortState.FILTERED: 1,
            PortState.ERROR: 0,
        }
        existing: Dict[int, PortState] = {}
        for port in device.open_ports:
            existing[port] = PortState.OPEN
        for port in device.closed_ports:
            existing.setdefault(port, PortState.CLOSED)
        for port in device.filtered_ports:
            existing.setdefault(port, PortState.FILTERED)

        for port in obs.open_ports:
            existing[port] = PortState.OPEN
        for port, state in obs.port_states.items():
            current = existing.get(port)
            if current is None or precedence[state] > precedence[current]:
                existing[port] = state

        device.open_ports = sorted(p for p, s in existing.items() if s is PortState.OPEN)
        device.closed_ports = sorted(p for p, s in existing.items() if s is PortState.CLOSED)
        device.filtered_ports = sorted(p for p, s in existing.items() if s is PortState.FILTERED)

    def _merge_services(self, device: Device, obs: Observation) -> None:
        by_port = {svc.port: svc for svc in device.services}
        for service in obs.services:
            existing = by_port.get(service.port)
            if existing is None:
                device.services.append(service)
                by_port[service.port] = service
                continue
            # Prefer the record that actually learned something.
            for attr in ("product", "version", "banner", "auth_realm", "raw"):
                if getattr(service, attr) and not getattr(existing, attr):
                    setattr(existing, attr, getattr(service, attr))
            if service.requires_auth is not None and existing.requires_auth is None:
                existing.requires_auth = service.requires_auth
            if service.service and existing.service in {"unknown", ""}:
                existing.service = service.service
            for note in service.notes:
                if note not in existing.notes:
                    existing.notes.append(note)

    def _merge_evidence(self, device: Device, obs: Observation) -> None:
        for item in obs.evidence:
            device.add_evidence(item)

    # -- output ----------------------------------------------------------
    def devices(self) -> List[Device]:
        """All correlated devices, de-duplicated and IP-sorted."""
        unique: Dict[int, Device] = {}
        for device in list(self._by_ip.values()) + list(self._by_mac.values()):
            unique[id(device)] = device

        result = list(unique.values())
        for device in result:
            self._finalize_vendor(device)
        result.sort(key=lambda d: tuple(int(part) for part in d.ip.split(".")))
        return result

    @staticmethod
    def _finalize_vendor(device: Device) -> None:
        """Last-chance vendor resolution, and honest handling of unknowns."""
        if not device.vendor and device.mac:
            resolved = vendor_name(device.mac)
            if resolved:
                device.vendor = resolved
                device.vendor_source = "oui"

        if not device.vendor and device.manufacturer:
            device.vendor = device.manufacturer
            device.vendor_source = "protocol"

        if device.mac and is_randomized_mac(device.mac):
            device.mac_is_randomized = True
            if not device.vendor:
                # A randomised MAC carries no vendor information; saying
                # "Unknown" without explanation looks like a scanner failure.
                device.vendor = "Randomized MAC (no vendor)"
                device.vendor_source = "randomized"

        if device.vendor and not device.vendor_source:
            device.vendor_source = "oui" if vendor_category(device.mac) is not VendorCategory.UNKNOWN else "protocol"


def correlate(observations: Iterable[Observation]) -> List[Device]:
    """Convenience wrapper: fold observations into a device list."""
    correlator = DeviceCorrelator()
    correlator.add_all(observations)
    return correlator.devices()
