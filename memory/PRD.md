# SpyCam Scanner - PRD

## Problem Statement
A LAN scanner that discovers every device on a local network and identifies
which of them are cameras or surveillance devices, using legitimate passive
network techniques — and explains its reasoning rather than asserting a verdict.

## Architecture
- **Frontend**: React 18 + Tailwind + Shadcn/UI + Framer Motion + Phosphor Icons
- **Backend**: FastAPI (Python), async scanner package
- **Database**: SQLite (`scans` + `devices` tables)
- **Design Theme**: Dark tactical "Control Room" (Chivo / IBM Plex Sans / JetBrains Mono)

## User Personas
- Privacy-conscious users checking an Airbnb or hotel room
- IT administrators auditing devices on a network
- Security learners wanting an explainable scanner

## Core Principles
1. **Discovery is never gated on camera-ness.** The scanner answers "what is on
   my LAN?" and "which of those is a camera?" independently. A device with 0%
   camera confidence still appears in the results.
2. **Camera confidence and security risk are separate scores.** An insecure
   router is high risk and not a camera.
3. **Nothing is faked.** Every result traces to a real protocol observation. If
   a capability is unavailable on the host, it is reported as unavailable.
4. **Passive only.** No credential testing, exploitation, or auth bypass.

## Detection Signals
| Signal | Weight | Source |
|---|---|---|
| ONVIF `NetworkVideoTransmitter` | 0.95 | WS-Discovery UDP 3702 |
| `/onvif/device_service` present | 0.80 | HTTP probe |
| ONVIF vendor scope | 0.75 | WS-Discovery |
| HTTP/RTSP vendor fingerprint | 0.70–0.75 | Banner, title, Digest realm |
| mDNS `_rtsp._tcp` / SSDP camera type | 0.60–0.80 | Multicast discovery |
| RTSP service confirmed | 0.60 | OPTIONS |
| Camera-vendor MAC OUI | 0.60 | ARP + OUI table |
| Camera-associated port open | 0.15–0.25 | TCP |

Combined with noisy-OR, damped by positive non-camera identification
(printer/router/NAS/gateway).

## Implemented
- Unified discovery pipeline: ARP, ICMP, TCP, ONVIF, SSDP, mDNS, optional nmap
- Device correlation across all sources (MAC-primary, IP fallback)
- Separate camera confidence and security risk scoring
- Device type classification: IP Camera, DVR/NVR, Router, Access Point,
  Computer, Phone, Printer, NAS, IoT Device, Unknown
- Persistent device history (`first_seen`, `last_seen`, sighting count)
- Scan lifecycle with cancellation; phase-based real progress
- Local subnet/interface auto-detection; private-range-only validation
- Bounded concurrency, retries, real port-state classification
- Evidence-driven UI with the two scores visually separated
- 115 tests, no network access required

## Backlog
- [ ] CSV export alongside JSON
- [ ] "New device appeared" alerting off the devices table
- [ ] Continuous monitoring / scheduled scans
- [ ] Larger OUI dataset (currently a curated table)
- [ ] IPv6 discovery
