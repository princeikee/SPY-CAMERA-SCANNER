# SpyCam Scanner

A LAN device scanner that discovers everything on your network, then works out
which of those devices are cameras — and shows you *why* it thinks so.

React dashboard (`frontend/`) over a FastAPI scanner (`backend/`), with SQLite
for scan and device history.

![pipeline](https://img.shields.io/badge/pipeline-discover%20%E2%86%92%20correlate%20%E2%86%92%20fingerprint%20%E2%86%92%20classify-blue)

## What it actually does

The scanner answers two **independent** questions:

1. **What is reachable on my LAN?** — ARP, ICMP, TCP and UDP service discovery.
2. **Which of those is a camera?** — ONVIF, RTSP, HTTP fingerprinting, MAC OUI.

The second never gates the first. A laptop with 0% camera confidence still
appears in the results, as does a device that answers nothing but ARP.

```
DISCOVER ─► CORRELATE ─► FINGERPRINT ─► CLASSIFY TYPE
                                    ─► CAMERA CONFIDENCE
                                    ─► SECURITY RISK
```

### Two independent scores

The most important design decision. Older versions mixed "is this a camera?"
with "is this device insecure?", which meant an insecure router or printer got
labelled a camera. They are now separate:

| | Camera confidence | Security risk |
|---|---|---|
| Question | Is this a camera? | How exposed is this device? |
| Inputs | ONVIF, RTSP, HTTP fingerprint, OUI, mDNS/SSDP | Telnet, FTP, unauthenticated UI/RTSP, legacy firmware |
| Combination | noisy-OR (never reaches 100%) | additive, capped at 100 |

A router with telnet open scores **HIGH risk** and **~0% camera confidence**.

### Camera confidence is explainable

Every point of confidence traces to a named signal, shown in the UI:

```
IP Camera · 192.168.1.64
Camera Confidence  96%     Security Risk  MEDIUM

Detection Evidence
  ✓ ONVIF   ONVIF WS-Discovery: device declares itself a NetworkVideoTransmitter
  ✓ RTSP    RTSP service confirmed on port 554 (OPTIONS -> 401)
  ✓ HTTP    HTTP fingerprint identifies camera vendor 'hikvision' on port 80
  ✓ MAC     MAC address registered to camera manufacturer Hikvision
```

Signals combine with noisy-OR (`1 - Π(1 - wᵢ)`), so independent weak hints
accumulate without ever fabricating certainty, and one definitive signal
dominates. An open port on its own is worth ~15–25%, never a verdict.

## Detection capabilities

| Protocol | Port | What it gives us |
|---|---|---|
| **ONVIF WS-Discovery** | UDP 3702 | `NetworkVideoTransmitter` declaration, manufacturer, model, scopes, service URLs |
| **RTSP** | 554, 8554 | `OPTIONS` status, supported methods, `Server`, Digest **realm** (often names the vendor) |
| **HTTP/HTTPS** | 80, 81, 443, 8000, 8080, 8081, 8090, 8443, 8888 | Status, `Server`, title, one same-host redirect, `WWW-Authenticate` realm, `/onvif/device_service` |
| **SSDP / UPnP** | UDP 1900 | Device type, manufacturer, model, friendly name — mostly used to rule devices *out* |
| **mDNS** | UDP 5353 | `_rtsp._tcp`, `_onvif._tcp` (camera) and `_ipp._tcp`, `_smb._tcp` (not camera) |
| **ARP** | — | MAC address, vendor OUI, finds silent devices |
| **ICMP** | — | Liveness only; a failed ping never removes a device |
| **nmap** | optional | Service/version enrichment, if installed |

**nmap is optional.** It adds version detail when present, but it is one more
input to the same correlator — installing or removing it never changes which
devices are found or how they are classified.

### What it cannot detect

Being explicit, because a security tool that overstates itself is worse than
useless:

- **Cameras not on your network.** Anything on its own hotspot, a cellular
  camera, or a purely analogue/SD-card device is invisible to a LAN scan.
- **Devices that answer nothing.** No ARP entry, no ping, no open port, no
  multicast — nothing to observe.
- **Cameras behind a router.** Scanning is limited to your own subnet.
- **Whether a camera is *recording*.** The scanner identifies devices and
  exposure; it does not access streams.
- **Default credentials.** Never tested — that would mean authenticating
  against someone's device. Legacy firmware is flagged for manual review only.

Confidence is evidence-weighted, not a guarantee. Verify anything that matters
physically.

## Running it

### Backend

```bash
cd backend
pip install -r requirements.txt
uvicorn server:app --reload --host 0.0.0.0 --port 8000
```

### Frontend

```bash
cd frontend
npm install
npm run dev
```

Copy `frontend/.env.example` to `frontend/.env` if the API is not on
`http://localhost:8000`.

### Tests

```bash
pip install -r backend/requirements-dev.txt
pytest                 # 115 tests, no network access required
```

## Requirements and platform notes

- **Python 3.10+**, Node 18+.
- The backend must run on a machine **on the network you want to scan**.
- `psutil` is used for interface enumeration; without it the scanner falls
  back to detecting only the primary interface and assumes a /24.
- **Windows / macOS / Linux** all supported. ARP reading uses `arp -a` on
  Windows and `ip neigh`/`arp -an` elsewhere.
- **No admin rights needed.** Everything is TCP connect and UDP multicast, so
  there are no raw sockets.
- Unavailable capabilities are detected at scan start and reported in the UI
  rather than silently skipped.

## Safety and scope

- **Private ranges only.** Targets are validated against 10/8, 172.16/12,
  192.168/16, 169.254/16, 100.64/10 and 127/8. Public subnets are rejected so
  this cannot be used as an internet port-scanning proxy. `ALLOW_PUBLIC_SUBNETS=true`
  exists for authorised testing and is off by default.
- **Bounded resources.** A global socket ceiling (`MAX_SOCKETS`, default 192),
  per-host concurrency, and a cap on concurrent scans.
- **Passive only.** No credential testing, no authentication bypass, no
  exploitation, no stealth scanning.

Only scan networks you own or are authorised to assess.

## Configuration

All settings live in `backend/config.py` and can be overridden by environment
variables — see `backend/.env.example` for the full annotated list. The most
useful ones:

| Variable | Default | Purpose |
|---|---|---|
| `DATABASE_PATH` | `./spy_scanner.db` | SQLite location |
| `CORS_ORIGINS` | `http://localhost:3000` | Frontend origin(s) |
| `TCP_CONNECT_TIMEOUT` | `1.0` | Per-port connect timeout |
| `TCP_RETRIES` | `1` | Retries before calling a port filtered |
| `MAX_SOCKETS` | `192` | Global in-flight socket ceiling |
| `MAX_HOSTS_PER_SCAN` | `1024` | Refuse oversized subnets |
| `ALLOW_PUBLIC_SUBNETS` | `false` | Safety switch |
| `ENABLE_UDP_DISCOVERY` | `true` | ONVIF/SSDP/mDNS on or off |
| `SCAN_PORTS` | see config | Configurable port list |

## API

| Method | Route | Purpose |
|---|---|---|
| `GET` | `/api/` | Health / version |
| `GET` | `/api/network` | Detected interfaces, subnet, gateway |
| `POST` | `/api/scans/start` | Start a scan (`subnet` and `interface` accept `"auto"`) |
| `GET` | `/api/scans` | Live + historical scans |
| `GET` | `/api/scans/{id}` | One scan with devices |
| `POST` | `/api/scans/{id}/cancel` | Cancel a running scan |
| `DELETE` | `/api/scans/{id}` | Delete a stored scan |
| `GET` | `/api/scans/{id}/export` | Full JSON export |
| `GET` | `/api/devices` | Every device ever seen, with history |
| `GET` | `/api/stats` | Aggregate counts |

Scan lifecycle: `queued → running → completed | failed | cancelled`. Every
terminal state is persisted and dropped from memory.

## Project layout

```
backend/
  server.py              FastAPI routes and scan lifecycle
  config.py              All tunables in one place
  db.py                  SQLite access, scans + device history
  scanner/
    engine.py            The single scan pipeline
    correlation.py       Merges every source into one device per host
    probe.py             Bounded TCP probing, real port states
    net.py               Interface detection, subnet validation
    capabilities.py      What this host can actually do
    discovery/           arp, icmp, tcp, onvif, ssdp, mdns, nmap
    fingerprinting/      http, rtsp, oui
    classification/      camera, device, risk
frontend/src/
  pages/Dashboard.jsx    Scan control and results
  components/            DeviceTable, DeviceSheet (evidence view)
  lib/detection.js       Shared presentation of the two scores
tests/                   115 tests, no network required
```

## Deploying

A cloud-hosted backend runs in the provider's network, **not yours** — so it
cannot scan your LAN. Hosting is only useful for the dashboard and history.

For real scanning, run the backend on a machine inside the network you want to
scan (a laptop, or a Raspberry Pi left on the LAN) and point the frontend at
it via `REACT_APP_BACKEND_URL`.

`render.yaml` is included for hosting the UI and API, but the scan endpoints
will only ever see the Render network. Set `CORS_ORIGINS` to your frontend URL
after the first deploy.
