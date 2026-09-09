# LAN Sentinel — iOS Scanner

Native companion scanner for iPhone/iPad. The phone is on the user's Wi-Fi, so
it is the only component that can actually see their LAN from a mobile device.
Safari cannot do this and never will — a web page has no way to enumerate a
local network.

```
iOS app  ──scans──▶  User's LAN
   │
   └──POST /api/scans/import──▶  Cloud backend  ──▶  Web dashboard
```

> **Status: not compiled or run.** This project was authored on Windows, where
> no Swift/iOS toolchain exists. The sources are complete and structured for a
> real build, but they have never been through `swiftc`. Expect to fix compile
> diagnostics on first build. See *What is blocked* below.

## Capability matrix

What iOS actually permits, versus the desktop agent.

### Fully supported (Local Network permission only)

| Capability | API | Notes |
|---|---|---|
| **Bonjour / mDNS** | `NWBrowser` | The strongest iOS signal. `_rtsp._tcp` and `_onvif._tcp` indicate cameras; `_ipp._tcp`, `_smb._tcp` rule them out. Service types **must** be listed in `NSBonjourServices`. |
| **TCP connect scanning** | `NWConnection` | Full port sweep. Distinguishes open / closed (ECONNREFUSED) / filtered. |
| **HTTP/HTTPS fingerprinting** | `URLSession` | Server header, title, `WWW-Authenticate` realm, `/onvif/device_service` probe. |
| **Interface + subnet detection** | `getifaddrs(3)` | Real enumeration — see the `en0` note below. |
| **Camera confidence & risk scoring** | pure Swift | Ports the Python noisy-OR logic exactly. |

### Requires an additional Apple entitlement

| Capability | Entitlement | Consequence if missing |
|---|---|---|
| **ONVIF WS-Discovery** (UDP 3702) | `com.apple.developer.networking.multicast` | `MulticastDiscovery.isAvailable()` returns `false`; reported as unavailable in the UI. |
| **SSDP / UPnP** (UDP 1900) | same | same |

Apple grants this entitlement **by application only**:
<https://developer.apple.com/contact/request/networking-multicast>
It must then be enabled on the App ID and present in the provisioning profile.
The app builds and runs without it — it just loses those two protocols.

### Unavailable on iOS at any privilege level

| Capability | Why |
|---|---|
| **ARP table / peer MAC addresses** | The sandbox does not expose the neighbour table. `sysctl(NET_RT_FLAGS)` is blocked for App Store apps. **Consequence: MAC-based vendor identification (OUI) does not work on iOS.** Every device reports `mac: "Unknown"`. |
| **ICMP ping** | Raw sockets are unavailable. `SOCK_DGRAM`/`IPPROTO_ICMP` is unreliable and not App Store safe. |
| **nmap enrichment** | No subprocess execution. |
| **Promiscuous / packet capture** | No `libpcap` access. |
| **Background scanning** | Local network access is foreground-only. |

The practical effect: iOS finds **fewer devices** than the desktop agent,
because a device that answers only ARP — with no open ports and no Bonjour
advertisement — is invisible to the phone. Device *identification* is also
weaker without MAC vendors. This is a platform limit, not a bug, and
`ScanEngine` reports each unavailable capability in the scan result rather
than quietly returning less.

## The `en0` question

`en0` is **not** assumed to be Wi-Fi. `NetworkInterface.preferredForScanning()`
enumerates every interface with `getifaddrs`, filters to those that are up,
running, non-loopback and hold an IPv4 address, then:

1. excludes cellular (`pdp_ip*`, `rmnet*`) — there is no LAN to scan there, and
   probing a carrier network would be scanning someone else's infrastructure;
2. requires an RFC1918 / link-local / CGNAT address;
3. prefers an `en*` interface, but falls back to any qualifying interface.

This handles iPad-with-Ethernet-adapter (`en0` wired, Wi-Fi elsewhere),
personal hotspot (`bridge100`), and active VPNs (`utun*`).

## Building

Requires macOS with Xcode 15+.

```bash
brew install xcodegen
cd ios/LANSentinel
xcodegen generate          # produces LANSentinel.xcodeproj
open LANSentinel.xcodeproj
```

Then in Xcode:

1. Select the `LANSentinel` target → **Signing & Capabilities** → choose your Team.
2. Set `PRODUCT_BUNDLE_IDENTIFIER` to something you own.
3. If you have the multicast entitlement, add the **Multicast Networking**
   capability. If not, delete `App/LANSentinel.entitlements` from the target's
   *Code Signing Entitlements* setting — an unapproved entitlement will fail
   to sign.
4. Set `backendURL` in `App/ContentView.swift` to your deployed backend.
5. Build to a **real device**. The simulator shares the Mac's network stack and
   does not reproduce Local Network permission behaviour.

The scanner core alone can be built without Xcode:

```bash
cd ios/LANSentinel && swift build      # macOS only
```

## Testing on a real iPhone

1. Build and run to a device on the same Wi-Fi as the devices you want to find.
2. Tap **Scan My Network**. iOS shows the Local Network permission alert on the
   first outbound LAN connection — there is no API to request it earlier.
3. Accept. If declined, go to *Settings → Privacy & Security → Local Network*
   and enable LAN Sentinel; a declined prompt is not shown again.
4. Devices appear with camera confidence and security risk shown separately.
5. Tap **Sync** to POST the result to `/api/scans/import`; it then appears in
   the web dashboard's history tagged `source: "ios"`.

## What is blocked without Apple credentials

Honest list of what cannot be completed in this repository/environment:

| Blocked | Requires |
|---|---|
| Compiling and running the app | macOS + Xcode. This machine is Windows. |
| Installing on a physical iPhone | Apple Developer account ($99/yr) + provisioning profile. |
| ONVIF and SSDP on iOS | Apple approving the multicast entitlement request. |
| TestFlight / App Store distribution | Paid account, App Store Connect record, review. |
| Verifying the Local Network prompt copy | A real device — the simulator does not enforce it. |

Everything that does not depend on Apple signing is implemented in source:
interface selection, TCP scanning, Bonjour discovery, HTTP fingerprinting,
ONVIF/SSDP transport and parsing, the confidence/risk model, and the upload
integration.

## File map

```
ios/LANSentinel/
  Package.swift                  Swift package for the scanner core
  project.yml                    XcodeGen spec -> LANSentinel.xcodeproj
  App/
    LANSentinelApp.swift         App entry point
    ContentView.swift            SwiftUI UI + view model
    Info.plist                   NSLocalNetworkUsageDescription, NSBonjourServices
    LANSentinel.entitlements     Multicast entitlement (needs Apple approval)
  Sources/LANSentinelKit/
    NetworkInterface.swift       getifaddrs enumeration, subnet maths, private-range guard
    PortScanner.swift            NWConnection TCP scanning, bounded concurrency
    BonjourDiscovery.swift       NWBrowser mDNS discovery
    MulticastDiscovery.swift     ONVIF WS-Discovery + SSDP (entitlement-gated)
    HTTPFingerprinter.swift      URLSession fingerprinting, ONVIF endpoint check
    CameraSignals.swift          Noisy-OR confidence, device type, risk
    ScanEngine.swift             Pipeline orchestration
    Models.swift                 Codable models matching the backend JSON
    ResultUploader.swift         POST /api/scans/import
```
