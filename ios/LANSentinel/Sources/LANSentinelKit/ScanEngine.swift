import Foundation

/// Orchestrates an iOS LAN scan.
///
/// Same pipeline shape as the Python engine:
///
///     DISCOVER -> CORRELATE -> FINGERPRINT -> CLASSIFY -> CONFIDENCE -> RISK
///
/// Discovery is never gated on camera-ness: every host that answers anything
/// is reported, cameras or not.
public actor ScanEngine {

    public struct Progress: Sendable {
        public let phase: String
        public let percent: Int
        public let message: String
    }

    public enum ScanError: Error, LocalizedError {
        case noInterface
        case notPrivateNetwork(String)
        case permissionDenied

        public var errorDescription: String? {
            switch self {
            case .noInterface:
                return "No Wi-Fi network found. Connect to Wi-Fi and try again."
            case .notPrivateNetwork(let cidr):
                return "\(cidr) is not a private network. Only local networks can be scanned."
            case .permissionDenied:
                return "Local Network permission is required. Enable it in Settings > Privacy & Security > Local Network."
            }
        }
    }

    private let portScanner = PortScanner()
    private let bonjour = BonjourDiscovery()
    private let multicast = MulticastDiscovery()
    private let httpFingerprinter = HTTPFingerprinter()

    public init() {}

    public func scan(
        progress: @Sendable @escaping (Progress) -> Void
    ) async throws -> ScanResult {

        // --- Interface selection -------------------------------------------
        guard let iface = NetworkInterface.preferredForScanning() else {
            throw ScanError.noInterface
        }
        guard let cidr = iface.cidr, NetworkInterface.isPrivate(iface.address) else {
            throw ScanError.notPrivateNetwork(iface.cidr ?? iface.address)
        }

        let startedAt = ISO8601DateFormatter().string(from: Date())
        var result = ScanResult(subnet: cidr, interfaceName: iface.name, startedAt: startedAt)
        var logs: [String] = ["Scanning \(cidr) on \(iface.name)"]

        // --- Capabilities ---------------------------------------------------
        let multicastAvailable = await multicast.isAvailable()
        result.capabilities = [
            Capability(name: "tcp", available: true, detail: "TCP connect scanning via NWConnection"),
            Capability(name: "mdns", available: true, detail: "Bonjour discovery via NWBrowser"),
            Capability(
                name: "onvif", available: multicastAvailable,
                detail: multicastAvailable
                    ? "ONVIF WS-Discovery via multicast"
                    : "Requires the com.apple.developer.networking.multicast entitlement"
            ),
            Capability(
                name: "ssdp", available: multicastAvailable,
                detail: multicastAvailable
                    ? "SSDP via multicast"
                    : "Requires the com.apple.developer.networking.multicast entitlement"
            ),
            // iOS gives apps no access to the ARP table or raw sockets.
            Capability(name: "arp", available: false, detail: "iOS does not expose the ARP table to apps"),
            Capability(name: "icmp", available: false, detail: "iOS does not permit raw ICMP sockets"),
        ]
        progress(Progress(phase: "capabilities", percent: 3, message: "Checked scanner capabilities"))

        // --- Discovery ------------------------------------------------------
        let addresses = iface.hostAddresses
        progress(Progress(phase: "discovery", percent: 5,
                          message: "Scanning \(addresses.count) addresses"))

        let live = await portScanner.discoverHosts(addresses: addresses) { done, total in
            let pct = 5 + Int(Double(done) / Double(max(total, 1)) * 35)
            progress(Progress(phase: "discovery", percent: pct,
                              message: "Probed \(done)/\(total) addresses"))
        }
        logs.append("Discovery complete: \(live.count) devices responding")

        var devices: [String: Device] = [:]
        for (ip, states) in live {
            var device = Device(ip: ip)
            device.openPorts = states.filter { $0.value == .open }.map(\.key).sorted()
            device.closedPorts = states.filter { $0.value == .closed }.map(\.key).sorted()
            device.discoverySources = ["tcp"]
            device.protocols["tcp"] = true
            devices[ip] = device
        }

        // --- Protocol discovery ---------------------------------------------
        progress(Progress(phase: "protocol_discovery", percent: 42,
                          message: "Querying Bonjour / ONVIF / SSDP"))

        let bonjourResults = await bonjour.discover(duration: 6.0)
        logs.append("Bonjour: \(bonjourResults.count) service instance(s)")

        if multicastAvailable {
            if let matches = try? await multicast.discoverONVIF() {
                logs.append("ONVIF WS-Discovery: \(matches.count) device(s) responded")
                for match in matches {
                    var device = devices[match.ip] ?? Device(ip: match.ip)
                    for item in MulticastDiscovery.evidence(for: match) { device.addEvidence(item) }
                    device.model = match.scopes["hardware"] ?? device.model
                    device.friendlyName = match.scopes["name"] ?? device.friendlyName
                    device.protocols["onvif"] = true
                    if !device.discoverySources.contains("onvif") {
                        device.discoverySources.append("onvif")
                    }
                    devices[match.ip] = device
                }
            }
            if let responses = try? await multicast.discoverSSDP() {
                logs.append("SSDP: \(responses.count) device(s) responded")
                for response in responses {
                    var device = devices[response.ip] ?? Device(ip: response.ip)
                    device.protocols["ssdp"] = true
                    if !device.discoverySources.contains("ssdp") {
                        device.discoverySources.append("ssdp")
                    }
                    let server = response.headers["server"] ?? ""
                    let st = response.headers["st"] ?? ""
                    let haystack = (server + " " + st).lowercased()
                    for (marker, hint) in [
                        ("internetgatewaydevice", "router"), ("printer", "printer"),
                        ("mediaserver", "nas"), ("mediarenderer", "iot"),
                    ] where haystack.contains(marker) {
                        device.addEvidence(Evidence(
                            source: .ssdp,
                            signal: "ssdp.device_type.\(hint)",
                            detail: "SSDP identifies this as a \(hint) via UPnP device type",
                            weight: 0.0))
                        break
                    }
                    devices[response.ip] = device
                }
            }
        } else {
            logs.append("ONVIF/SSDP skipped: multicast entitlement not present")
        }

        // --- Service sweep + fingerprinting ---------------------------------
        progress(Progress(phase: "fingerprinting", percent: 60,
                          message: "Fingerprinting \(devices.count) devices"))

        var processed = 0
        for (ip, var device) in devices {
            let states = await portScanner.scan(host: ip, ports: PortScanner.scanPorts)
            device.openPorts = states.filter { $0.value == .open }.map(\.key).sorted()
            device.filteredPorts = states.filter { $0.value == .filtered }.map(\.key).sorted()

            for port in device.openPorts where CameraSignals.httpPorts.contains(port) {
                if let (service, evidence) = await httpFingerprinter.fingerprint(host: ip, port: port) {
                    device.services.append(service)
                    for item in evidence { device.addEvidence(item) }
                    device.protocols["http"] = true
                }
            }
            for port in device.openPorts where port == 554 || port == 8554 {
                var service = ServiceInfo(port: port, service: "RTSP")
                service.notes.append("RTSP port open")
                device.services.append(service)
                device.protocols["rtsp"] = true
                device.rtspOpen = true
            }

            for item in CameraSignals.portEvidence(openPorts: device.openPorts) {
                device.addEvidence(item)
            }

            devices[ip] = device
            processed += 1
            let pct = 60 + Int(Double(processed) / Double(max(devices.count, 1)) * 30)
            progress(Progress(phase: "fingerprinting", percent: pct,
                              message: "Fingerprinted \(processed)/\(devices.count)"))
        }

        // Fold Bonjour results in by hostname match where we can.
        for (name, entry) in bonjourResults {
            let items = BonjourDiscovery.evidence(for: entry)
            guard !items.isEmpty else { continue }
            for (ip, var device) in devices
            where device.hostname?.localizedCaseInsensitiveContains(name) == true {
                for item in items { device.addEvidence(item) }
                device.protocols["mdns"] = true
                devices[ip] = device
            }
        }

        // --- Classification ---------------------------------------------------
        progress(Progress(phase: "classification", percent: 92, message: "Identifying cameras"))
        let gateway = NetworkInterface.uint32ToIPv4(
            (NetworkInterface.ipv4ToUInt32(
                NetworkInterface.networkAddress(address: iface.address, netmask: iface.netmask) ?? "0.0.0.0"
            ) ?? 0) + 1
        )

        var finalDevices: [Device] = []
        for (_, var device) in devices {
            let (score, verdict) = CameraSignals.confidence(for: device)
            device.cameraConfidence = score
            device.cameraVerdict = verdict
            device.deviceType = CameraSignals.deviceType(for: device, gateway: gateway)

            let (riskScore, riskLevel, findings) = CameraSignals.risk(for: device)
            device.riskScore = riskScore
            device.riskLevel = riskLevel
            device.riskFindings = findings
            device.riskFactors = findings.map(\.detail)
            device.webPortsOpen = device.openPorts.contains { CameraSignals.httpPorts.contains($0) }

            finalDevices.append(device)
        }
        finalDevices.sort {
            (NetworkInterface.ipv4ToUInt32($0.ip) ?? 0) < (NetworkInterface.ipv4ToUInt32($1.ip) ?? 0)
        }

        result.devices = finalDevices
        result.totalDevices = finalDevices.count
        result.camerasFound = finalDevices.filter { $0.cameraConfidence >= 60 }.count
        result.highRiskCount = finalDevices.filter { $0.riskScore >= 45 }.count
        result.completedAt = ISO8601DateFormatter().string(from: Date())
        logs.append("Scan complete: \(result.totalDevices) devices, \(result.camerasFound) likely camera(s)")
        result.logs = logs

        progress(Progress(phase: "done", percent: 100, message: "Scan complete"))
        return result
    }
}
