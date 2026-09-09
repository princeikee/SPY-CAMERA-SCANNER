import Foundation

/// Wire-compatible with the Python scanner's `Device.to_dict()` so results
/// from iOS can be POSTed straight to `/api/scans/import` and rendered by the
/// same web components.

public enum DiscoverySource: String, Codable, Sendable {
    case arp, icmp, tcp, udp, nmap, ssdp, mdns, onvif, rtsp, http, oui, hostname
}

public enum DeviceType: String, Codable, Sendable {
    case ipCamera = "IP Camera"
    case dvrNvr = "DVR/NVR"
    case router = "Router"
    case accessPoint = "Access Point"
    case computer = "Computer"
    case phone = "Phone"
    case printer = "Printer"
    case nas = "NAS"
    case iot = "IoT Device"
    case unknown = "Unknown"
}

public enum RiskLevel: String, Codable, Sendable {
    case critical, high, medium, low, none
}

/// One observation supporting a conclusion. `weight` is the probability that
/// this signal alone implies a camera; combined with noisy-OR, exactly as the
/// Python implementation does.
public struct Evidence: Codable, Hashable, Sendable {
    public let source: DiscoverySource
    public let signal: String
    public let detail: String
    public let weight: Double

    public init(source: DiscoverySource, signal: String, detail: String, weight: Double) {
        self.source = source
        self.signal = signal
        self.detail = detail
        self.weight = weight
    }
}

public struct RiskFinding: Codable, Hashable, Sendable {
    public let code: String
    public let detail: String
    public let score: Int
    public let severity: RiskLevel
    public let port: Int?

    public init(code: String, detail: String, score: Int, severity: RiskLevel, port: Int? = nil) {
        self.code = code
        self.detail = detail
        self.score = score
        self.severity = severity
        self.port = port
    }
}

public struct ServiceInfo: Codable, Hashable, Sendable {
    public let port: Int
    public var proto: String = "tcp"
    public var service: String
    public var state: String = "open"
    public var product: String?
    public var version: String?
    public var banner: String?
    public var authRealm: String?
    public var requiresAuth: Bool?
    public var notes: [String] = []

    enum CodingKeys: String, CodingKey {
        case port, service, state, product, version, banner, notes
        case proto = "protocol"
        case authRealm = "auth_realm"
        case requiresAuth = "requires_auth"
    }

    public init(port: Int, service: String) {
        self.port = port
        self.service = service
    }
}

public struct Device: Codable, Identifiable, Sendable {
    public var id: String = UUID().uuidString
    public var ip: String
    // iOS cannot read the ARP table, so peer MAC addresses are never known.
    public var mac: String = "Unknown"
    public var macIsRandomized: Bool = false
    public var hostname: String?
    public var vendor: String = "Unknown"
    public var vendorSource: String?
    public var model: String?
    public var manufacturer: String?
    public var friendlyName: String?

    public var deviceType: DeviceType = .unknown
    public var cameraConfidence: Int = 0
    public var cameraVerdict: String = "not a camera"
    public var riskScore: Int = 0
    public var riskLevel: RiskLevel = .none

    public var openPorts: [Int] = []
    public var filteredPorts: [Int] = []
    public var closedPorts: [Int] = []
    public var services: [ServiceInfo] = []
    public var evidence: [Evidence] = []
    public var riskFindings: [RiskFinding] = []
    public var protocols: [String: Bool] = [:]
    public var discoverySources: [String] = []
    public var respondedToPing: Bool = false

    public var firstSeen: String = ISO8601DateFormatter().string(from: Date())
    public var lastSeen: String = ISO8601DateFormatter().string(from: Date())
    public var sightingCount: Int = 1

    // Backwards-compatible mirrors used by the existing web UI.
    public var riskFactors: [String] = []
    public var rtspOpen: Bool = false
    public var webPortsOpen: Bool = false
    public var scanEngine: String = "ios"

    enum CodingKeys: String, CodingKey {
        case id, ip, mac, hostname, vendor, model, manufacturer, services, evidence, protocols
        case macIsRandomized = "mac_is_randomized"
        case vendorSource = "vendor_source"
        case friendlyName = "friendly_name"
        case deviceType = "device_type"
        case cameraConfidence = "camera_confidence"
        case cameraVerdict = "camera_verdict"
        case riskScore = "risk_score"
        case riskLevel = "risk_level"
        case openPorts = "open_ports"
        case filteredPorts = "filtered_ports"
        case closedPorts = "closed_ports"
        case riskFindings = "risk_findings"
        case discoverySources = "discovery_sources"
        case respondedToPing = "responded_to_ping"
        case firstSeen = "first_seen"
        case lastSeen = "last_seen"
        case sightingCount = "sighting_count"
        case riskFactors = "risk_factors"
        case rtspOpen = "rtsp_open"
        case webPortsOpen = "web_ports_open"
        case scanEngine = "scan_engine"
    }

    public init(ip: String) {
        self.ip = ip
    }

    /// Keep only the strongest instance of each signal.
    public mutating func addEvidence(_ item: Evidence) {
        if let index = evidence.firstIndex(where: { $0.signal == item.signal }) {
            if item.weight > evidence[index].weight { evidence[index] = item }
        } else {
            evidence.append(item)
        }
    }
}

public struct Capability: Codable, Sendable {
    public let name: String
    public let available: Bool
    public let detail: String

    public init(name: String, available: Bool, detail: String) {
        self.name = name
        self.available = available
        self.detail = detail
    }
}

/// A completed scan, shaped for `POST /api/scans/import`.
public struct ScanResult: Codable, Sendable {
    public var id: String = UUID().uuidString
    public var subnet: String
    public var interfaceName: String
    public var startedAt: String
    public var completedAt: String?
    public var status: String = "completed"
    public var phase: String = "done"
    public var progress: Int = 100
    public var totalDevices: Int = 0
    public var camerasFound: Int = 0
    public var highRiskCount: Int = 0
    public var devices: [Device] = []
    public var scanEngine: String = "ios"
    public var source: String = "ios"
    public var capabilities: [Capability] = []
    public var logs: [String] = []
    public var error: String?

    enum CodingKeys: String, CodingKey {
        case id, subnet, status, phase, progress, devices, capabilities, logs, error, source
        case interfaceName = "interface"
        case startedAt = "started_at"
        case completedAt = "completed_at"
        case totalDevices = "total_devices"
        case camerasFound = "cameras_found"
        case highRiskCount = "high_risk_count"
        case scanEngine = "scan_engine"
    }

    public init(subnet: String, interfaceName: String, startedAt: String) {
        self.subnet = subnet
        self.interfaceName = interfaceName
        self.startedAt = startedAt
    }
}
