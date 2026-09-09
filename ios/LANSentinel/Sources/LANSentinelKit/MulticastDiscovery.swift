import Foundation
import Network

/// ONVIF WS-Discovery and SSDP over UDP multicast.
///
/// **Entitlement required.** Sending to a multicast group on iOS 14+ needs
/// `com.apple.developer.networking.multicast`, which Apple grants only by
/// application. Without it `NWConnectionGroup` fails to become ready and both
/// protocols are unavailable - `isAvailable()` reports that honestly instead
/// of returning an empty result that looks like "no cameras found".
///
/// Bonjour (`BonjourDiscovery`) needs no entitlement and remains the primary
/// discovery path on iOS.
public actor MulticastDiscovery {

    public struct ProbeMatch: Sendable {
        public var ip: String
        public var isNVT: Bool = false
        public var types: String = ""
        public var scopes: [String: String] = [:]
        public var serviceURLs: [String] = []
    }

    public struct SSDPResponse: Sendable {
        public var ip: String
        public var headers: [String: String] = [:]
    }

    public enum MulticastError: Error, LocalizedError {
        case entitlementMissing
        case groupUnavailable(String)

        public var errorDescription: String? {
            switch self {
            case .entitlementMissing:
                return "Multicast entitlement (com.apple.developer.networking.multicast) is not present. "
                     + "ONVIF and SSDP discovery are unavailable; Bonjour discovery still works."
            case .groupUnavailable(let detail):
                return "Multicast group unavailable: \(detail)"
            }
        }
    }

    private static let wsDiscoveryGroup = "239.255.255.250"
    private static let wsDiscoveryPort: UInt16 = 3702
    private static let ssdpPort: UInt16 = 1900

    public init() {}

    /// Probe whether multicast is usable before relying on it.
    public func isAvailable() async -> Bool {
        (try? await sendAndCollect(
            port: Self.wsDiscoveryPort,
            payload: Data(Self.probeBody(types: "dn:NetworkVideoTransmitter").utf8),
            duration: 1.0
        )) != nil
    }

    // MARK: - ONVIF WS-Discovery

    public func discoverONVIF(duration: TimeInterval = 4.0) async throws -> [ProbeMatch] {
        let payload = Data(Self.probeBody(types: "dn:NetworkVideoTransmitter").utf8)
        let replies = try await sendAndCollect(
            port: Self.wsDiscoveryPort, payload: payload, duration: duration
        )
        return replies.compactMap { Self.parseProbeMatch(from: $0.value, ip: $0.key) }
    }

    /// Standards-compliant WS-Discovery Probe, identical in shape to the
    /// Python implementation.
    static func probeBody(types: String) -> String {
        """
        <?xml version="1.0" encoding="UTF-8"?>
        <e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope"
                    xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                    xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"
                    xmlns:dn="http://www.onvif.org/ver10/network/wsdl">
          <e:Header>
            <w:MessageID>uuid:\(UUID().uuidString)</w:MessageID>
            <w:To e:mustUnderstand="true">urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>
            <w:Action e:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action>
          </e:Header>
          <e:Body><d:Probe><d:Types>\(types)</d:Types></d:Probe></e:Body>
        </e:Envelope>
        """
    }

    static func parseProbeMatch(from data: Data, ip: String) -> ProbeMatch? {
        guard let xml = String(data: data, encoding: .utf8) else { return nil }
        guard xml.contains("ProbeMatch") else { return nil }

        var match = ProbeMatch(ip: ip)
        match.types = Self.element("Types", in: xml) ?? ""
        // Match on the local name: Types is namespace-prefixed in practice.
        match.isNVT = match.types
            .split(separator: " ")
            .contains { $0.split(separator: ":").last == "NetworkVideoTransmitter" }

        if let scopes = Self.element("Scopes", in: xml) {
            for scope in scopes.split(separator: " ") where scope.hasPrefix("onvif://") {
                let parts = scope.dropFirst("onvif://".count).split(separator: "/")
                if parts.count >= 3 {
                    let category = parts[1].lowercased()
                    let value = parts[2...].joined(separator: "/")
                        .removingPercentEncoding ?? String(parts[2])
                    match.scopes[category] = value
                }
            }
        }
        if let xaddrs = Self.element("XAddrs", in: xml) {
            match.serviceURLs = xaddrs.split(separator: " ").map(String.init)
        }
        return match
    }

    /// Minimal namespace-agnostic element reader - enough for WS-Discovery,
    /// and avoids dragging in a full XML parser for four fields.
    static func element(_ name: String, in xml: String) -> String? {
        guard let openRange = xml.range(of: "<[^>]*\(name)[^>]*>", options: .regularExpression),
              let closeRange = xml.range(
                  of: "</[^>]*\(name)>", options: .regularExpression, range: openRange.upperBound..<xml.endIndex
              )
        else { return nil }
        return String(xml[openRange.upperBound..<closeRange.lowerBound])
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }

    public static func evidence(for match: ProbeMatch) -> [Evidence] {
        var items: [Evidence] = []
        if match.isNVT {
            items.append(
                Evidence(
                    source: .onvif,
                    signal: "onvif.network_video_transmitter",
                    detail: "ONVIF WS-Discovery: device declares itself a NetworkVideoTransmitter",
                    weight: 0.95
                )
            )
        } else {
            items.append(
                Evidence(
                    source: .onvif,
                    signal: "onvif.device",
                    detail: "Responds to ONVIF WS-Discovery (\(match.types))",
                    weight: 0.55
                )
            )
        }
        let scopeText = match.scopes.map { "\($0.key)=\($0.value)" }.joined(separator: " ")
        if let keyword = CameraSignals.vendorKeyword(in: scopeText.lowercased()) {
            items.append(
                Evidence(
                    source: .onvif,
                    signal: "onvif.vendor_scope",
                    detail: "ONVIF scope identifies camera vendor '\(keyword)'",
                    weight: 0.75
                )
            )
        }
        return items
    }

    // MARK: - SSDP

    public func discoverSSDP(duration: TimeInterval = 4.0) async throws -> [SSDPResponse] {
        let search = """
        M-SEARCH * HTTP/1.1\r
        HOST: 239.255.255.250:1900\r
        MAN: "ssdp:discover"\r
        MX: 2\r
        ST: ssdp:all\r
        USER-AGENT: LANSentinel/1.0 UPnP/1.1\r
        \r

        """
        let replies = try await sendAndCollect(
            port: Self.ssdpPort, payload: Data(search.utf8), duration: duration
        )
        return replies.map { ip, data in
            var response = SSDPResponse(ip: ip)
            let text = String(decoding: data, as: UTF8.self)
            for line in text.split(separator: "\r\n").dropFirst() {
                guard let colon = line.firstIndex(of: ":") else { continue }
                let key = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
                let value = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                response.headers[key] = value
            }
            return response
        }
    }

    // MARK: - Transport

    /// Join the group, send once, and collect replies for `duration`.
    ///
    /// Throws `.entitlementMissing` when the group never becomes ready, which
    /// is how a missing multicast entitlement manifests.
    private func sendAndCollect(
        port: UInt16, payload: Data, duration: TimeInterval
    ) async throws -> [String: Data] {
        guard let multicast = try? NWMulticastGroup(
            for: [.hostPort(host: NWEndpoint.Host(Self.wsDiscoveryGroup),
                            port: NWEndpoint.Port(rawValue: port)!)]
        ) else {
            throw MulticastError.groupUnavailable("could not construct group for port \(port)")
        }

        let group = NWConnectionGroup(with: multicast, using: .udp)
        var collected: [String: Data] = [:]
        let box = ResponseBox()

        group.setReceiveHandler(maximumMessageSize: 65535, rejectOversizedMessages: true) { message, content, _ in
            guard let content, case let .hostPort(host, _)? = message.remoteEndpoint else { return }
            box.add(key: "\(host)".components(separatedBy: "%").first ?? "\(host)", data: content)
        }

        return try await withCheckedThrowingContinuation { continuation in
            let guardRail = ResumeGuard()

            group.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    group.send(content: payload) { _ in }
                case .failed(let error):
                    if guardRail.claim() {
                        group.cancel()
                        continuation.resume(throwing: MulticastError.groupUnavailable("\(error)"))
                    }
                default:
                    break
                }
            }

            group.start(queue: .global(qos: .userInitiated))

            DispatchQueue.global().asyncAfter(deadline: .now() + duration) {
                if guardRail.claim() {
                    collected = box.snapshot()
                    group.cancel()
                    continuation.resume(returning: collected)
                }
            }
        }
    }
}

private final class ResponseBox: @unchecked Sendable {
    private let lock = NSLock()
    private var storage: [String: Data] = [:]

    func add(key: String, data: Data) {
        lock.lock(); defer { lock.unlock() }
        storage[key] = data
    }

    func snapshot() -> [String: Data] {
        lock.lock(); defer { lock.unlock() }
        return storage
    }
}

private final class ResumeGuard: @unchecked Sendable {
    private let lock = NSLock()
    private var used = false

    func claim() -> Bool {
        lock.lock(); defer { lock.unlock() }
        if used { return false }
        used = true
        return true
    }
}
