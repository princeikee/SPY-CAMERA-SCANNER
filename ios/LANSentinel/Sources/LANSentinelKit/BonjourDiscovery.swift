import Foundation
import Network

/// Bonjour / mDNS discovery via `NWBrowser`.
///
/// This is the highest-value discovery mechanism on iOS: it needs no special
/// entitlement, only the Local Network permission, and it both finds devices
/// and identifies them. `_rtsp._tcp` and `_onvif._tcp` are camera signals;
/// `_ipp._tcp` and `_smb._tcp` positively rule a device out.
///
/// Every service type queried must also be declared in `NSBonjourServices`
/// in Info.plist or iOS silently returns nothing.
public actor BonjourDiscovery {

    public struct Result: Sendable {
        public var hostname: String?
        public var serviceTypes: Set<String> = []
        public var instanceNames: Set<String> = []
        public var txt: [String: String] = [:]
        public var port: Int?
    }

    /// Service types worth asking about, paired with what they imply.
    /// Keep in sync with `NSBonjourServices` in Info.plist.
    public static let serviceTypes: [(type: String, hint: String?)] = [
        ("_rtsp._tcp", "camera"),
        ("_onvif._tcp", "camera"),
        ("_axis-video._tcp", "camera"),
        ("_http._tcp", nil),
        ("_https._tcp", nil),
        ("_ipp._tcp", "printer"),
        ("_printer._tcp", "printer"),
        ("_pdl-datastream._tcp", "printer"),
        ("_smb._tcp", "computer"),
        ("_afpovertcp._tcp", "nas"),
        ("_airplay._tcp", "iot"),
        ("_raop._tcp", "iot"),
        ("_googlecast._tcp", "iot"),
        ("_hap._tcp", "iot"),
        ("_companion-link._tcp", "phone"),
    ]

    private static let cameraServices: Set<String> = [
        "_rtsp._tcp", "_onvif._tcp", "_axis-video._tcp", "_rtsps._tcp",
    ]

    private var browsers: [NWBrowser] = []
    private var byHost: [String: Result] = [:]

    public init() {}

    /// Browse every service type for `duration` seconds.
    ///
    /// Results are keyed by resolved hostname; `ScanEngine` maps them onto IPs
    /// once the TCP sweep has run.
    public func discover(duration: TimeInterval = 6.0) async -> [String: Result] {
        await withCheckedContinuation { continuation in
            for (type, _) in Self.serviceTypes {
                let parameters = NWParameters()
                parameters.includePeerToPeer = false
                let descriptor = NWBrowser.Descriptor.bonjourWithTXTRecord(type: type, domain: "local.")
                let browser = NWBrowser(for: descriptor, using: parameters)

                browser.browseResultsChangedHandler = { [weak self] results, _ in
                    guard let self else { return }
                    Task { await self.ingest(results: results, serviceType: type) }
                }
                browser.start(queue: .global(qos: .userInitiated))
                browsers.append(browser)
            }

            DispatchQueue.global().asyncAfter(deadline: .now() + duration) {
                Task {
                    let snapshot = await self.finish()
                    continuation.resume(returning: snapshot)
                }
            }
        }
    }

    private func ingest(results: Set<NWBrowser.Result>, serviceType: String) {
        for result in results {
            guard case let .service(name, _, _, _) = result.endpoint else { continue }

            // The instance name is the only stable key available before
            // resolution; hostnames arrive with the TXT metadata.
            var entry = byHost[name] ?? Result()
            entry.serviceTypes.insert(serviceType)
            entry.instanceNames.insert(name)

            if case let .bonjour(record) = result.metadata {
                for (key, value) in record.dictionary {
                    entry.txt[key.lowercased()] = value
                }
            }
            byHost[name] = entry
        }
    }

    private func finish() -> [String: Result] {
        for browser in browsers { browser.cancel() }
        browsers.removeAll()
        return byHost
    }

    /// Evidence derived from what a host advertised.
    public static func evidence(for result: Result) -> [Evidence] {
        var items: [Evidence] = []

        let cameraHits = result.serviceTypes.intersection(cameraServices)
        if !cameraHits.isEmpty {
            items.append(
                Evidence(
                    source: .mdns,
                    signal: "mdns.camera_service",
                    detail: "mDNS advertises camera service \(cameraHits.sorted().joined(separator: ", "))",
                    weight: 0.65
                )
            )
        }

        // Zero-weight entries are device-type hints, not camera evidence.
        for (type, hint) in serviceTypes {
            guard let hint, hint != "camera", result.serviceTypes.contains(type) else { continue }
            items.append(
                Evidence(
                    source: .mdns,
                    signal: "mdns.service_type.\(hint)",
                    detail: "mDNS advertises \(type), indicating a \(hint)",
                    weight: 0.0
                )
            )
            break
        }

        let haystack = (
            result.instanceNames.joined(separator: " ") + " " +
            result.txt.map { "\($0.key)=\($0.value)" }.joined(separator: " ")
        ).lowercased()

        if let keyword = CameraSignals.vendorKeyword(in: haystack) {
            items.append(
                Evidence(
                    source: .mdns,
                    signal: "mdns.camera_vendor",
                    detail: "mDNS records mention camera vendor '\(keyword)'",
                    weight: 0.5
                )
            )
        }
        return items
    }
}
