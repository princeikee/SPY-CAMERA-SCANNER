import Foundation

/// HTTP fingerprinting over `URLSession`.
///
/// Bounded on purpose: short timeouts, a small body cap, no redirect chasing
/// beyond what URLSession does once, and no crawling. Self-signed
/// certificates on embedded devices are accepted for banner reading only -
/// nothing sensitive is ever sent to these hosts.
public actor HTTPFingerprinter {

    private let session: URLSession

    public init(timeout: TimeInterval = 4.0) {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = timeout
        config.timeoutIntervalForResource = timeout * 2
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        config.httpAdditionalHeaders = ["User-Agent": "LANSentinel/1.0"]
        self.session = URLSession(
            configuration: config,
            delegate: InsecureCertificateDelegate(),
            delegateQueue: nil
        )
    }

    private static let tlsPorts: Set<Int> = [443, 8443]

    public func fingerprint(host: String, port: Int) async -> (ServiceInfo, [Evidence])? {
        let scheme = Self.tlsPorts.contains(port) ? "https" : "http"
        guard let url = URL(string: "\(scheme)://\(host):\(port)/") else { return nil }

        var service = ServiceInfo(port: port, service: scheme.uppercased())
        var evidence: [Evidence] = []

        guard let (data, response) = try? await session.data(from: url),
              let http = response as? HTTPURLResponse else {
            service.notes.append("Port open but no HTTP response within timeout")
            return (service, evidence)
        }

        let body = String(decoding: data.prefix(64 * 1024), as: UTF8.self)
        let server = http.value(forHTTPHeaderField: "Server")
        let authenticate = http.value(forHTTPHeaderField: "WWW-Authenticate")
        let title = Self.title(in: body)

        service.product = server
        service.banner = title ?? server
        service.requiresAuth = http.statusCode == 401 || authenticate != nil
        service.authRealm = authenticate.flatMap(Self.realm(in:))
        service.notes.append("HTTP \(http.statusCode)")
        if let server { service.notes.append("Server: \(server)") }
        if let title { service.notes.append("Title: \(title)") }
        if let realm = service.authRealm { service.notes.append("Auth realm: \(realm)") }

        let haystack = [title, server, service.authRealm]
            .compactMap { $0 }.joined(separator: " ").lowercased()

        if let keyword = CameraSignals.vendorKeyword(in: haystack) {
            evidence.append(Evidence(
                source: .http,
                signal: "http.vendor_fingerprint",
                detail: "HTTP fingerprint identifies camera vendor '\(keyword)' on port \(port)",
                weight: 0.75))
        }

        for (hint, markers) in [
            ("printer", ["printer", "laserjet", "officejet", "cups", "ipp/"]),
            ("nas", ["synology", "diskstation", "qnap", "truenas"]),
            ("router", ["router", "gateway", "openwrt", "dd-wrt", "mikrotik"]),
        ] where markers.contains(where: { haystack.contains($0) || body.lowercased().contains($0) }) {
            evidence.append(Evidence(
                source: .http,
                signal: "http.device_type.\(hint)",
                detail: "HTTP interface identifies this as a \(hint)",
                weight: 0.0))
            break
        }

        if await probeONVIFEndpoint(host: host, port: port, scheme: scheme, rootTitle: title, rootBody: body) {
            service.notes.append("ONVIF device service endpoint present")
            evidence.append(Evidence(
                source: .http,
                signal: "http.onvif_endpoint",
                detail: "/onvif/device_service responds on port \(port)",
                weight: 0.8))
        }
        return (service, evidence)
    }

    /// Presence check for `/onvif/device_service`.
    ///
    /// Status code alone is not enough: many routers answer *every* unknown
    /// path with their normal 200 page, which would make them look like
    /// cameras. Requires a SOAP/XML indicator or a 405, and rejects a
    /// response that merely mirrors the root page.
    private func probeONVIFEndpoint(
        host: String, port: Int, scheme: String, rootTitle: String?, rootBody: String
    ) async -> Bool {
        guard let url = URL(string: "\(scheme)://\(host):\(port)/onvif/device_service"),
              let (data, response) = try? await session.data(from: url),
              let http = response as? HTTPURLResponse,
              http.statusCode != 404 else { return false }

        if http.statusCode == 405 { return true }

        let body = String(decoding: data.prefix(16 * 1024), as: UTF8.self)
        if body == rootBody { return false }
        if let rootTitle, Self.title(in: body) == rootTitle { return false }

        let contentType = (http.value(forHTTPHeaderField: "Content-Type") ?? "").lowercased()
        let lowered = body.lowercased()
        return contentType.contains("xml") || contentType.contains("soap")
            || lowered.contains("onvif") || lowered.contains("envelope") || lowered.contains("soap")
    }

    static func title(in html: String) -> String? {
        guard let range = html.range(
            of: "<title[^>]*>(.*?)</title>",
            options: [.regularExpression, .caseInsensitive]
        ) else { return nil }
        let fragment = String(html[range])
        guard let open = fragment.firstIndex(of: ">"),
              let close = fragment.range(of: "</", options: .backwards) else { return nil }
        return String(fragment[fragment.index(after: open)..<close.lowerBound])
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }

    static func realm(in header: String) -> String? {
        guard let range = header.range(of: "realm=\"[^\"]*\"", options: .regularExpression) else { return nil }
        return String(header[range]).replacingOccurrences(of: "realm=\"", with: "")
            .replacingOccurrences(of: "\"", with: "")
    }
}

/// Embedded devices ship self-signed certificates with wrong hostnames. The
/// goal is to read a banner, not to establish trust, and no credentials or
/// user data are ever transmitted to these hosts.
private final class InsecureCertificateDelegate: NSObject, URLSessionDelegate {
    func urlSession(
        _ session: URLSession,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let trust = challenge.protectionSpace.serverTrust,
              NetworkInterface.isPrivate(challenge.protectionSpace.host) else {
            completionHandler(.performDefaultHandling, nil)
            return
        }
        completionHandler(.useCredential, URLCredential(trust: trust))
    }
}
