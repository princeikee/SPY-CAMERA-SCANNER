import Foundation

/// The integration boundary between the iOS scanner and the cloud backend.
///
/// The phone performs the scan (it is the only thing on the user's Wi-Fi) and
/// POSTs the finished result to `/api/scans/import`, exactly as the desktop
/// agent's results are relayed by the browser. The backend stores it as
/// history; it never scans anything itself.
public struct ResultUploader: Sendable {

    public enum UploadError: Error, LocalizedError {
        case badURL
        case rejected(status: Int, body: String)

        public var errorDescription: String? {
            switch self {
            case .badURL:
                return "The backend URL is not valid."
            case .rejected(let status, let body):
                return "Backend rejected the scan (HTTP \(status)): \(body)"
            }
        }
    }

    public let baseURL: URL

    public init(baseURL: URL) {
        self.baseURL = baseURL
    }

    /// Send a completed scan to cloud history.
    @discardableResult
    public func upload(_ scan: ScanResult) async throws -> String {
        guard var components = URLComponents(url: baseURL, resolvingAgainstBaseURL: false) else {
            throw UploadError.badURL
        }
        components.path = (components.path.hasSuffix("/") ? String(components.path.dropLast()) : components.path)
            + "/api/scans/import"
        guard let url = components.url else { throw UploadError.badURL }

        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.timeoutInterval = 20

        let encoder = JSONEncoder()
        request.httpBody = try encoder.encode(scan)

        let (data, response) = try await URLSession.shared.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw UploadError.rejected(status: -1, body: "No HTTP response")
        }
        guard (200..<300).contains(http.statusCode) else {
            throw UploadError.rejected(
                status: http.statusCode,
                body: String(decoding: data.prefix(512), as: UTF8.self)
            )
        }
        return scan.id
    }
}
