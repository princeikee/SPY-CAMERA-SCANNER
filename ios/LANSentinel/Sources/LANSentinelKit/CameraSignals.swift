import Foundation

/// Camera confidence and security risk - a Swift port of the Python
/// `classification` package, kept deliberately parallel so both platforms
/// produce comparable numbers for the same device.
///
/// The two scores are independent. Camera confidence answers "is this a
/// camera?"; security risk answers "how exposed is it?". Risk must never
/// influence device type.
public enum CameraSignals {

    /// Vendor names that indicate surveillance gear when they appear in a
    /// banner, TXT record, HTTP title or ONVIF scope.
    public static let vendorKeywords: Set<String> = [
        "hikvision", "dahua", "reolink", "amcrest", "foscam", "axis",
        "wansview", "acti", "arecont", "vivotek", "mobotix", "uniview",
        "swann", "lorex", "annke", "ezviz", "imou", "sricam", "wyze",
        "unifi protect", "onvif", "ipcam", "ip camera", "nvr", "dvr",
        "xmeye", "vstarcam", "geovision", "avtech", "milesight",
    ]

    /// Ports that suggest - never prove - a surveillance device.
    public static let cameraHintPorts: Set<Int> = [
        554, 8554, 2020, 8200, 9000, 34567, 37777, 8899, 1935, 3702,
    ]

    static let nvrPorts: Set<Int> = [37777, 34567, 8200]
    static let httpPorts: Set<Int> = [80, 81, 88, 443, 8000, 8080, 8081, 8090, 8443, 8888, 49152]

    /// Damping applied when a device positively identifies as something else.
    static let negativeHints: [String: Double] = [
        "printer": 0.75, "nas": 0.6, "router": 0.6, "computer": 0.5, "phone": 0.5,
    ]

    public static func vendorKeyword(in haystack: String) -> String? {
        let lowered = haystack.lowercased()
        return vendorKeywords.first { lowered.contains($0) }
    }

    /// Weak evidence from camera-associated open ports.
    public static func portEvidence(openPorts: [Int]) -> [Evidence] {
        openPorts.filter { cameraHintPorts.contains($0) }.map { port in
            Evidence(
                source: .tcp,
                signal: "port.camera_hint.\(port)",
                detail: "Camera-associated port \(port) is open",
                weight: (port == 554 || port == 8554) ? 0.25 : 0.15
            )
        }
    }

    /// Noisy-OR combination: `1 - Π(1 - wᵢ)`.
    ///
    /// Independent weak signals accumulate without ever reaching certainty,
    /// and one definitive signal dominates as it should. Plain addition would
    /// let three unrelated open ports fake a high score.
    public static func confidence(for device: Device) -> (score: Int, verdict: String) {
        var inverse = 1.0
        for item in device.evidence where item.weight > 0 {
            inverse *= 1.0 - min(max(item.weight, 0.0), 0.99)
        }
        var value = 1.0 - inverse

        var negatives: [String] = []
        for (hint, strength) in negativeHints {
            let matched = device.evidence.contains {
                $0.signal.hasSuffix(".device_type.\(hint)") || $0.signal.hasSuffix(".service_type.\(hint)")
            }
            if matched {
                value *= 1.0 - strength
                negatives.append(hint)
            }
        }

        var percent = Int((value * 100).rounded())
        percent = max(0, min(percent, 99))

        // A device that declared itself an NVT is a camera by its own
        // admission; damping must not pull it below certainty.
        if device.evidence.contains(where: { $0.signal == "onvif.network_video_transmitter" }) {
            percent = max(percent, 95)
        }

        var verdict = self.verdict(for: percent)
        if !negatives.isEmpty && percent < 50 {
            verdict += " (identifies as \(negatives.sorted().joined(separator: "/")))"
        }
        return (percent, verdict)
    }

    static func verdict(for percent: Int) -> String {
        switch percent {
        case 85...: return "confirmed camera"
        case 60..<85: return "likely camera"
        case 30..<60: return "possible camera"
        case 1..<30: return "unlikely camera"
        default: return "not a camera"
        }
    }

    /// Device type from positive evidence only - never from risk.
    public static func deviceType(for device: Device, gateway: String?) -> DeviceType {
        let ports = Set(device.openPorts)
        let signals = Set(device.evidence.map(\.signal))

        if signals.contains("onvif.network_video_transmitter") {
            return ports.isDisjoint(with: nvrPorts) ? .ipCamera : .dvrNvr
        }
        if device.cameraConfidence >= 60 {
            return ports.isDisjoint(with: nvrPorts) ? .ipCamera : .dvrNvr
        }
        if !ports.isDisjoint(with: nvrPorts) && device.cameraConfidence >= 30 {
            return .dvrNvr
        }

        for signal in signals {
            for (hint, type) in [
                ("printer", DeviceType.printer), ("nas", .nas), ("router", .router),
                ("computer", .computer), ("phone", .phone), ("iot", .iot),
            ] where signal.hasSuffix(".device_type.\(hint)") || signal.hasSuffix(".service_type.\(hint)") {
                return type
            }
        }

        if let gateway, device.ip == gateway { return .router }
        if ports.contains(53) && !ports.isDisjoint(with: [80, 443]) { return .router }
        if !ports.isDisjoint(with: [631, 9100, 515]) { return .printer }
        if !ports.isDisjoint(with: [5000, 5001]) && !ports.isDisjoint(with: [139, 445]) { return .nas }
        if ports.contains(62078) { return .phone }
        if !ports.isDisjoint(with: [139, 445]) { return .computer }
        if ports.contains(5060) { return .phone }
        return .unknown
    }

    /// Security exposure. Additive and capped, unlike camera confidence.
    public static func risk(for device: Device) -> (score: Int, level: RiskLevel, findings: [RiskFinding]) {
        var findings: [RiskFinding] = []
        let ports = Set(device.openPorts)

        if ports.contains(23) {
            findings.append(RiskFinding(
                code: "telnet_exposed",
                detail: "Telnet (port 23) is open - credentials cross the network in plaintext",
                score: 25, severity: .high, port: 23))
        }
        if ports.contains(21) {
            findings.append(RiskFinding(
                code: "ftp_exposed",
                detail: "FTP (port 21) is open - credentials and files are unencrypted",
                score: 15, severity: .medium, port: 21))
        }
        if !ports.isDisjoint(with: [139, 445]) {
            findings.append(RiskFinding(
                code: "smb_exposed",
                detail: "SMB/NetBIOS file sharing is reachable",
                score: 8, severity: .low, port: ports.contains(445) ? 445 : 139))
        }
        for service in device.services where service.service == "RTSP" {
            if service.requiresAuth == false {
                findings.append(RiskFinding(
                    code: "rtsp_no_auth",
                    detail: "RTSP on port \(service.port) answered without requiring authentication",
                    score: 35, severity: .critical, port: service.port))
            } else {
                findings.append(RiskFinding(
                    code: "rtsp_exposed",
                    detail: "RTSP streaming service exposed on port \(service.port)",
                    score: 5, severity: .low, port: service.port))
            }
        }
        for port in ports where [37777, 34567, 8200, 9000, 2020].contains(port) {
            findings.append(RiskFinding(
                code: "management_port_exposed",
                detail: "Vendor management port \(port) is reachable on the LAN",
                score: 10, severity: .medium, port: port))
        }

        // Repeated instances of one code count at half weight.
        var seenCodes: Set<String> = []
        var total = 0
        for finding in findings.sorted(by: { $0.score > $1.score }) {
            if seenCodes.contains(finding.code) {
                total += finding.score / 2
            } else {
                total += finding.score
                seenCodes.insert(finding.code)
            }
        }
        total = min(total, 100)
        return (total, level(for: total), findings)
    }

    static func level(for score: Int) -> RiskLevel {
        switch score {
        case 70...: return .critical
        case 45..<70: return .high
        case 20..<45: return .medium
        case 1..<20: return .low
        default: return .none
        }
    }
}
