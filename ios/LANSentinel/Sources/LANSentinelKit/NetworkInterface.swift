import Foundation

#if canImport(Darwin)
import Darwin
#endif

/// Discovery of the device's own network position.
///
/// Deliberately does **not** assume `en0` is Wi-Fi. That assumption is wrong
/// on plenty of real devices: `en0` can be USB/Ethernet on iPad with an
/// adapter, cellular appears as `pdp_ip0`, personal hotspot clients land on
/// `bridge100`, and VPNs insert `utun*`. Interfaces are enumerated with
/// `getifaddrs(3)` and chosen by their actual properties.
public struct NetworkInterface: Equatable, Sendable {
    public let name: String
    public let address: String
    public let netmask: String
    public let isWiFi: Bool
    public let isCellular: Bool

    /// CIDR form of the network this interface sits on, e.g. `192.168.1.0/24`.
    public var cidr: String? {
        guard let network = Self.networkAddress(address: address, netmask: netmask),
              let prefix = Self.prefixLength(netmask: netmask) else { return nil }
        return "\(network)/\(prefix)"
    }

    /// Every usable IPv4 host address on this interface's subnet.
    ///
    /// Refuses anything larger than a /22 - a bigger sweep is not something a
    /// phone should attempt, and it is almost certainly a misconfiguration.
    public var hostAddresses: [String] {
        guard let prefix = Self.prefixLength(netmask: netmask), prefix >= 22, prefix <= 30,
              let base = Self.networkAddress(address: address, netmask: netmask),
              let baseValue = Self.ipv4ToUInt32(base) else { return [] }

        let hostBits = 32 - prefix
        let count = (UInt32(1) << UInt32(hostBits)) - 2   // drop network + broadcast
        guard count > 0 else { return [] }

        return (1...count).compactMap { Self.uint32ToIPv4(baseValue + $0) }
    }
}

public extension NetworkInterface {

    /// All active IPv4 interfaces with a real address.
    static func all() -> [NetworkInterface] {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0, let first = head else { return [] }
        defer { freeifaddrs(head) }

        var results: [NetworkInterface] = []
        var cursor: UnsafeMutablePointer<ifaddrs>? = first

        while let entry = cursor {
            defer { cursor = entry.pointee.ifa_next }

            let flags = Int32(entry.pointee.ifa_flags)
            let isUp = (flags & IFF_UP) == IFF_UP
            let isRunning = (flags & IFF_RUNNING) == IFF_RUNNING
            let isLoopback = (flags & IFF_LOOPBACK) == IFF_LOOPBACK
            guard isUp, isRunning, !isLoopback else { continue }

            guard let addrPtr = entry.pointee.ifa_addr,
                  addrPtr.pointee.sa_family == UInt8(AF_INET),
                  let maskPtr = entry.pointee.ifa_netmask else { continue }

            let name = String(cString: entry.pointee.ifa_name)
            guard let address = Self.presentation(from: addrPtr),
                  let netmask = Self.presentation(from: maskPtr),
                  address != "0.0.0.0" else { continue }

            results.append(
                NetworkInterface(
                    name: name,
                    address: address,
                    netmask: netmask,
                    isWiFi: Self.looksLikeWiFi(name),
                    isCellular: Self.looksLikeCellular(name)
                )
            )
        }
        return results
    }

    /// The interface a LAN scan should run on.
    ///
    /// Preference order: a Wi-Fi-shaped interface holding an RFC1918 address,
    /// then any private non-cellular interface. Cellular is never chosen -
    /// there is no LAN to scan on a carrier network, and probing it would be
    /// scanning someone else's infrastructure.
    static func preferredForScanning() -> NetworkInterface? {
        let candidates = all().filter { !$0.isCellular && $0.isPrivateAddress }
        if let wifi = candidates.first(where: { $0.isWiFi }) { return wifi }
        return candidates.first
    }

    var isPrivateAddress: Bool {
        Self.isPrivate(address)
    }

    // MARK: - Interface naming
    //
    // BSD names are conventions, not guarantees, so these are hints that only
    // ever *rank* candidates - never the sole basis for selection.

    static func looksLikeWiFi(_ name: String) -> Bool {
        // en0 is usually Wi-Fi on iPhone, but on iPad with an Ethernet adapter
        // it may not be; en1+ can be Wi-Fi when en0 is wired.
        name.hasPrefix("en")
    }

    static func looksLikeCellular(_ name: String) -> Bool {
        name.hasPrefix("pdp_ip") || name.hasPrefix("rmnet")
    }

    // MARK: - Address maths

    static func presentation(from sockaddr: UnsafeMutablePointer<sockaddr>) -> String? {
        var storage = sockaddr.pointee
        var buffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        let result = withUnsafePointer(to: &storage) { pointer in
            pointer.withMemoryRebound(to: Darwin.sockaddr.self, capacity: 1) { rebound in
                getnameinfo(
                    rebound, socklen_t(rebound.pointee.sa_len),
                    &buffer, socklen_t(buffer.count),
                    nil, 0, NI_NUMERICHOST
                )
            }
        }
        guard result == 0 else { return nil }
        return String(cString: buffer)
    }

    static func ipv4ToUInt32(_ address: String) -> UInt32? {
        let parts = address.split(separator: ".").compactMap { UInt32($0) }
        guard parts.count == 4, parts.allSatisfy({ $0 <= 255 }) else { return nil }
        return (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]
    }

    static func uint32ToIPv4(_ value: UInt32) -> String {
        "\((value >> 24) & 0xFF).\((value >> 16) & 0xFF).\((value >> 8) & 0xFF).\(value & 0xFF)"
    }

    static func prefixLength(netmask: String) -> Int? {
        guard let value = ipv4ToUInt32(netmask) else { return nil }
        return value.nonzeroBitCount
    }

    static func networkAddress(address: String, netmask: String) -> String? {
        guard let a = ipv4ToUInt32(address), let m = ipv4ToUInt32(netmask) else { return nil }
        return uint32ToIPv4(a & m)
    }

    /// RFC1918 / link-local / CGNAT. Anything else must never be scanned.
    static func isPrivate(_ address: String) -> Bool {
        guard let value = ipv4ToUInt32(address) else { return false }
        let ranges: [(UInt32, UInt32)] = [
            (ipv4ToUInt32("10.0.0.0")!, 8),
            (ipv4ToUInt32("172.16.0.0")!, 12),
            (ipv4ToUInt32("192.168.0.0")!, 16),
            (ipv4ToUInt32("169.254.0.0")!, 16),
            (ipv4ToUInt32("100.64.0.0")!, 10),
        ]
        return ranges.contains { base, prefix in
            let mask = prefix == 0 ? 0 : ~UInt32(0) << (32 - prefix)
            return (value & mask) == (base & mask)
        }
    }
}
