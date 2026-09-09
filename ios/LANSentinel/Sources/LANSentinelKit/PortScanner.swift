import Foundation
import Network

/// TCP connect scanning with `NWConnection`.
///
/// iOS has no raw sockets, so this is a plain connect scan - the same
/// technique the Python engine uses, and it needs no entitlement beyond Local
/// Network permission. Concurrency is bounded because a phone will happily
/// exhaust its own descriptor budget otherwise.
public actor PortScanner {

    public enum PortState: String, Sendable {
        case open, closed, filtered
    }

    /// Small set used to decide "is anything at this address?".
    public static let discoveryPorts = [80, 443, 554, 8080, 8000, 445, 22, 37777]

    /// Full sweep, mirroring the Python `SCAN_PORTS` list.
    public static let scanPorts = [
        21, 22, 23, 53, 80, 81, 88, 139, 443, 445, 554, 631, 1935, 2020,
        5000, 5001, 5060, 8000, 8080, 8081, 8090, 8200, 8443, 8554,
        8888, 8899, 9000, 9100, 34567, 37777, 49152, 62078,
    ]

    private let connectTimeout: TimeInterval
    private let maxConcurrent: Int

    public init(connectTimeout: TimeInterval = 1.5, maxConcurrent: Int = 48) {
        self.connectTimeout = connectTimeout
        self.maxConcurrent = maxConcurrent
    }

    /// Probe one TCP port.
    ///
    /// `.ready` means open. A refusal (ECONNREFUSED) proves the host exists
    /// with nothing listening, which is different from a silent timeout - the
    /// distinction is preserved because it is what recovers firewalled hosts.
    public func probe(host: String, port: Int) async -> PortState {
        guard let nwPort = NWEndpoint.Port(rawValue: UInt16(port)) else { return .filtered }

        let endpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(host), port: nwPort)
        let parameters = NWParameters.tcp
        parameters.prohibitedInterfaceTypes = [.cellular]
        if let tcp = parameters.defaultProtocolStack.internetProtocol as? NWProtocolTCP.Options {
            tcp.connectionTimeout = Int(connectTimeout)
            tcp.noDelay = true
        }

        let connection = NWConnection(to: endpoint, using: parameters)

        return await withCheckedContinuation { continuation in
            let resumed = ResumeGuard()

            connection.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    if resumed.claim() {
                        connection.cancel()
                        continuation.resume(returning: .open)
                    }
                case .failed(let error):
                    if resumed.claim() {
                        connection.cancel()
                        // POSIX ECONNREFUSED = the host answered with a RST.
                        if case let .posix(code) = error, code == .ECONNREFUSED {
                            continuation.resume(returning: .closed)
                        } else {
                            continuation.resume(returning: .filtered)
                        }
                    }
                case .cancelled:
                    if resumed.claim() { continuation.resume(returning: .filtered) }
                default:
                    break
                }
            }

            connection.start(queue: .global(qos: .userInitiated))

            DispatchQueue.global().asyncAfter(deadline: .now() + connectTimeout + 0.5) {
                if resumed.claim() {
                    connection.cancel()
                    continuation.resume(returning: .filtered)
                }
            }
        }
    }

    /// Probe a set of ports on one host.
    public func scan(host: String, ports: [Int]) async -> [Int: PortState] {
        var states: [Int: PortState] = [:]
        await withTaskGroup(of: (Int, PortState).self) { group in
            var iterator = ports.makeIterator()
            var inFlight = 0

            while inFlight < maxConcurrent, let port = iterator.next() {
                group.addTask { (port, await self.probe(host: host, port: port)) }
                inFlight += 1
            }
            while let (port, state) = await group.next() {
                states[port] = state
                if let next = iterator.next() {
                    group.addTask { (next, await self.probe(host: host, port: next)) }
                }
            }
        }
        return states
    }

    /// Sweep a whole subnet for live hosts, bounded across hosts as well.
    public func discoverHosts(
        addresses: [String],
        progress: (@Sendable (Int, Int) -> Void)? = nil
    ) async -> [String: [Int: PortState]] {
        var live: [String: [Int: PortState]] = [:]
        let total = addresses.count
        var done = 0

        await withTaskGroup(of: (String, [Int: PortState]).self) { group in
            var iterator = addresses.makeIterator()
            var inFlight = 0
            let hostConcurrency = 16

            while inFlight < hostConcurrency, let address = iterator.next() {
                group.addTask { (address, await self.scan(host: address, ports: Self.discoveryPorts)) }
                inFlight += 1
            }

            while let (address, states) = await group.next() {
                done += 1
                progress?(done, total)
                // Open *or* closed proves something is there.
                if states.values.contains(where: { $0 == .open || $0 == .closed }) {
                    live[address] = states
                }
                if let next = iterator.next() {
                    group.addTask { (next, await self.scan(host: next, ports: Self.discoveryPorts)) }
                }
            }
        }
        return live
    }
}

/// Ensures a continuation is resumed exactly once across racing callbacks.
private final class ResumeGuard: @unchecked Sendable {
    private let lock = NSLock()
    private var used = false

    func claim() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if used { return false }
        used = true
        return true
    }
}
