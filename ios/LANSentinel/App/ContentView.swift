import SwiftUI
import LANSentinelKit

/// Minimal scanner UI.
///
/// The first outbound LAN connection is what triggers iOS's Local Network
/// permission prompt - there is no API to request it up front, so the button
/// copy sets the expectation before the alert appears.
struct ContentView: View {

    @StateObject private var model = ScanViewModel()

    var body: some View {
        NavigationStack {
            List {
                Section {
                    if let iface = model.interfaceDescription {
                        LabeledContent("Network", value: iface)
                    } else {
                        Text("Not connected to Wi-Fi")
                            .foregroundStyle(.secondary)
                    }
                    if model.scanning {
                        VStack(alignment: .leading, spacing: 6) {
                            ProgressView(value: Double(model.percent), total: 100)
                            Text(model.statusMessage).font(.caption).foregroundStyle(.secondary)
                        }
                    } else {
                        Button {
                            Task { await model.runScan() }
                        } label: {
                            Label("Scan My Network", systemImage: "dot.radiowaves.left.and.right")
                        }
                        .disabled(model.interfaceDescription == nil)
                    }
                } header: {
                    Text("Scanner")
                } footer: {
                    Text("iOS will ask for Local Network permission the first time you scan. "
                       + "Without it, no devices can be discovered.")
                }

                if let error = model.errorMessage {
                    Section("Problem") {
                        Text(error).foregroundStyle(.red).font(.callout)
                    }
                }

                if !model.capabilities.isEmpty {
                    Section("Capabilities") {
                        ForEach(model.capabilities, id: \.name) { cap in
                            HStack {
                                Image(systemName: cap.available ? "checkmark.circle.fill" : "xmark.circle")
                                    .foregroundStyle(cap.available ? .green : .secondary)
                                VStack(alignment: .leading) {
                                    Text(cap.name.uppercased()).font(.caption.monospaced())
                                    Text(cap.detail).font(.caption2).foregroundStyle(.secondary)
                                }
                            }
                        }
                    }
                }

                if !model.devices.isEmpty {
                    Section("Devices (\(model.devices.count))") {
                        ForEach(model.devices) { device in
                            DeviceRow(device: device)
                        }
                    }
                }
            }
            .navigationTitle("LAN Sentinel")
            .toolbar {
                if !model.devices.isEmpty {
                    Button("Sync") { Task { await model.upload() } }
                        .disabled(model.uploading)
                }
            }
            .task { model.refreshInterface() }
        }
    }
}

private struct DeviceRow: View {
    let device: Device

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Text(device.ip).font(.body.monospaced())
                Spacer()
                Text(device.deviceType.rawValue)
                    .font(.caption)
                    .padding(.horizontal, 6).padding(.vertical, 2)
                    .background(.quaternary, in: Capsule())
            }
            HStack(spacing: 12) {
                // The two scores stay visually separate, as on the web.
                Label("\(device.cameraConfidence)%", systemImage: "video")
                    .font(.caption)
                    .foregroundStyle(device.cameraConfidence >= 60 ? .red : .secondary)
                Label(device.riskLevel.rawValue.uppercased(), systemImage: "shield")
                    .font(.caption)
                    .foregroundStyle(device.riskScore >= 45 ? .orange : .secondary)
            }
            if !device.evidence.filter({ $0.weight > 0 }).isEmpty {
                ForEach(device.evidence.filter { $0.weight > 0 }, id: \.signal) { item in
                    Text("✓ \(item.detail)").font(.caption2).foregroundStyle(.secondary)
                }
            }
        }
        .padding(.vertical, 2)
    }
}

@MainActor
final class ScanViewModel: ObservableObject {
    @Published var scanning = false
    @Published var uploading = false
    @Published var percent = 0
    @Published var statusMessage = ""
    @Published var errorMessage: String?
    @Published var devices: [Device] = []
    @Published var capabilities: [Capability] = []
    @Published var interfaceDescription: String?

    /// Set this to your deployed backend before shipping.
    private let backendURL = URL(string: "https://spy-camera-scanner-1.onrender.com")!
    private let engine = ScanEngine()
    private var lastResult: ScanResult?

    func refreshInterface() {
        if let iface = NetworkInterface.preferredForScanning() {
            interfaceDescription = "\(iface.cidr ?? iface.address) on \(iface.name)"
        } else {
            interfaceDescription = nil
        }
    }

    func runScan() async {
        scanning = true
        errorMessage = nil
        devices = []
        percent = 0

        do {
            let result = try await engine.scan { [weak self] progress in
                Task { @MainActor in
                    self?.percent = progress.percent
                    self?.statusMessage = progress.message
                }
            }
            lastResult = result
            devices = result.devices
            capabilities = result.capabilities
        } catch {
            errorMessage = error.localizedDescription
        }
        scanning = false
    }

    func upload() async {
        guard let result = lastResult else { return }
        uploading = true
        do {
            try await ResultUploader(baseURL: backendURL).upload(result)
            statusMessage = "Synced to your dashboard"
        } catch {
            errorMessage = error.localizedDescription
        }
        uploading = false
    }
}
