// swift-tools-version: 5.9
import PackageDescription

// The scanner is packaged as a library so it can be unit-tested on its own
// and embedded by the iOS app target (see project.yml / the Xcode project).
let package = Package(
    name: "LANSentinelKit",
    platforms: [.iOS(.v16), .macOS(.v13)],
    products: [
        .library(name: "LANSentinelKit", targets: ["LANSentinelKit"])
    ],
    targets: [
        .target(name: "LANSentinelKit", path: "Sources/LANSentinelKit")
    ]
)
