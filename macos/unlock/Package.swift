// swift-tools-version:5.9
// keyanchor-unlock: Touch ID unlock for keyanchor's post-quantum key on macOS (roadmap item 11).
// Apple frameworks only (CryptoKit, LocalAuthentication); no third-party packages.
import PackageDescription

let package = Package(
    name: "keyanchor-unlock",
    platforms: [.macOS(.v13)],
    products: [.executable(name: "keyanchor-unlock", targets: ["keyanchor-unlock"])],
    targets: [
        .target(name: "UnlockCore"),
        .executableTarget(name: "keyanchor-unlock", dependencies: ["UnlockCore"]),
        .testTarget(name: "UnlockCoreTests", dependencies: ["UnlockCore"]),
    ]
)
