// swift-tools-version: 6.4
import PackageDescription

// A separate package verifies the public product without @testable or CLI imports.
let package = Package(
    name: "ChainConsumerProof",
    platforms: [.macOS(.v15)],
    // Keep the identity stable in worktrees whose folder is not named "chain".
    dependencies: [.package(name: "chain", path: "../..")],
    targets: [.executableTarget(name: "ConsumerProof", dependencies: [
        .product(name: "ChainCore", package: "chain"),
        .product(name: "ChainApple", package: "chain"),
    ])]
)
