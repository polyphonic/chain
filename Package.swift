// swift-tools-version: 6.3
import PackageDescription
import Foundation

// Chain's rules engine is Rust (core/crates/chain-engine), linked as a locally built
// xcframework. `make build` (or scripts/build-rust-engine.py --apple) creates it;
// it is generated, never committed or downloaded.
let engineArtifact = "Artifacts/ChainRustEngine.xcframework"
precondition(FileManager.default.fileExists(atPath: Context.packageDirectory + "/" + engineArtifact),
             "Chain's Rust engine is not built yet. Run `make build` (or `python3 scripts/build-rust-engine.py --apple`), then build again.")
let coreDependencies: [Target.Dependency] = [.product(name: "Crypto", package: "swift-crypto"), "ChainRustEngine"]

var products: [Product] = [.library(name: "ChainCore", targets: ["ChainCore"])]
var targets: [Target] = [
    .target(name: "ChainCore", dependencies: coreDependencies, path: "apple/Sources/ChainCore", linkerSettings: [
        .linkedFramework("IOKit", .when(platforms: [.macOS])),
        .linkedFramework("Security", .when(platforms: [.macOS])),
    ]),
    .testTarget(name: "ChainCoreTests", dependencies: ["ChainCore"]),
]
targets.append(.binaryTarget(name: "ChainRustEngine", path: engineArtifact))
var dependencies: [Package.Dependency] = [
    .package(url: "https://github.com/apple/swift-crypto.git", exact: "5.1.0"),
]

// The Swift package consumes an Apple XCFramework. Native credential adapters ship separately.
// Never silently substitute memory/file storage for an unavailable native store.
#if os(macOS)
products += [.library(name: "ChainApple", targets: ["ChainApple"]),
             .library(name: "ChainClient", targets: ["ChainClient"]),
             .executable(name: "chain", targets: ["ChainCLI"])]
targets += [
    .target(name: "ChainApple", dependencies: ["ChainCore"], path: "apple/Sources/ChainApple"),
    .target(name: "ChainClient", dependencies: ["ChainCore"], path: "apple/Sources/ChainClient"),
    .target(name: "ChainTransport", dependencies: ["ChainCore"], path: "integrations/ChainTransport"),
    .executableTarget(name: "ChainCLI", dependencies: ["ChainCore", "ChainApple", "ChainClient", "ChainTransport"], path: "apple/Sources/ChainCLI"),
    .executableTarget(name: "ChainTestFixture", dependencies: ["ChainCore", "ChainApple", "ChainTransport"], path: "Tests/Fixture"),
    .executableTarget(name: "ChainOwnerFixture", dependencies: ["ChainCore", "ChainApple", "ChainTransport"], path: "Tests/OwnerFixture"),
    .executableTarget(name: "ChainMCPFixture", dependencies: ["ChainCore", "ChainApple", "ChainClient", "ChainTransport"], path: "Tests/MCPFixture"),
    .executableTarget(name: "ChainArchiveFixture", dependencies: ["ChainCore", "ChainApple"], path: "Tests/ArchiveFixture"),
    .testTarget(name: "ChainPlatformTests", dependencies: ["ChainCore", "ChainApple", "ChainClient", "ChainCLI"]),
]
#endif

let package = Package(name: "Chain", platforms: [.macOS(.v15), .iOS(.v17)],
                      products: products, dependencies: dependencies, targets: targets)
