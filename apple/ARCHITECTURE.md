# Apple platforms

[ChainCLI](Sources/ChainCLI) hosts the Mac command line. [ChainCore](Sources/ChainCore) exposes the owner and vault APIs to Swift clients. [ChainApple](Sources/ChainApple) handles Apple storage, and [ChainClient](Sources/ChainClient) hosts process integrations on macOS. App extensions cannot launch subprocesses.

Run `make engine` from the checkout root before invoking SwiftPM directly. The [build script](../scripts/build-rust-engine.py) compiles [chain-apple-library](chain-apple-library) for Mac, iOS and the simulator and writes `Artifacts/ChainRustEngine.xcframework`. SwiftPM links that local artifact. Build outputs stay out of Git.

The CLI and terminal ship together. See [Apple signing](../docs/apple-signing.md) for the entitlements and signed integration tests.
