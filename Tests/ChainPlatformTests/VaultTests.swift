import XCTest
@testable import ChainCore
@testable import ChainApple
@testable import ChainCLI

final class VaultTests: XCTestCase {
    func testCryptomatorAdapterUsesStdinAndRefusesUnsafeMounts() throws {
        let fm = FileManager.default
        let root = fm.temporaryDirectory.appendingPathComponent("chain-cryptomator-" + UUID().uuidString)
        let mount = root.appendingPathComponent("mount"), directory = root.appendingPathComponent("vault with spaces")
        try fm.createDirectory(at: mount, withIntermediateDirectories: true)
        try fm.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: root) }
        for name in ["vault.cryptomator", "masterkey.cryptomator"] {
            try Data("unverified-synthetic-marker".utf8).write(to: directory.appendingPathComponent(name))
        }
        XCTAssertEqual(try Vaults.inspect(directory)["verified"], "false")
        let engine = root.appendingPathComponent("test-engine")
        // A process-boundary test double, NOT a cryptography or live mount proof.
        let script = """
        #!/bin/sh
        [ "$#" = 5 ] || exit 10
        [ "$1" = unlock ] && [ "$2" = --password:stdin ] || exit 11
        [ "$3" = --mounter=org.example.Test ] || exit 12
        case "$4" in --mountPoint=*) ;; *) exit 13 ;; esac
        case "$5" in *'vault with spaces') ;; *) exit 14 ;; esac
        IFS= read -r password
        [ "$password" = synthetic-passphrase ] || exit 15
        [ -z "$JAVA_TOOL_OPTIONS" ] && [ -z "$DOTENV_PRIVATE_KEY" ] || exit 16
        """
        try Data(script.utf8).write(to: engine)
        try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: engine.path)
        XCTAssertNoThrow(try Vaults.unlock(directory: directory, mount: mount, engine: engine, mounter: "org.example.Test", password: "synthetic-passphrase"))
        XCTAssertThrowsError(try Vaults.unlock(directory: directory, mount: mount, engine: engine, mounter: "org.example.Test\n", password: "synthetic-passphrase"))
        try Data("synthetic".utf8).write(to: mount.appendingPathComponent("occupied"))
        XCTAssertThrowsError(try Vaults.unlock(directory: directory, mount: mount, engine: engine, mounter: "org.example.Test", password: "synthetic-passphrase"))
        try fm.removeItem(at: directory.appendingPathComponent("masterkey.cryptomator"))
        try fm.createSymbolicLink(at: directory.appendingPathComponent("masterkey.cryptomator"), withDestinationURL: directory.appendingPathComponent("vault.cryptomator"))
        XCTAssertThrowsError(try Vaults.inspect(directory))
    }
}
