import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

// Synthetic layout only. This is deliberately not a usable provisioning profile.
export function packageFixture(root) {
  mkdirSync(join(root, "packaging/bin"), { recursive: true });
  mkdirSync(join(root, "core"), { recursive: true });
  for (const path of [
    "package.json",
    "README.md",
    "LICENSE",
    "NOTICE",
    "THIRD_PARTY_NOTICES.txt",
    "core/THIRD_PARTY_NOTICES.md",
    "packaging/bin/chain.mjs",
  ]) {
    copyFileSync(resolve(path), join(root, path));
  }
  const { version } = JSON.parse(readFileSync(join(root, "package.json")));
  const contents = join(root, "dist/Chain.app/Contents");
  mkdirSync(join(contents, "MacOS"), { recursive: true });
  mkdirSync(join(contents, "_CodeSignature"), { recursive: true });
  copyFileSync(
    resolve(process.env.CHAIN_TEST_BINARY ?? ".build/debug/chain"),
    join(contents, "MacOS/chain")
  );
  writeFileSync(
    join(contents, "MacOS/chain-tui"),
    "synthetic TUI layout fixture",
    { mode: 0o755 }
  );
  writeFileSync(
    join(contents, "embedded.provisionprofile"),
    "SYNTHETIC INVALID PROFILE — layout tests only"
  );
  writeFileSync(
    join(contents, "_CodeSignature/CodeResources"),
    "SYNTHETIC INVALID SIGNATURE — preservation test only"
  );
  writeFileSync(
    join(contents, "CodeResources"),
    "SYNTHETIC INVALID NOTARIZATION TICKET"
  );
  const info = {
    CFBundleExecutable: "chain",
    CFBundlePackageType: "APPL",
    CFBundleIdentifier: "io.example.chain.test",
    CFBundleVersion: version.split("-")[0],
    CFBundleShortVersionString: version.split("-")[0],
    ChainVersion: version,
    ChainKeychainAccessGroup: "SYNTHETIC.io.example.chain",
    ChainKeychainNamespace: "io.example.chain.test",
  };
  writeFileSync(join(contents, "Info.plist"), JSON.stringify(info));
  return { contents, version, info };
}
