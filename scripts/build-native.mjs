import { spawnSync } from "node:child_process";
import { chmodSync, copyFileSync, mkdirSync } from "node:fs";
import { resolve } from "node:path";

if (process.platform !== "darwin" || process.arch !== "arm64") {
  throw new Error(
    "Build on an Apple silicon Mac with arm64 Node.js and Xcode."
  );
}
if (process.argv.slice(2).some((arg) => arg !== "--development")) {
  throw new Error("Usage: node scripts/build-native.mjs [--development]");
}
const development = process.argv.includes("--development");
const jobs = process.env.CHAIN_BUILD_JOBS ?? "2";
if (!/^[1-9][0-9]*$/u.test(jobs)) {
  throw new Error("CHAIN_BUILD_JOBS must be a positive integer.");
}
const env = {
  ...process.env,
  MACOSX_DEPLOYMENT_TARGET: "15.0",
  CLANG_MODULE_CACHE_PATH: resolve(".build/module-cache"),
  SWIFTPM_MODULECACHE_OVERRIDE: resolve(".build/module-cache"),
};
function run(command, args, capture = false) {
  const result = spawnSync(command, args, {
    encoding: "utf8",
    env,
    stdio: capture ? ["ignore", "pipe", "inherit"] : "inherit",
  });
  if (result.error || result.status !== 0) {
    throw new Error(`Build step failed: ${command}`);
  }
  return result.stdout?.trim();
}
// The Rust engine is part of ChainCore: build it first when missing or stale.
run("python3", ["scripts/build-rust-engine.py", "--apple", "--if-stale"]);
mkdirSync("dist", { recursive: true });
const target = "aarch64-apple-darwin";
env.OPENTUI_LIB_DIR = run(
  "sh",
  ["scripts/opentui-native.sh", "darwin-arm64"],
  true
);
run("cargo", [
  "+1.89.0",
  "build",
  "--release",
  "--locked",
  "--manifest-path",
  "rust/Cargo.toml",
  "--target-dir",
  "rust/target",
  "--target",
  target,
  "-p",
  "chain-tui",
  ...(development ? ["--features", "development"] : []),
]);
const swiftArgs = [
  "build",
  "--force-resolved-versions",
  "--jobs",
  jobs,
  "--cache-path",
  ".build/cache",
  "-c",
  "release",
  "-debug-info-format",
  "none",
  "--arch",
  "arm64",
  "--scratch-path",
  ".build/arm64",
  ...(development ? ["-Xswiftc", "-DCHAIN_DEVELOPMENT"] : []),
];
run("swift", [...swiftArgs, "--product", "chain"]);
run(process.execPath, [
  "scripts/generate-swift-notices.mjs",
  ".build/arm64/checkouts",
]);
const bin = run("swift", [...swiftArgs, "--show-bin-path"], true);
for (const [name, source] of [
  ["chain", `${bin}/chain`],
  ["chain-tui", `rust/target/${target}/release/chain-tui`],
]) {
  const output = `dist/${name}`;
  if (run("/usr/bin/lipo", ["-archs", source], true) !== "arm64") {
    throw new Error(`${name} must contain only arm64 code.`);
  }
  copyFileSync(source, output);
  chmodSync(output, 0o755);
  run("/usr/bin/codesign", ["--force", "--sign", "-", output]);
}
run("dist/chain", ["--version"]);
