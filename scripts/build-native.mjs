import { spawnSync } from "node:child_process";
import { chmodSync, copyFileSync, mkdirSync } from "node:fs";
import { resolve } from "node:path";

if (process.platform !== "darwin") {
  throw new Error("Build on macOS with Xcode command line tools.");
}
const universal = process.argv.includes("--universal");
const development = process.argv.includes("--development");
const jobs = process.env.CHAIN_BUILD_JOBS ?? "2";
if (!/^[1-9][0-9]*$/u.test(jobs)) {
  throw new Error("CHAIN_BUILD_JOBS must be a positive integer.");
}
const architectures = universal
  ? ["arm64", "x86_64"]
  : [process.arch === "arm64" ? "arm64" : "x86_64"];
const env = {
  ...process.env,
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
const binaries = [];
const terminals = [];
for (const arch of architectures) {
  const target =
    arch === "arm64" ? "aarch64-apple-darwin" : "x86_64-apple-darwin";
  env.OPENTUI_LIB_DIR = run(
    "sh",
    [
      "scripts/opentui-native.sh",
      `darwin-${arch === "arm64" ? "arm64" : "x64"}`,
    ],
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
    "chain-terminal",
    ...(development ? ["--features", "development"] : []),
  ]);
  terminals.push(`rust/target/${target}/release/chain`);
  const args = [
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
    arch,
    "--scratch-path",
    `.build/${arch}`,
    ...(development ? ["-Xswiftc", "-DCHAIN_DEVELOPMENT"] : []),
  ];
  run("swift", [...args, "--product", "chain"]);
  run(process.execPath, [
    "scripts/generate-swift-notices.mjs",
    `.build/${arch}/checkouts`,
  ]);
  binaries.push(`${run("swift", [...args, "--show-bin-path"], true)}/chain`);
}
for (const [name, slices] of [
  ["chain", binaries],
  ["chain-terminal", terminals],
]) {
  const output = `dist/${name}`;
  if (universal) {
    run("/usr/bin/lipo", ["-create", ...slices, "-output", output]);
  } else {
    copyFileSync(slices[0], output);
  }
  chmodSync(output, 0o755);
  run("/usr/bin/codesign", ["--force", "--sign", "-", output]);
}
run("dist/chain", ["--version"]);
