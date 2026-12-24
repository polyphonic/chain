import { spawnSync } from "node:child_process";
import { lstatSync, readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";

export const bundlePath = "dist/Chain.app";
export const executablePath = `${bundlePath}/Contents/MacOS/chain`;
const tuiPath = "Contents/MacOS/chain-tui";
const buildNumber = /^[0-9]+(?:\.[0-9]+){0,2}$/u;
const identifier = /^[A-Za-z0-9_.-]{1,256}$/u;

export function command(file, args, options = {}) {
  const result = spawnSync(file, args, {
    encoding: "utf8",
    timeout: 30_000,
    maxBuffer: 1024 * 1024,
    ...options,
  });
  if (result.error || result.status !== 0) {
    throw new Error(`Package verification failed: ${file}`);
  }
  return result;
}

export function inspectPackage(root = process.cwd()) {
  const manifest = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
  for (const field of [
    "dependencies",
    "optionalDependencies",
    "peerDependencies",
    "bundleDependencies",
    "bundledDependencies",
  ]) {
    if (manifest[field] === true || Object.keys(manifest[field] ?? {}).length) {
      throw new Error("The native CLI cannot ship npm runtime dependencies.");
    }
  }
  if (lstatSync(join(root, "dist")).isSymbolicLink()) {
    throw new Error("Package dist directory must not be a symbolic link.");
  }
  const bundle = resolve(root, bundlePath);
  const allowed = new Set([
    "Contents/Info.plist",
    "Contents/PkgInfo",
    "Contents/MacOS/chain",
    tuiPath,
    "Contents/Resources/Chain.icns",
    "Contents/embedded.provisionprofile",
    "Contents/_CodeSignature/CodeResources",
    "Contents/CodeResources",
  ]);
  const directories = new Set([
    "",
    "Contents",
    "Contents/MacOS",
    "Contents/Resources",
    "Contents/_CodeSignature",
  ]);
  const found = new Set();
  function walk(relative) {
    const path = join(bundle, relative),
      stat = lstatSync(path);
    if (stat.isSymbolicLink()) {
      throw new Error("Package bundle must not contain symbolic links.");
    }
    if (stat.isDirectory()) {
      if (!directories.has(relative)) {
        throw new Error("Unexpected bundle directory.");
      }
      for (const name of readdirSync(path)) {
        walk(relative ? `${relative}/${name}` : name);
      }
    } else {
      if (!(stat.isFile() && allowed.has(relative)) || stat.size === 0) {
        throw new Error("Unexpected or empty bundle file.");
      }
      found.add(relative);
    }
  }
  walk("");
  for (const file of [
    "Contents/Info.plist",
    "Contents/MacOS/chain",
    tuiPath,
    "Contents/embedded.provisionprofile",
  ]) {
    if (!found.has(file)) {
      throw new Error(`Required bundle file missing: ${file}`);
    }
  }
  const info = JSON.parse(
    command("/usr/bin/plutil", [
      "-convert",
      "json",
      "-o",
      "-",
      join(bundle, "Contents/Info.plist"),
    ]).stdout
  );
  const [coreVersion] = manifest.version.split("-");
  if (
    info.CFBundleExecutable !== "chain" ||
    info.CFBundlePackageType !== "APPL" ||
    info.ChainVersion !== manifest.version ||
    info.CFBundleShortVersionString !== coreVersion ||
    !buildNumber.test(info.CFBundleVersion ?? "") ||
    ![
      info.CFBundleIdentifier,
      info.ChainKeychainAccessGroup,
      info.ChainKeychainNamespace,
    ].every((value) => typeof value === "string" && identifier.test(value))
  ) {
    throw new Error("Bundle identity or version is missing or inconsistent.");
  }
  const binary = resolve(root, executablePath);
  const tui = join(bundle, tuiPath);
  // biome-ignore lint/suspicious/noBitwiseOperators: npm preserves POSIX execute bits in the tarball.
  if (![binary, tui].every((path) => lstatSync(path).mode & 0o111)) {
    throw new Error("Bundle executable is not executable.");
  }
  return { manifest, bundle, binary, tui, info };
}
