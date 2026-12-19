import { readFileSync } from "node:fs";
import { command, inspectPackage } from "./package-layout.mjs";

if (process.platform !== "darwin") {
  throw new Error("Verify release artifacts on macOS.");
}
if (process.env.CHAIN_PUBLISH_APPROVED !== "1") {
  throw new Error("Publish only through the reviewed manual workflow.");
}
const { manifest, bundle, binary, tui } = inspectPackage();
const signature = command("/usr/bin/codesign", [
  "--display",
  "--verbose=4",
  bundle,
]);
if (
  !(
    signature.stderr.includes("Authority=Developer ID Application:") &&
    /flags=.*\(.*runtime.*\)/u.test(signature.stderr)
  )
) {
  throw new Error(
    "Release requires Developer ID signing and hardened runtime."
  );
}
command("/usr/bin/codesign", ["--verify", "--strict", bundle]);
command("/usr/bin/python3", ["scripts/verify-bundle.py", "--release", bundle]);
// Validate the ticket attached to this exact bundle. Environment assertions are not evidence.
command("/usr/bin/xcrun", ["stapler", "validate", bundle]);
const assessment = command("/usr/sbin/spctl", [
  "--assess",
  "--type",
  "execute",
  "--verbose=2",
  bundle,
]);
if (!assessment.stderr.includes("source=Notarized Developer ID")) {
  throw new Error(
    "Gatekeeper did not recognize a notarized Developer ID bundle."
  );
}
for (const executable of [binary, tui]) {
  const architectures = new Set(
    command("/usr/bin/lipo", ["-archs", executable]).stdout.trim().split(/\s+/u)
  );
  if (!(architectures.has("arm64") && architectures.has("x86_64"))) {
    throw new Error("Both release executables must be universal.");
  }
}
if (command(binary, ["--version"]).stdout.trim() !== manifest.version) {
  throw new Error("Native/npm versions differ.");
}
const lock = JSON.parse(readFileSync("package-lock.json", "utf8"));
if (
  Object.entries(lock.packages).some(([path, pkg]) => path && !pkg.integrity)
) {
  throw new Error(
    "All registry dependencies require integrity before publication."
  );
}
console.log(
  "Local bundle signature, profile, notarization ticket and version checks passed. Clean-Mac installation and release approval remain separate gates."
);
