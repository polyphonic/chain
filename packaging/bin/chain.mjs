#!/usr/bin/env node
import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";

if (process.platform !== "darwin" || process.arch !== "arm64") {
  console.error("Chain requires an Apple silicon Mac and arm64 Node.js.");
  process.exit(1);
}
const binary = fileURLToPath(
  new URL("../../dist/Chain.app/Contents/MacOS/chain", import.meta.url)
);
if (!existsSync(binary)) {
  console.error(
    "Chain’s app bundle is missing. Reinstall a complete Chain package. Source builds require the bundle preparation step."
  );
  process.exit(1);
}
const child = spawn(binary, process.argv.slice(2), { stdio: "inherit" });
for (const signal of ["SIGINT", "SIGTERM", "SIGHUP"]) {
  process.on(signal, () => child.kill(signal));
}
child.on("error", () => {
  console.error("Could not start Chain native binary.");
  process.exitCode = 1;
});
child.on("exit", (code, signal) => {
  process.exitCode = code ?? (signal === "SIGINT" ? 130 : 1);
});
