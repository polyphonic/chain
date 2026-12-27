import { execFileSync } from "node:child_process";

// Compile the checkout's help tables without building or launching a vault client.
const lib = "node_modules/.bin/libcatalog.rlib";
const bin = "node_modules/.bin/chain-catalog";
execFileSync("rustc", [
  "--edition",
  "2021",
  "--crate-type",
  "lib",
  "../core/crates/chain-engine/src/cli/catalog.rs",
  "-o",
  lib,
]);
execFileSync("rustc", [
  "--edition",
  "2021",
  "scripts/catalog.rs",
  "--extern",
  `catalog=${lib}`,
  "-o",
  bin,
]);
execFileSync(bin, { stdio: "inherit" });
