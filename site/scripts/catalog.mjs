import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const source = join(
  process.argv[2] ?? "..",
  "rust/chain-engine/src/cli/catalog.rs"
);
const hash = (paths) => {
  const digest = createHash("sha256");
  for (const file of paths) {
    digest.update(readFileSync(file));
  }
  return digest.digest("hex");
};
const dir = "content/docs/cli";
const generator = "scripts/catalog.rs";
const pin = "scripts/catalog.sha256";
const referenceHash = () =>
  hash([
    generator,
    ...readdirSync(dir)
      .sort()
      .filter((name) => name.endsWith(".mdx") && name !== "index.mdx")
      .map((name) => join(dir, name)),
  ]);

// The site can preview a newer local CLI without publishing its native branch.
// Only the exact pre-vaults catalog uses the snapshot. Regenerate as usual as
// soon as the checkout includes a newer table.
if (
  hash([source]) ===
  "1eb3077c1f2d707642810eb12c8998915583b8598ca4db5ff3c452902672ba39"
) {
  assert.equal(
    referenceHash(),
    readFileSync(pin, "utf8").trim(),
    "Regenerate with npm run catalog -- /path/to/current/core"
  );
  console.log("Verified the pinned developer preview reference.");
} else {
  const lib = "node_modules/.bin/libcatalog.rlib";
  const bin = "node_modules/.bin/chain-catalog";
  execFileSync("rustc", [
    "--edition",
    "2021",
    "--crate-type",
    "lib",
    source,
    "-o",
    lib,
  ]);
  execFileSync("rustc", [
    "--edition",
    "2021",
    generator,
    "--extern",
    `catalog=${lib}`,
    "-o",
    bin,
  ]);
  execFileSync(bin, { stdio: "inherit" });
  writeFileSync(pin, `${referenceHash()}\n`);
}
