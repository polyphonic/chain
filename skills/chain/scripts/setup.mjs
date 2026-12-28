#!/usr/bin/env node
import { execFileSync } from "node:child_process";
import { lstatSync, mkdirSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { parseArgs } from "node:util";

const { values } = parseArgs({
  options: {
    client: { type: "string" },
    agent: { type: "string" },
    vault: { type: "string" },
    db: { type: "string" },
    "no-prompt": { type: "boolean" },
    write: { type: "boolean" },
  },
});
const home = homedir();
const targets = new Map([
  ["opencode", join(home, ".config/opencode/opencode.json")],
  ["hermes", join(home, ".hermes/config.yaml")],
  [
    "claude",
    join(home, "Library/Application Support/Claude/claude_desktop_config.json"),
  ],
  ["cursor", join(home, ".cursor/mcp.json")],
  ["vscode", join(home, "Library/Application Support/Code/User/mcp.json")],
]);
const target = targets.get(values.client);
if (!(target && values.agent) || !!values.vault === !!values.db) {
  console.error(
    "Choose --client opencode|hermes|claude|cursor|vscode, --agent NAME and either --vault UUID|ALIAS or --db UUID|ALIAS. Run chain vault list for local aliases."
  );
  process.exit(2);
}
const args = [
  "agent",
  "config",
  "--client",
  values.client,
  "--agent",
  values.agent,
  ...(values.vault ? ["--vault", values.vault] : ["--db", values.db]),
];
if (values["no-prompt"]) {
  args.push("--no-prompt");
}
let config;
try {
  config = JSON.parse(
    execFileSync("chain", args, {
      encoding: "utf8",
      timeout: 10_000,
      stdio: ["ignore", "pipe", "inherit"],
    })
  );
} catch (error) {
  console.error(
    error.code === "ENOENT"
      ? "Install the Chain CLI and check that chain is on PATH."
      : "Setup stopped. Check chain vault list and chain help agent config."
  );
  process.exit(1);
}
// A JSON document is also valid YAML. Never parse or re-serialize the owner's settings.
const json = `${JSON.stringify(config, null, 2)}\n`;
if (values.write) {
  try {
    for (
      let current = dirname(target);
      current !== resolve(home);
      current = dirname(current)
    ) {
      if (
        dirname(current) === current ||
        lstatSync(current, { throwIfNoEntry: false })?.isSymbolicLink()
      ) {
        throw new Error("unsafe destination");
      }
    }
    if (
      values.client === "opencode" &&
      lstatSync(`${target}c`, { throwIfNoEntry: false })
    ) {
      throw new Error("existing JSONC settings");
    }
    mkdirSync(dirname(target), { mode: 0o700, recursive: true });
    writeFileSync(target, json, { flag: "wx", mode: 0o600 });
    console.log(`Created ${target}`);
  } catch {
    console.error(
      `Could not create ${target}. Run without --write and merge the preview into your existing settings.`
    );
    process.exitCode = 1;
  }
} else {
  console.error(`Preview: ${target}`);
  process.stdout.write(json);
}
