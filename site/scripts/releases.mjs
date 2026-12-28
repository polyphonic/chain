import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import semver from "semver";
import { z } from "zod";

const forbidden =
  /[<>{}[\]`*#\p{Cc}\p{Cf}—–]|https?:|(?:^|\s)[a-f0-9]{7,40}\b|\b(?:feat|fix|chore|perf|revert|build|ci|docs|test|refactor|style)(?:\([^)]*\))?!?:|pull request|commit\b|^(?:import|export)\s/iu;
const prose = z
  .string()
  .trim()
  .min(8)
  .max(640)
  .refine((text) => !forbidden.test(text), "Use plain user-facing prose");
export const notes = z
  .object({
    title: prose.max(90),
    paragraphs: z.array(prose).min(1).max(5),
  })
  .strict();
export const release = notes.extend({
  version: z.string().refine((value) => semver.valid(value) === value),
  status: z.enum(["preview", "reviewed", "released"]),
  build: z.number().int().positive().optional(),
});

export const manifest = JSON.parse(readFileSync("../package.json", "utf8"));
export function entries() {
  const files = readdirSync("releases")
    .filter((file) => file.endsWith(".json"))
    .sort((a, b) => semver.rcompare(a.slice(0, -5), b.slice(0, -5)));
  return files.map((file) => {
    const entry = release.parse(
      JSON.parse(readFileSync(join("releases", file), "utf8"))
    );
    if (entry.status !== "preview" && !entry.build) {
      throw new Error(
        "Reviewed and released entries require an Apple build number"
      );
    }
    if (`${entry.version}.json` !== file) {
      throw new Error("Release filename must match version");
    }
    return entry;
  });
}

export function page(all = entries()) {
  const published = all.filter((item) => item.status === "released");
  if (!published.length) {
    throw new Error("No published CLI notes");
  }
  const sections = published.map(({ title, version, paragraphs }) => {
    const links = `[GitHub release](https://github.com/polyphonic/chain/releases/tag/v${version}) · [npm package](https://www.npmjs.com/package/chain/v/${version})`;
    const evidence =
      version === "0.5.0-beta.1"
        ? " · [Verify both downloads](https://github.com/polyphonic/chain/blob/b9348372636cd8cf3905ef25924edcfc0fe850b8/docs/release-evidence/v0.5.0-beta.1.md)"
        : "";
    return `## ${version}: ${title}\n\n${paragraphs.join("\n\n")}\n\n${links}${evidence}`;
  });
  return `---
title: Release notes
description: Changes to the Chain CLI, terminal library and local MCP server.
---

Package: \`${manifest.name}@${published[0].version}\`. Check [installation and availability](/docs/guide) before choosing a package manager. [View the repository](https://github.com/polyphonic/chain).

${sections.join("\n\n")}

## Related guides

- [Find a command](/docs/cli)
- [Terminal shortcuts](/docs/tui)
- [Connect an agent](/docs/mcp)
`;
}

if (import.meta.main) {
  const all = entries();
  writeFileSync("content/docs/guide/releases.mdx", page(all));
  writeFileSync(
    "public/latest.json",
    JSON.stringify({
      version: all.find((entry) => entry.status === "released").version,
    })
  );
}
