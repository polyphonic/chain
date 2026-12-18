import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import semver from "semver";
import { z } from "zod";

const forbidden =
  /[<>{}[\]`*#\n\r—–]|https?:|(?:^|\s)[a-f0-9]{7,40}\b|(?:feat|fix|chore|perf|revert)\(.*?\):|pull request|commit\b|^(?:import|export)\s/iu;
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
  status: z.enum(["preview", "released"]),
});

export const manifest = JSON.parse(readFileSync("../package.json", "utf8"));
export function page() {
  const files = readdirSync("releases")
    .filter((file) => file.endsWith(".json"))
    .sort((a, b) => semver.rcompare(a.slice(0, -5), b.slice(0, -5)));
  const entries = files.map((file) => {
    const entry = release.parse(
      JSON.parse(readFileSync(join("releases", file), "utf8"))
    );
    if (`${entry.version}.json` !== file) {
      throw new Error("Release filename must match version");
    }
    const { title, version, status, paragraphs } = entry;
    const links =
      status === "released"
        ? `[GitHub release](https://github.com/polyphonic/chain/releases/tag/v${version}) · [npm package](https://www.npmjs.com/package/chain/v/${version})`
        : "Developer preview. This version is available in source only.";
    return `## ${version}: ${title}\n\n${links}\n\n${paragraphs.join("\n\n")}`;
  });
  return `---
title: Release notes
description: Changes to the Chain CLI, terminal library and local MCP server.
---

The source package is \`${manifest.name}@${manifest.version}\`. Check the [installation guide](/docs/guide) before choosing a package manager. [View the repository](https://github.com/polyphonic/chain).

${entries.join("\n\n")}

## Related guides

- [Find a command](/docs/cli)
- [Terminal shortcuts](/docs/tui)
- [Connect an agent](/docs/mcp)
`;
}

if (import.meta.main) {
  writeFileSync("content/docs/guide/releases.mdx", page());
}
