import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";
import {
  changes,
  generateDraft,
  previousTag,
  reference,
  validate,
} from "./draft.mjs";
import { entries, manifest, page } from "./releases.mjs";

const root = "content/docs/";
const files = readdirSync(root, { recursive: true }).filter((name) =>
  name.endsWith(".mdx")
);
const indexPattern = /\/index$/u;
const linkPattern = /\]\((?<target>[^)]+)\)/gu;
const routes = new Map(
  files.map((file) => [
    `/docs/${file.slice(0, -4)}`.replace(indexPattern, ""),
    readFileSync(root + file, "utf8"),
  ])
);

test("every guide has metadata and resolves its internal links", () => {
  for (const [path, text] of routes) {
    assert.ok(
      text.startsWith("---\ntitle: ") && text.includes("\ndescription: "),
      path
    );
    for (const { groups } of text.matchAll(linkPattern)) {
      const url = new URL(groups.target, `https://chainpass.dev${path}`);
      if (url.hostname === "chainpass.dev") {
        assert.ok(routes.has(url.pathname), `${path} links to ${url.pathname}`);
      }
    }
  }
});

test("all four section roots and three server tools have references", () => {
  for (const name of ["guide", "cli", "tui", "mcp"]) {
    assert.ok(routes.has(`/docs/${name}`));
  }
  for (const tool of ["chain_read", "chain_list", "chain_audit"]) {
    assert.ok(routes.get("/docs/mcp/tools").includes(`## ${tool}`));
  }
});

test("the reference covers both vault types and scoped client setup", () => {
  const db = routes.get("/docs/cli/db");
  const grants = routes.get("/docs/cli/grants");
  assert.ok(db.includes("## chain db edit"));
  assert.ok(db.includes("## chain db merge"));
  assert.ok(grants.includes("## chain agent access"));
  assert.ok(grants.includes("## chain agent config"));
  assert.ok(grants.includes("## chain agent monitor"));
  assert.ok(routes.get("/docs/cli/portable").includes("chain mcp --db UUID"));
  assert.ok(
    !(routes.has("/docs/cli/files") || routes.has("/docs/cli/projects"))
  );
});

test("the MCP walkthrough checks access and negotiates the scoped profile", () => {
  const setup = routes.get("/docs/mcp");
  for (const selector of ["--device", "--vault UUID", "--db UUID"]) {
    assert.ok(setup.includes(`chain agent access status ${selector}`));
  }
  const protocol = routes.get("/docs/mcp/protocol");
  const jsonBlock = /^```json\n(?<block>[^`]+)\n```/gmu;
  const frames = [...protocol.matchAll(jsonBlock)].flatMap(({ groups }) =>
    groups.block.split("\n").map((line) => JSON.parse(line))
  );
  const initialize = frames.find((frame) => frame.method === "initialize");
  assert.equal(initialize.params.protocolVersion, "2025-11-25");
  const profile = frames.find((frame) => frame.experimental);
  assert.deepEqual(profile, {
    experimental: { "chain/scoped-read": { version: "1" } },
  });
});

test("installation and the agent skill use the same package commands", () => {
  const setup = routes.get("/docs/guide");
  const skill = readFileSync("skills/chain-setup/SKILL.md", "utf8");
  for (const command of [
    "npm install -g chain",
    "brew install polyphonic/tap/chain",
    "chain --version",
    "chain tui --demo",
  ]) {
    assert.ok(setup.includes(command) && skill.includes(command), command);
  }
});

test("release notes track the repository package and reviewed entries", () => {
  assert.equal(routes.get("/docs/guide/releases"), page());
  const latest = entries().find((item) => item.status === "released");
  assert.ok(page().includes(`${manifest.name}@${latest.version}`));
});

test("release range includes changes after the last tag even before a version bump", () => {
  const tags = [
    "v0.5.0-beta.2",
    "v0.5.0",
    "v0.5.0-beta.11",
    "ios-v1.2.3",
    "vnot-a-version",
  ];
  assert.equal(previousTag(tags, []), "v0.5.0");
  assert.equal(previousTag(tags, ["v0.5.0"]), "v0.5.0-beta.11");
  assert.equal(previousTag([], []), undefined);
});

test("only affected components provide product examples", () => {
  const help = reference([{ areas: ["MCP"] }]);
  assert.deepEqual(Object.keys(help), ["MCP"]);
  assert.ok(help.MCP.includes("chain grant preview"));
});

test("extract product context without filenames, trailers or unrelated edits", () => {
  const rows = changes(
    "\x1efeat(cli)!: inspect fields\x1fRead a single label.\nSigned-off-by: Person <user@example.com>\nsecret=fixture\x1fapple/Sources/ChainCLI/example.swift\n\x1efix(site): mobile layout\x1f\x1fsite/app/page.tsx"
  );
  assert.deepEqual(rows, [
    {
      kind: "feat",
      breaking: true,
      change: "inspect fields",
      detail: "Read a single label.",
      areas: ["Mac CLI"],
    },
  ]);
});

test("reject copied subjects, IDs, markup and model-controlled publication", () => {
  const facts = [{ change: "inspect fields by name" }];
  const sample = {
    title: "Check a label before reading",
    paragraphs: ["Pick a field to see its name before you reveal the value."],
  };
  assert.equal(validate(sample, facts).status, "preview");
  for (const title of [
    "Inspect fields by name.",
    "feat(cli): type a field",
    "Update 0a6cef52",
    "Try <Widget/>",
    "import example from 'bad'",
  ]) {
    assert.throws(() => validate({ ...sample, title }, facts));
  }
  assert.throws(() => validate({ ...sample, status: "released" }, facts));
  assert.throws(() =>
    validate(sample, [{ ...facts[0], detail: sample.paragraphs[0] }])
  );
});

test("retry rejected drafts once and validate cleaned command examples", async () => {
  const facts = [{ change: "find a command", areas: ["command line"] }];
  const bad = { title: "Find a command", paragraphs: ["Read the help."] };
  const good = {
    title: "Look up a task",
    paragraphs: ["Run `chain menu` to browse commands."],
  };
  const outputs = [bad, good];
  const result = await generateDraft(facts, () =>
    Promise.resolve({ output: outputs.shift() })
  );
  assert.deepEqual(result.paragraphs, ["Run chain menu to browse commands."]);
  let attempts = 0;
  await assert.rejects(
    generateDraft(facts, () => {
      attempts += 1;
      return Promise.resolve({ output: bad });
    })
  );
  assert.equal(attempts, 2);
});

test("keep original paragraphs when a draft quotes a source description", async () => {
  const change = "unlock existing vaults with a key file alone";
  const facts = [{ change, areas: ["KeePass"] }];
  const paragraph = "Choose your key file when you open the KeePass database.";
  const output = {
    title: "Open KeePass with a key file",
    paragraphs: [`You can now ${change}.`, paragraph],
  };
  let calls = 0;
  const generate = () => {
    calls += 1;
    return Promise.resolve({ output });
  };
  const warnings = [];
  const entry = await generateDraft(facts, generate, (msg) =>
    warnings.push(msg)
  );
  assert.equal(calls, 1);
  assert.deepEqual(entry.paragraphs, [paragraph]);
  assert.equal(entry.status, "preview");
  assert.equal(warnings.length, 1);
  assert.ok(!warnings[0].includes(change));
  await assert.rejects(
    generateDraft([{ ...facts[0], breaking: true }], generate),
    { name: "CopiedTextError" }
  );
});

test("retry with a specific correction and never reuse rejected text", async () => {
  const change = "verify and rotate local KeePass snapshots";
  const facts = [{ change, areas: ["KeePass"] }];
  const requests = [];
  const result = await generateDraft(facts, (request) => {
    requests.push(request);
    return Promise.resolve({
      output: {
        title: "Recover a KeePass database",
        paragraphs: [
          requests.length === 1
            ? `Rejected wording: ${change}.`
            : "Chain checks your local snapshots before rotating them.",
        ],
      },
    });
  });
  assert.equal(requests.length, 2);
  assert.ok(requests[1].system.includes("source description 1"));
  assert.ok(!JSON.stringify(requests[1]).includes("Rejected wording"));
  assert.equal(result.status, "preview");
});
