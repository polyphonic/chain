import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { page, release } from "./releases.mjs";
import { checkRelease, render } from "./review.mjs";

const entry = {
  version: "0.5.0-beta.2",
  status: "reviewed",
  build: 15,
  title: "Open the right vault",
  paragraphs: [
    "The library remembers the vault you selected when you close the terminal.",
  ],
};
const sha = "a".repeat(64);
const windows = "c".repeat(64);
const source = "b".repeat(64);
const author = { login: "maintainer" };

test("only published entries reach the public site", () => {
  const text = page([
    {
      ...entry,
      version: "0.5.0-beta.1",
      status: "released",
      title: "Previous version",
    },
    entry,
  ]);
  assert.ok(text.includes("Previous version"));
  assert.ok(!(text.includes(entry.title) || text.includes(entry.version)));
  assert.throws(() =>
    release.parse({ ...entry, title: "build(cli): update 7bca2a2" })
  );
  assert.throws(() =>
    release.parse({ ...entry, paragraphs: ["fix: repair startup"] })
  );
});

test("the signed tag binds all three archives to the reviewed copy, title, publisher and exact assets", () => {
  const { body, tag, names, title } = render(entry, sha, source, windows);
  assert.ok(body.includes(entry.paragraphs[0]));
  assert.ok(tag.includes(source) && tag.includes(sha));
  const remote = {
    name: title,
    body,
    tag_name: `v${entry.version}`,
    prerelease: true,
    draft: false,
    immutable: true,
    author,
    assets: names.map((name) => ({
      name,
      uploader: author,
      state: "uploaded",
    })),
  };
  const verify = (changes, message = tag) =>
    checkRelease(
      entry,
      sha,
      source,
      windows,
      { ...remote, ...changes },
      message,
      author.login
    );
  verify({});
  assert.equal(names.length, 6);
  assert.ok(tag.includes(`${windows}  chain-${entry.version}-windows-x64.zip`));
  assert.throws(() => verify({}, tag.replace(windows, sha)));
  for (const changes of [
    { name: "Other" },
    { author: { login: "other" } },
    { prerelease: false },
    { draft: true },
    { immutable: false },
    { immutable: undefined },
    { body: "Wrong notes" },
    { assets: remote.assets.slice(1) },
    {
      assets: remote.assets.map((asset) => ({
        ...asset,
        uploader: { login: "other" },
      })),
    },
  ]) {
    assert.throws(() => verify(changes));
  }
  assert.throws(() => verify({}, tag.replace(source, sha)));
  assert.throws(() => render({ ...entry, status: "preview" }, sha, source, windows));
});

test("sign-off shows the notes before staging and rejects a reused Apple build", (ctx) => {
  const root = mkdtempSync(join(tmpdir(), "chain-review-"));
  ctx.after(() => rmSync(root, { recursive: true, force: true }));
  const cwd = join(root, "site");
  for (const folder of [
    "scripts",
    "site/releases",
    ".claude-plugin",
    ".cursor-plugin",
  ]) {
    mkdirSync(join(root, folder), { recursive: true });
  }
  const { version } = entry;
  const json = (file, data) =>
    writeFileSync(join(root, file), JSON.stringify(data));
  json("package.json", { version, publishConfig: { tag: "latest" } });
  for (const plugin of [".claude-plugin", ".cursor-plugin"]) {
    json(`${plugin}/plugin.json`, { version });
  }
  json(`site/releases/${version}.json`, entry);
  json("site/releases/0.5.0-beta.1.json", {
    ...entry,
    version: "0.5.0-beta.1",
    status: "released",
    build: 14,
  });
  const build = join(root, "scripts/build-signed.py");
  for (const suffix of [".tgz", "-source.tar.gz", "-windows-x64.zip"]) {
    writeFileSync(
      join(root, `chain-${version}${suffix}`),
      `test fixture ${suffix}`
    );
  }
  const run = () =>
    execFileSync(
      process.execPath,
      [join(import.meta.dirname, "review.mjs"), "prepare", root],
      { cwd, encoding: "utf8", stdio: "pipe" }
    );
  writeFileSync(build, "BUNDLE_BUILD = '14'");
  assert.throws(run);
  writeFileSync(build, "BUNDLE_BUILD = '15'");
  assert.ok(run().includes(entry.paragraphs[0]));
  assert.ok(run().includes("Apple build 15"));
  assert.ok(
    readFileSync(join(root, "release.md"), "utf8").includes(entry.title)
  );
  assert.ok(
    readFileSync(join(root, "tag.txt"), "utf8").includes(
      `chain-${version}-source.tar.gz`
    )
  );
  writeFileSync(join(root, `chain-${version}.tgz`), "changed fixture");
  assert.throws(run);
});
