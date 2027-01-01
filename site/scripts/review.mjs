import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { entries, manifest, release } from "./releases.mjs";

const appleBuild = /^BUNDLE_BUILD = '(?<build>[1-9]\d*)'$/mu;
const digest = /^[a-f0-9]{64}$/u;
const allowed = /^(?:0\.5\.0-beta\.[1-9]\d*|1\.0\.1)$/u;

export function render(item, installer, source, windows) {
  const { version, title: heading, paragraphs, status } = release.parse(item);
  assert.equal(
    status,
    "reviewed",
    "Review the draft before signing; never re-stage a released version."
  );
  assert.match(version, allowed);
  assert.match(installer, digest);
  assert.match(source, digest);
  assert.match(windows, digest);
  const title = `Chain CLI ${version}`;
  const names = [
    `chain-${version}.tgz`,
    `chain-${version}-source.tar.gz`,
    `chain-${version}-windows-x64.zip`,
    "SHA256SUMS",
    "SHA256SUMS.asc",
    "SHA256SUMS.ml-dsa-87",
  ];
  const tag = `${title}\n\n${installer}  ${names[0]}\n${source}  ${names[1]}\n${windows}  ${names[2]}`;
  const body = `## ${heading}\n\n${paragraphs.join("\n\n")}\n\nApple build ${item.build} · [Installation](https://chainpass.dev/docs/guide) · [Verify the installer](https://github.com/polyphonic/chain/blob/v${version}/docs/release-keys.md) · [Rebuild from source](https://github.com/polyphonic/chain/blob/v${version}/docs/rebuilding.md)\n\nThe signed tag records all three SHA-256 digests. Both signatures cover the macOS package, source archive and Windows ZIP.\n\n\`\`\`text\n${tag.split("\n\n")[1]}\n\`\`\``;
  return { title, names, tag, body };
}

export function checkRelease(
  item,
  installer,
  source,
  windows,
  remote,
  message,
  publisher
) {
  const { title, names, tag, body } = render(item, installer, source, windows);
  assert.ok(publisher);
  assert.equal(remote.author.login, publisher);
  assert.equal(remote.draft, false);
  assert.equal(
    remote.immutable,
    true,
    "Release assets must be immutable before staging"
  );
  assert.equal(remote.prerelease, item.version.includes("-beta."));
  assert.equal(remote.tag_name, `v${item.version}`);
  assert.equal(remote.name, title);
  assert.equal(remote.body.replaceAll("\r\n", "\n").trim(), body);
  assert.equal(message.trim(), tag);
  const files = remote.assets.map(({ name, state, uploader }) => {
    assert.equal(uploader.login, publisher);
    assert.equal(state, "uploaded");
    return name;
  });
  assert.deepEqual(files.sort(), names.sort());
}

function sha(file) {
  return createHash("sha256").update(readFileSync(file)).digest("hex");
}

function preserve(file, text) {
  try {
    writeFileSync(file, `${text}\n`, { flag: "wx" });
  } catch (error) {
    if (error.code !== "EEXIST") {
      throw error;
    }
    assert.equal(
      readFileSync(file, "utf8"),
      `${text}\n`,
      "Review output changed. Use a fresh directory."
    );
  }
}

function review([mode, dir, metadata, annotation]) {
  const { version } = manifest;
  const all = entries();
  const item = all.find((entry) => entry.version === version);
  assert.ok(item, `Missing site/releases/${version}.json`);
  assert.equal(manifest.publishConfig.tag, "latest");
  const configured = appleBuild.exec(
    readFileSync("../scripts/build-signed.py", "utf8")
  );
  assert.equal(
    item.build,
    Number(configured?.groups.build),
    "Check the Apple build against the reviewed notes"
  );
  for (const previous of all.filter((note) => note.status === "released")) {
    assert.ok(
      item.build > previous.build,
      "Increment the Apple build before signing"
    );
  }
  for (const plugin of [".claude-plugin", ".cursor-plugin"]) {
    assert.equal(
      JSON.parse(readFileSync(`../${plugin}/plugin.json`, "utf8")).version,
      version
    );
  }
  const installer = sha(join(dir, `chain-${version}.tgz`));
  const source = sha(join(dir, `chain-${version}-source.tar.gz`));
  const windows = sha(join(dir, `chain-${version}-windows-x64.zip`));
  const { tag, body, title } = render(item, installer, source, windows);
  if (mode === "check") {
    checkRelease(
      item,
      installer,
      source,
      windows,
      JSON.parse(readFileSync(metadata, "utf8")),
      readFileSync(annotation, "utf8"),
      process.env.RELEASE_OPERATOR
    );
  } else {
    assert.equal(mode, "prepare");
    preserve(join(dir, "tag.txt"), tag);
    preserve(join(dir, "release.md"), body);
  }
  console.log(`# ${title}\n\n${body}`);
}

if (import.meta.main) {
  review(process.argv.slice(2));
}
