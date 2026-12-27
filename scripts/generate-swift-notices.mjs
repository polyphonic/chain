import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, relative } from "node:path";

const [, , root] = process.argv;
if (!root) {
  throw new Error(
    "Pass the SwiftPM checkouts directory for the reviewed build."
  );
}
const { pins } = JSON.parse(readFileSync("Package.resolved", "utf8"));
const licenseName = /^(?:LICENSE|LICENCE|COPYING|NOTICE)(?:[._-].*)?$/iu;
const sections = [
  "Chain Swift dependency notices\nGenerated from the pinned SwiftPM checkouts. Original license texts follow.\n",
];
function visit(directory, callback) {
  for (const entry of readdirSync(directory, { withFileTypes: true }).sort(
    (a, b) => a.name.localeCompare(b.name)
  )) {
    if (entry.name.startsWith(".")) {
      continue;
    }
    const path = join(directory, entry.name);
    if (entry.isDirectory()) {
      visit(path, callback);
    } else if (entry.isFile()) {
      callback(path, entry.name);
    }
  }
}
for (const pin of pins) {
  const directory = join(root, pin.identity);
  sections.push(
    `\n${pin.identity} ${pin.state.version} (${pin.state.revision})\n${pin.location}\n`
  );
  let licenses = 0;
  visit(directory, (path, name) => {
    if (licenseName.test(name)) {
      licenses += 1;
      sections.push(
        `\n--- ${pin.identity}/${relative(directory, path)} ---\n${readFileSync(path, "utf8")}\n`
      );
    }
  });
  if (!licenses) {
    throw new Error(`Missing license for ${pin.identity}`);
  }
}
sections.push(`
EFF Long Wordlist © 2016 Electronic Frontier Foundation, Joseph Bonneau
https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt
Licensed under Creative Commons Attribution 3.0 United States
https://creativecommons.org/licenses/by/3.0/us/
Adaptation: dice indices removed; words embedded in core/crates/chain-engine/src/passphrase-words.txt.
`);
// The Rust engine supplies the English list. Swift and Rust tests share the public vectors.
sections.push(`

BIP-39 English wordlist and public mnemonic test vectors
=======================================================
Source: https://github.com/trezor/python-mnemonic/tree/b57a5ad77a981e743f4167ab2f7927a55c1e82a8
The wordlist matches the pinned bitcoin/bips definition byte-for-byte.

The MIT License (MIT)

Copyright (c) 2013-2016 Pavol Rusnak

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
`);
writeFileSync(
  "THIRD_PARTY_NOTICES.txt",
  sections
    .join("")
    .split("\n")
    .map((line) => line.trimEnd())
    .join("\n")
);
