import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import {
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { provider, seal, unseal } from "./document.mjs";

const { parseSync } = createRequire(import.meta.url)("@dotenvx/primitives");
const cli = fileURLToPath(new URL("./chain-dotenvx.mjs", import.meta.url));
const source = Buffer.from(
  '# private comment\r\nexport DEMO="synthetic # café"\r\nEMPTY=\r\n'
);
const master = "synthetic-test-only-password";
const name = ".env.production";
const noDocument = /No document save/u;
const partial = /Saved key item [a-f0-9-]{36}/iu;

function sandbox(t) {
  const cwd = mkdtempSync(join(tmpdir(), "chain-dotenvx-"));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  return {
    cwd,
    timeout: 30_000,
    env: {
      PATH: process.env.PATH,
      HOME: cwd,
      CHAIN_HOME: join(cwd, "device"),
      CI: "1",
      DOTENVX_NO_KEYRING: "true",
    },
  };
}

test("upstream provider resolves only the selected document; exact source survives", () => {
  for (const file of [".env", name, ".env.dev-us", ".env.local.dev"]) {
    const { document, keys } = seal(file, source);
    for (const text of ["private comment", "synthetic", "DOTENV_PRIVATE_KEY"]) {
      assert.ok(!document.includes(text));
    }
    const find = provider(file, keys);
    assert.deepEqual(find("unrelated"), {});
    const result = parseSync(document.toString(), {
      fk: [],
      processEnv: {},
      provider: find,
    });
    assert.equal(result.errors.length, 0);
    assert.equal(result.parsed.DEMO, "synthetic # café");
    assert.equal(result.parsed.EMPTY, "");
    assert.ok(unseal(file, document, keys).equals(source));
  }
});

test("rejects substitutions, unsupported lines, changed ciphertext and mismatched keys", () => {
  for (const text of [
    "A=$HOME",
    "A=$(echo synthetic)",
    "A=`ignored`",
    "A=1\nA=2",
    'A="bad',
    "A=encrypted:already",
    "A=1\0",
    "# comment",
    "DOTENV_PRIVATE_KEY=x",
    `A=${"x".repeat(8192)}`,
  ]) {
    assert.throws(() => seal(name, Buffer.from(text)));
  }
  assert.throws(() => seal(".env.keys", source));
  assert.throws(() => seal(name, Buffer.from([0xff])));
  const { document, keys } = seal(name, source);
  const other = seal(name, Buffer.from("DEMO=other\n"));
  assert.throws(() => unseal(name, document, other.keys));
  assert.throws(() => unseal(".env", document, keys));
  assert.throws(() => unseal(name, document, Buffer.concat([keys, keys])));
  assert.throws(() =>
    unseal(name, Buffer.concat([document, Buffer.from("# "), keys]), keys)
  );
  assert.throws(() =>
    unseal(
      name,
      Buffer.from(document.toString().replace("DEMO=", "OTHER=")),
      keys
    )
  );
  assert.throws(() =>
    unseal(
      name,
      Buffer.from(document.toString().replace("encrypted:", "encrypted:AA")),
      keys
    )
  );
});

const upstream = process.env.CHAIN_DOTENVX_CLI;
test("dotenvx CLI decrypts a Chain document and Chain reads upstream output", {
  skip: !upstream,
}, (t) => {
  const options = sandbox(t);
  const file = join(options.cwd, name),
    key = join(options.cwd, ".env.keys");
  const pair = seal(name, source);
  writeFileSync(file, pair.document);
  writeFileSync(key, pair.keys, { mode: 0o600 });
  const result = spawnSync(upstream, ["get", "DEMO", "-f", name], options);
  assert.equal(result.status, 0);
  assert.equal(result.stdout.toString().trim(), "synthetic # café");
  rmSync(key);
  writeFileSync(file, "DEMO=synthetic\n");
  assert.equal(spawnSync(upstream, ["encrypt", "-f", name], options).status, 0);
  assert.equal(
    unseal(name, readFileSync(file), readFileSync(key)).toString(),
    "DEMO='synthetic'\n"
  );
});

const kdbx = process.env.CHAIN_KDBX_BINARY;
const keychain = process.env.CHAIN_ENV_FIXTURE;

function fixture(id, command) {
  assert.equal(
    spawnSync(keychain, ["--vault", id, command], { timeout: 30_000 }).status,
    0
  );
}

test("mixed custody: only the KeePass side receives master factors", {
  skip: !(kdbx && keychain),
}, (t) => {
  const options = sandbox(t);
  const apple = randomUUID();
  const db = join(options.cwd, "Mixed.kdbx");
  const file = join(options.cwd, name);
  const router = join(options.cwd, "mixed");
  fixture(apple, "fixture-init");
  t.after(() => fixture(apple, "fixture-cleanup"));
  const factors = { masterPassword: master };
  assert.equal(
    spawnSync(kdbx, ["kdbx", "create", db, "--stdin-json"], {
      ...options,
      input: JSON.stringify(factors),
    }).status,
    0
  );
  // Only the test fixture can receive Apple commands. Reject a master
  // password on its input, even if the fixture would ignore the extra data.
  writeFileSync(
    router,
    `#!/usr/bin/env node
const args = process.argv.slice(2);
const input = require('node:fs').readFileSync(0);
const portable = args[0] === "kdbx";
if (!portable && (args[0] !== "--vault" || args[1] !== ${JSON.stringify(apple)} || input.includes("masterPassword"))) process.exit(1);
const binary = portable ? ${JSON.stringify(kdbx)} : ${JSON.stringify(keychain)};
process.exit(require('node:child_process').spawnSync(binary, args, {input, stdio:['pipe','inherit','inherit']}).status ?? 1);
`,
    { mode: 0o700 }
  );
  writeFileSync(file, source);
  for (const keysInApple of [true, false]) {
    const selection = keysInApple
      ? ["--kdbx", db, "--keys-vault", apple]
      : ["--vault", apple, "--keys-kdbx", db];
    const side = keysInApple ? "vault" : "keys";
    const invoke = (args, request) =>
      spawnSync(
        process.execPath,
        [cli, "--chain", router, ...selection, ...args],
        {
          ...options,
          env: { ...options.env, CHAIN_TEST_SYNC_KEYS: "1" },
          input: JSON.stringify(request),
        }
      );
    const input = { [side]: factors };
    const save = invoke(
      ["encrypt", "--file", file, "--label", "Synthetic mixed"],
      input
    );
    assert.equal(save.status, 0);
    const { fileID, keyID } = JSON.parse(save.stdout);
    const reveal = ["r", fileID, keyID];
    const wrong = invoke(reveal, { vault: factors, keys: factors });
    assert.equal(wrong.status, 1);
    assert.equal(wrong.stdout.length, 0);
    const opened = invoke(reveal, input);
    assert.equal(opened.status, 0);
    assert.ok(opened.stdout.equals(source));
  }
});

for (const [backend, binary] of [
  ["KeePass", kdbx],
  ["Keychain fixture", keychain],
]) {
  test(`${backend}: independent custody, reopen, import, cancelled saves, key loss`, {
    skip: !binary,
  }, (t) => {
    const options = sandbox(t);
    const apple = backend === "Keychain fixture";
    const file = join(options.cwd, name),
      keys = join(options.cwd, ".env.keys");
    const vault = apple ? randomUUID() : join(options.cwd, "File.kdbx");
    const custody = apple ? randomUUID() : join(options.cwd, "Keys.kdbx");
    const factors = {
      vault: { masterPassword: master },
      keys: { masterPassword: `${master}-keys` },
    };
    const selection = apple
      ? ["--vault", vault, "--keys-vault", custody]
      : ["--kdbx", vault, "--keys-kdbx", custody];
    const policy = apple ? ["--keys-local-only"] : [];
    for (const [id, input] of [
      [vault, factors.vault],
      [custody, factors.keys],
    ]) {
      if (apple) {
        fixture(id, "fixture-init");
        t.after(() => fixture(id, "fixture-cleanup"));
      } else {
        assert.equal(
          spawnSync(binary, ["kdbx", "create", id, "--stdin-json"], {
            ...options,
            input: JSON.stringify(input),
          }).status,
          0
        );
      }
    }
    function invoke(args, expected = 0, chain = binary, sameVault = false) {
      const input = sameVault ? { vault: factors.vault } : factors;
      const result = spawnSync(
        process.execPath,
        [
          cli,
          ...args,
          "--chain",
          chain,
          ...(sameVault ? selection.slice(0, 2) : selection),
        ],
        { ...options, input: apple ? "" : JSON.stringify(input) }
      );
      assert.equal(result.status, expected);
      for (const sample of ["synthetic", "DOTENV_PRIVATE_KEY", master]) {
        assert.ok(!result.stderr.includes(sample));
        if (!["reveal", "r"].includes(args[0])) {
          assert.ok(!result.stdout.includes(sample));
        }
      }
      if (expected) {
        assert.equal(result.stdout.length, 0);
      }
      return result;
    }
    writeFileSync(file, source);
    const save = (label) => [
      "encrypt",
      "--file",
      file,
      "--label",
      label,
      ...policy,
    ];
    const { fileID, keyID } = JSON.parse(
      invoke(save("Synthetic project")).stdout
    );
    assert.ok(fileID && keyID && fileID !== keyID);
    assert.ok(readFileSync(file).equals(source));
    assert.ok(invoke(["r", fileID, keyID]).stdout.equals(source));
    const single = JSON.parse(
      invoke(save("Synthetic single"), 0, binary, true).stdout
    );
    assert.ok(
      invoke(
        ["reveal", single.fileID, single.keyID],
        0,
        binary,
        true
      ).stdout.equals(source)
    );
    invoke(["r", single.fileID, single.keyID], 1);
    if (!apple) {
      invoke([...save("Synthetic invalid"), "--keys-local-only"], 1);
    }
    const pair = seal(name, Buffer.from("DEMO=synthetic-import\n"));
    writeFileSync(file, pair.document);
    writeFileSync(keys, pair.keys, { mode: 0o600 });
    const imported = JSON.parse(
      invoke([
        "import",
        "--file",
        file,
        "--keys-file",
        keys,
        "--label",
        "Synthetic import",
        ...policy,
      ]).stdout
    );
    rmSync(file);
    rmSync(keys);
    assert.equal(
      invoke(["reveal", imported.fileID, imported.keyID]).stdout.toString(),
      "DEMO=synthetic-import\n"
    );
    invoke(["r", fileID, imported.keyID], 1);
    invoke(["r", fileID, randomUUID()], 1);
    symlinkSync(cli, file);
    invoke(save("Synthetic link"), 1);
    rmSync(file);
    writeFileSync(file, source);
    // Stop the selected save at the process boundary, as if the owner cancelled.
    const interrupt = join(options.cwd, "cancel");
    for (const stop of [custody, vault]) {
      writeFileSync(
        interrupt,
        `#!/usr/bin/env node
const args = process.argv.slice(2);
if (args.includes(${JSON.stringify(stop)})) process.exit(1);
process.exit(require('node:child_process').spawnSync(${JSON.stringify(binary)}, args, {stdio:'inherit'}).status ?? 1);
`,
        { mode: 0o700 }
      );
      const failure = invoke(save("Synthetic cancelled"), 1, interrupt);
      assert.match(
        failure.stderr.toString(),
        stop === custody ? noDocument : partial
      );
      assert.ok(readFileSync(file).equals(source));
    }
    if (apple) {
      fixture(custody, "fixture-cleanup");
      fixture(custody, "fixture-init");
    } else {
      rmSync(custody);
    }
    invoke(["r", fileID, keyID], 1);
  });
}
