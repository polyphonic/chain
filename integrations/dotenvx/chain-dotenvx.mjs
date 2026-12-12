#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import { closeSync, constants, fstatSync, openSync, readSync } from "node:fs";
import { basename, isAbsolute } from "node:path";
import { parseArgs } from "node:util";
import { seal, unseal } from "./document.mjs";

const usage = `chain-dotenvx encrypt --file /path/.env --label NAME
chain-dotenvx import --file /path/.env --keys-file /path/.env.keys --label NAME
chain-dotenvx reveal|r FILE_ID KEYS_ID

Supply --chain /absolute/path/to/chain and either --vault UUID or --kdbx FILE.
Optional: --keys-vault UUID or --keys-kdbx FILE for independent custody.
Apple keys sync by default. Use --keys-local-only when saving to keep the key on this Mac.
KeePass factors come from a private JSON pipe. Read the README before saving.
Reveal prints plaintext to stdout. Losing the key makes the document unreadable.`;

const uuid = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/iu;
const database = /\.kdbx$/iu;
function check(ok) {
  if (!ok) {
    throw new Error("Invalid request");
  }
}

function readBounded(fd, maximum) {
  const data = Buffer.alloc(maximum + 1);
  let length = 0;
  while (length < data.length) {
    const n = readSync(fd, data, length, data.length - length, null);
    if (!n) {
      break;
    }
    length += n;
  }
  check(length > 0 && length <= maximum);
  return data.subarray(0, length);
}

function source(path) {
  check(isAbsolute(path) && constants.O_NOFOLLOW && constants.O_NONBLOCK);
  const flags =
    // biome-ignore lint/suspicious/noBitwiseOperators: open(2) requires a mask to refuse symlinks and avoid blocking on a FIFO.
    constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK;
  const fd = openSync(path, flags);
  try {
    const before = fstatSync(fd, { bigint: true });
    check(before.isFile() && before.nlink === 1n && before.size <= 8192n);
    const data = readBounded(fd, 8192);
    const after = fstatSync(fd, { bigint: true });
    check(
      BigInt(data.length) === before.size &&
        after.ctimeNs === before.ctimeNs &&
        after.mtimeNs === before.mtimeNs
    );
    return data;
  } finally {
    closeSync(fd);
  }
}

function owner(binary, vault, file, factors) {
  check(isAbsolute(binary) && (vault !== undefined) !== (file !== undefined));
  if (vault === undefined) {
    check(
      isAbsolute(file) &&
        database.test(file) &&
        typeof factors?.masterPassword === "string" &&
        factors.masterPassword.length > 0
    );
    check(
      Object.keys(factors).every((k) =>
        ["masterPassword", "keyFile"].includes(k)
      )
    );
    if (factors.keyFile !== undefined) {
      check(isAbsolute(factors.keyFile));
    }
  } else {
    check(uuid.test(vault) && factors === undefined);
  }
  function invoke(action, args, record) {
    const argv = file
      ? ["kdbx", action, file, ...args, "--stdin-json"]
      : [
          "--vault",
          vault,
          ...(action === "add"
            ? ["item", "create", "--stdin-json"]
            : ["attachment", "read"]),
          ...args,
        ];
    const input = file
      ? JSON.stringify({ ...factors, record })
      : JSON.stringify(record);
    const result = spawnSync(binary, argv, {
      input,
      timeout: 120_000,
      maxBuffer: 65_536,
      stdio: "pipe",
    });
    check(result.status === 0 && !result.error);
    return JSON.parse(result.stdout.toString("utf8"));
  }
  return {
    save(label, name, bytes, localOnly = false) {
      const attachment = JSON.stringify({
        data: bytes.toString("base64"),
        name,
      });
      const response = invoke("add", [], {
        version: localOnly ? 4 : 3,
        ...(localOnly && { storagePolicy: "localOnly" }),
        label,
        category: "secure-note",
        fields: { value: name, attachment },
        fieldTypes: { attachment: "attachment" },
        metadata: {
          "chain.app": { kind: "file", fileType: "public.plain-text" },
        },
      });
      const id = file ? response.id : response.item.id;
      check(uuid.test(id));
      return id;
    },
    read(id) {
      const { name, data } = invoke("attachment", [
        id,
        "--field",
        "attachment",
        "--reveal",
      ]);
      const bytes = Buffer.from(data, "base64");
      check(bytes.length <= 8192 && bytes.toString("base64") === data);
      return { name, bytes };
    },
  };
}

function parseOptions() {
  const strings = [
    "chain",
    "vault",
    "kdbx",
    "keys-vault",
    "keys-kdbx",
    "file",
    "keys-file",
    "label",
  ];
  const { values: args, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      ...Object.fromEntries(
        strings.map((key) => [key, { type: "string", multiple: true }])
      ),
      "keys-local-only": { type: "boolean" },
      help: { type: "boolean" },
    },
  });
  for (const key of strings) {
    if (!args[key]) {
      continue;
    }
    check(args[key].length === 1 && args[key][0]);
    args[key] = args[key][0];
  }
  return { args, positionals };
}

function selectVaults(args) {
  const separate = args["keys-vault"] || args["keys-kdbx"];
  const localKeys = args["keys-local-only"] === true;
  check(!localKeys || (separate ? args["keys-vault"] : args.vault));
  let input = {};
  if (args.kdbx || args["keys-kdbx"]) {
    check(!process.stdin.isTTY);
    const bytes = readBounded(0, 65_536);
    try {
      input = JSON.parse(bytes.toString("utf8"));
    } finally {
      bytes.fill(0);
    }
    check(
      Object.keys(input).every(
        (k) => k === "vault" || (separate && k === "keys")
      )
    );
  }
  const files = owner(args.chain, args.vault, args.kdbx, input.vault);
  const custody = separate
    ? owner(args.chain, args["keys-vault"], args["keys-kdbx"], input.keys)
    : files;
  return { files, custody, localKeys };
}

function prepare(args, action) {
  const name = basename(args.file);
  check((action === "import") === Boolean(args["keys-file"]));
  if (action === "import") {
    check(basename(args["keys-file"]) === ".env.keys");
    const pair = {
      document: source(args.file),
      keys: source(args["keys-file"]),
    };
    try {
      unseal(name, pair.document, pair.keys).fill(0);
      return { name, ...pair };
    } catch (error) {
      pair.keys.fill(0);
      throw error;
    }
  }
  const plaintext = source(args.file);
  try {
    return { name, ...seal(name, plaintext) };
  } finally {
    plaintext.fill(0);
  }
}

function run() {
  const { args, positionals } = parseOptions();
  if (args.help) {
    return console.log(usage);
  }
  const [action, document, keys] = positionals;
  const { files, custody, localKeys } = selectVaults(args);
  if (action === "encrypt" || action === "import") {
    check(
      positionals.length === 1 &&
        args.label?.trim() &&
        Buffer.byteLength(args.label) <= 112
    );
    const pair = prepare(args, action);
    const { name } = pair;
    // Key first: cancellation must never leave an unrecoverable encrypted file.
    let keyID;
    try {
      keyID = custody.save(
        `${args.label} .env.keys`,
        ".env.keys",
        pair.keys,
        localKeys
      );
    } catch {
      console.error(
        "Key save unconfirmed. Check the key vault before retrying. No document save was attempted."
      );
      process.exitCode = 1;
      return;
    } finally {
      pair.keys.fill(0);
    }
    try {
      const fileID = files.save(`${args.label} ${name}`, name, pair.document);
      console.log(JSON.stringify({ fileID, keyID }));
    } catch {
      console.error(
        `Saved key item ${keyID}. Check the file vault before retrying.`
      );
      process.exitCode = 1;
    }
    return;
  }
  check(
    ["r", "reveal"].includes(action) &&
      positionals.length === 3 &&
      !args.label &&
      !args.file &&
      !args["keys-file"] &&
      !localKeys
  );
  check(uuid.test(document) && uuid.test(keys));
  const file = files.read(document);
  const key = custody.read(keys);
  let bytes;
  try {
    check(key.name === ".env.keys");
    bytes = unseal(file.name, file.bytes, key.bytes);
  } finally {
    key.bytes.fill(0);
  }
  process.stdout.write(bytes, () => bytes.fill(0));
}

try {
  run();
} catch {
  console.error(
    "Chain could not complete the request. Check the selected vaults, file and keys. See --help."
  );
  process.exitCode = 1;
}
