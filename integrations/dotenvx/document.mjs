import { createRequire } from "node:module";
import { TextDecoder } from "node:util";

const { decrypt, encrypt, keypair, scan } = createRequire(import.meta.url)(
  "@dotenvx/primitives"
);
const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const marker = "# chain-source-v1=";
const envName = /^\.env(?:\.[a-zA-Z0-9_-]+)*$/u;
const keysName = /^\.env\.keys(?:\.|$)/iu;
const control = /(?!\r\n|\t|\n)\p{Cc}/u;
const privateLabel = /DOTENV_PRIVATE_KEY/iu;
const reserved = /^DOTENV_/iu;
const newline = /\r?\n/u;
const comment = /^\s*(?:#.*)?$/u;
const assignment =
  /^\s*(?:export\s+)?(?<name>[A-Za-z_][A-Za-z_0-9]*)\s*=(?<raw>.*)$/u;
const literal = /^(?:"[^"\\]*"\s*|'[^']*'\s*|[^'"`#]*)(?:#.*)?$/u;
const privateRow =
  /^(?<name>[A-Z0-9_-]+)=(?<quote>["']?)(?<key>[a-f0-9]{64})\k<quote>$/u;
const publicRow =
  /^(?<name>[A-Z0-9_-]+)=(?<quote>["']?)(?<key>[a-f0-9]{66})\k<quote>$/u;
const encryptedSource = /^encrypted:[A-Za-z0-9+/=]+$/u;
const encryptedRow =
  /^(?<name>[A-Za-z_][A-Za-z_0-9]*)=(?<quote>["']?)(?<value>encrypted:[A-Za-z0-9+/=]+)\k<quote>$/u;
const unsafeLiteral = /['\r\n]/u;

function requireValid(ok) {
  if (!ok) {
    throw new Error("Invalid environment file or key.");
  }
}

function names(filename) {
  requireValid(
    filename.length <= 128 && envName.test(filename) && !keysName.test(filename)
  );
  const suffix = filename.slice(4).toUpperCase().replaceAll(".", "_");
  return {
    publicName: `DOTENV_PUBLIC_KEY${suffix}`,
    privateName: `DOTENV_PRIVATE_KEY${suffix}`,
  };
}

// Do not evaluate substitutions, source other files, or read the host environment.
// Require one literal assignment per line so unsupported syntax cannot disappear.
function assignments(source) {
  requireValid(!(control.test(source) || privateLabel.test(source)));
  const rows = new Map();
  for (const line of source.split(newline)) {
    if (comment.test(line)) {
      continue;
    }
    const match = line.match(assignment)?.groups;
    requireValid(match && literal.test(match.raw.trimStart()));
    const { name } = match;
    requireValid(!(reserved.test(name) || rows.has(name)));
    const values = scan(line).scanned[name];
    requireValid(Array.isArray(values) && values.length === 1);
    const [value] = values;
    requireValid(
      !(
        value.includes("$") ||
        value.includes("`") ||
        value.startsWith("encrypted:")
      )
    );
    rows.set(name, value);
  }
  requireValid(rows.size > 0);
  return rows;
}

export function seal(filename, bytes) {
  requireValid(bytes.length <= 8192);
  const source = utf8.decode(bytes);
  const { publicName, privateName } = names(filename);
  const rows = assignments(source);
  const { publicKey, privateKey } = keypair();
  // The encrypted comment preserves original quoting, comments and line endings.
  // Standard dotenvx readers use the individual assignments below it.
  let text = `${publicName}="${publicKey}"\n${marker}${encrypt(publicKey, source)}\n`;
  for (const [name, value] of rows) {
    text += `${name}="${encrypt(publicKey, value)}"\n`;
    requireValid(text.length <= 8192);
  }
  const document = Buffer.from(text);
  const keys = Buffer.from(`${privateName}="${privateKey}"\n`);
  const verified = unseal(filename, document, keys);
  try {
    requireValid(verified.equals(bytes));
  } finally {
    verified.fill(0);
  }
  return { document, keys };
}

// Bind each provider to one owner-selected key attachment. A public key from
// an untrusted project can never select a different vault, item or local file.
function readKey(filename, keys) {
  requireValid(keys.length <= 8192);
  const { privateName } = names(filename);
  const lines = utf8
    .decode(keys)
    .split(newline)
    .filter((line) => !comment.test(line));
  requireValid(lines.length === 1);
  const match = lines[0].match(privateRow)?.groups;
  requireValid(match?.name === privateName);
  return keypair(match.key);
}

export function provider(filename, keys) {
  const pair = readKey(filename, keys);
  return (publicKey) =>
    publicKey === pair.publicKey ? { [publicKey]: pair.privateKey } : {};
}

export function unseal(filename, document, keys) {
  requireValid(document.length <= 8192);
  const text = utf8.decode(document);
  const { publicName } = names(filename);
  const lines = text
    .split(newline)
    .filter((line) => line.startsWith(marker) || !comment.test(line));
  const header = lines.shift()?.match(publicRow)?.groups;
  requireValid(header?.name === publicName && lines.length);
  const { publicKey, privateKey } = readKey(filename, keys);
  requireValid(
    header.key === publicKey &&
      !text.toLowerCase().includes(privateKey) &&
      !privateLabel.test(text)
  );
  let source;
  if (lines[0].startsWith(marker)) {
    const original = lines.shift().slice(marker.length);
    requireValid(encryptedSource.test(original));
    source = decrypt(privateKey, original);
  }
  const rows = new Map();
  for (const line of lines) {
    const match = line.match(encryptedRow)?.groups;
    requireValid(match && !reserved.test(match.name) && !rows.has(match.name));
    rows.set(match.name, decrypt(privateKey, match.value));
  }
  if (source === undefined) {
    // Upstream files have no original source. Only render literals that we
    // can represent unambiguously, without executing any project syntax.
    source = "";
    for (const [name, value] of rows) {
      requireValid(!unsafeLiteral.test(value));
      source += `${name}='${value}'\n`;
    }
  }
  const expected = assignments(source);
  requireValid(rows.size === expected.size);
  for (const [name, value] of expected) {
    requireValid(rows.get(name) === value);
  }
  return Buffer.from(source);
}
