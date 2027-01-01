import { execFileSync } from "node:child_process";
import { createHash, createPublicKey, verify } from "node:crypto";
import {
  closeSync,
  createReadStream,
  existsSync,
  lstatSync,
  mkdtempSync,
  openSync,
  readFileSync,
  readSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const certificate = new URL(
  "../packaging/signing/chain-release.asc",
  import.meta.url
);
const publicKey = new URL(
  "../packaging/signing/chain-ml-dsa-87.pub",
  import.meta.url
);
const manifest = "SHA256SUMS";
const pgp = `${manifest}.asc`;
const pq = `${manifest}.ml-dsa-87`;
const fingerprint = /^[A-F0-9]{40}$/u;
const versionPattern = /^\d+\.\d+\.\d+(?:-[a-z0-9.-]+)?$/u;

function regularFile(path, limit) {
  const stat = lstatSync(path);
  if (!stat.isFile() || stat.size === 0 || stat.size > limit) {
    throw new Error(`Invalid release file: ${path}`);
  }
  return stat;
}

function smallFile(path) {
  regularFile(path, 16_384);
  return readFileSync(path);
}

// Only the reviewed checkout supplies verification keys. Never use the user's
// keyring, a keyserver or key material bundled with a signature.
function isolatedGpg(home, ...args) {
  return execFileSync(
    "gpg",
    [
      "--no-options",
      "--homedir",
      home,
      "--batch",
      "--no-autostart",
      "--no-auto-key-locate",
      "--no-auto-key-retrieve",
      "--no-auto-key-import",
      "--require-cross-certification",
      ...args,
    ],
    { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }
  );
}

function loadKeys(home) {
  if (!(existsSync(certificate) && existsSync(publicKey))) {
    throw new Error("Missing release public keys. See docs/release-keys.md.");
  }
  const pem = smallFile(publicKey);
  if (!pem.toString().startsWith("-----BEGIN PUBLIC KEY-----")) {
    throw new Error("Expected a public PEM file.");
  }
  const ml = createPublicKey(pem);
  if (ml.asymmetricKeyType !== "ml-dsa-87") {
    throw new Error("Expected an ML-DSA-87 public key.");
  }
  const hash = createHash("sha256")
    .update(ml.export({ format: "der", type: "spki" }))
    .digest("hex");
  isolatedGpg(home, "--import", fileURLToPath(certificate));
  const rows = isolatedGpg(home, "--with-colons", "--list-keys")
    .split("\n")
    .map((line) => line.split(":"));
  const keys = rows.filter(([kind]) => kind === "pub" || kind === "sub");
  const ids = rows.filter(([kind]) => kind === "fpr").map((row) => row[9]);
  if (
    keys.length !== 2 ||
    keys[0][0] !== "pub" ||
    keys[1][0] !== "sub" ||
    !keys[0][11].startsWith("c") ||
    keys[0][11].includes("s") ||
    keys[1][11] !== "s" ||
    !keys.every(
      (row) =>
        row[16] === "ed25519" &&
        Number(row[6]) > Date.now() / 1000 &&
        !["e", "r", "i", "d"].includes(row[1])
    ) ||
    ids.length !== 2 ||
    !ids.every((id) => fingerprint.test(id))
  ) {
    throw new Error(
      "Expected one valid Ed25519 primary and one signing subkey."
    );
  }
  const [primary, signer] = ids;
  console.log(
    `OpenPGP primary: ${primary}\nSigning subkey: ${signer}\nML-DSA-87 SPKI SHA-256: ${hash}`
  );
  return { ml, primary, signer };
}

async function checksum(dir) {
  const { version } = JSON.parse(
    readFileSync(new URL("../package.json", import.meta.url))
  );
  if (!versionPattern.test(version)) {
    throw new Error("Invalid release version.");
  }
  const digests = [];
  const lines = [];
  for (const suffix of [".tgz", "-source.tar.gz", "-windows-x64.zip"]) {
    const name = `chain-${version}${suffix}`;
    const archive = join(dir, name);
    regularFile(archive, 256 * 1024 * 1024);
    const hash = createHash("sha256");
    for await (const chunk of createReadStream(archive)) {
      hash.update(chunk);
    }
    const digest = hash.digest("hex");
    digests.push(digest);
    lines.push(`${digest}  ${name}\n`);
  }
  return { digests, contents: Buffer.from(lines.join("")) };
}

function checkSignatures(home, keys, contents, openPgp, mlDsa) {
  if (!verify(null, contents, keys.ml, mlDsa)) {
    throw new Error("Invalid ML-DSA-87 signature.");
  }
  const signature = join(home, pgp);
  writeFileSync(signature, openPgp, { flag: "wx" });
  const status = isolatedGpg(
    home,
    "--status-fd=1",
    "--verify",
    signature,
    join(home, manifest)
  )
    .split("\n")
    .map((line) => line.split(" "));
  const valid = status.filter((row) => row[1] === "VALIDSIG");
  // VALIDSIG fields: signing fingerprint, date, timestamp, expiry, version,
  // reserved, public-key algorithm, digest, signature class, primary fingerprint.
  if (
    status.filter((row) => row[1] === "NEWSIG").length !== 1 ||
    !status.some((row) => row[1] === "GOODSIG") ||
    valid.length !== 1 ||
    valid[0][2] !== keys.signer ||
    valid[0][8] !== "22" ||
    valid[0][9] !== "10" ||
    valid[0][10] !== "00" ||
    valid[0][11] !== keys.primary
  ) {
    throw new Error(
      "Expected a valid binary Ed25519/SHA-512 signature from the release subkey."
    );
  }
}

function sign(home, keys, keyFile) {
  const stat = regularFile(keyFile, 16_384);
  // biome-ignore lint/suspicious/noBitwiseOperators: test the POSIX group and other permission bits.
  if (stat.uid !== process.getuid() || stat.mode & 0o077) {
    throw new Error("Restrict the private key to its owner (chmod 600).");
  }
  const header = "-----BEGIN ENCRYPTED PRIVATE KEY-----\n";
  const fd = openSync(keyFile, "r");
  try {
    const prefix = Buffer.alloc(header.length);
    readSync(fd, prefix);
    if (prefix.toString() !== header) {
      throw new Error("Use an encrypted PKCS#8 private key.");
    }
  } finally {
    closeSync(fd);
  }
  const file = join(home, manifest);
  const openPgp = execFileSync("gpg", [
    "--no-options",
    "--batch",
    "--local-user",
    `${keys.signer}!`,
    "--digest-algo",
    "SHA512",
    "--armor",
    "--output",
    "-",
    "--detach-sign",
    file,
  ]);
  const mlDsa = execFileSync(
    "openssl",
    ["pkeyutl", "-sign", "-rawin", "-inkey", keyFile, "-in", file],
    { stdio: ["inherit", "pipe", "inherit"] }
  );
  return [openPgp, mlDsa];
}

async function run(home, [action, directory, ...args]) {
  const keys = loadKeys(home);
  if (action === "keys" && !directory && !args.length) {
    return;
  }
  const signing = action === "sign" && args.length === 4;
  if (!directory || !(signing || (action === "verify" && !args.length))) {
    throw new Error(
      "Use keys, verify DIRECTORY or sign DIRECTORY NPM_SHA256 SOURCE_SHA256 WINDOWS_SHA256 ML_DSA_KEY."
    );
  }
  const dir = resolve(directory);
  const { digests, contents } = await checksum(dir);
  writeFileSync(join(home, manifest), contents, { flag: "wx" });
  if (signing) {
    const privateKey = args[3];
    if (digests.some((digest, i) => args[i] !== digest)) {
      throw new Error("Archive differs from the reviewed SHA-256.");
    }
    if ([manifest, pgp, pq].some((name) => existsSync(join(dir, name)))) {
      throw new Error("Refusing to overwrite release files.");
    }
    const [openPgp, mlDsa] = sign(home, keys, resolve(privateKey));
    checkSignatures(home, keys, contents, openPgp, mlDsa);
    writeFileSync(join(dir, manifest), contents, { flag: "wx" });
    writeFileSync(join(dir, pgp), openPgp, { flag: "wx" });
    writeFileSync(join(dir, pq), mlDsa, { flag: "wx" });
  } else {
    // Never pass paths from a downloaded checksum file to a file reader.
    if (!smallFile(join(dir, manifest)).equals(contents)) {
      throw new Error(
        "SHA256SUMS differs from the expected archive name or digest."
      );
    }
    checkSignatures(
      home,
      keys,
      contents,
      smallFile(join(dir, pgp)),
      smallFile(join(dir, pq))
    );
  }
  console.log(`Verified OpenPGP and ML-DSA-87 signatures on:\n${contents}`);
}

const temporary = mkdtempSync(join(tmpdir(), "chain-verify-"));
try {
  await run(temporary, process.argv.slice(2));
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
} finally {
  rmSync(temporary, { recursive: true, force: true });
}
