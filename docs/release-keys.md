# Chain release keys

Each native CLI release carries two detached signatures over the same `SHA256SUMS` file. OpenPGP uses Ed25519 with SHA-512. The second signature uses [ML-DSA-87](https://csrc.nist.gov/pubs/fips/204/final), a post-quantum algorithm. The verifier requires both. This protects the release manifest. It does not give Apple signing, npm, GitHub or Homebrew post-quantum security.

## Verify a download

Use a trusted checkout for the release version, Node.js 24.8 or later and GnuPG. Get the full OpenPGP fingerprints and the SHA-256 of the ML-DSA public key from a maintainer through an independent channel. Compare them with:

```sh
node scripts/release-signatures.mjs keys
```

For beta 3 onward put `chain-<version>.tgz`, `chain-<version>-source.tar.gz`, `chain-<version>-windows-x64.zip`, `SHA256SUMS`, `SHA256SUMS.asc` and `SHA256SUMS.ml-dsa-87` in the same directory. Pass that directory to the verifier:

```sh
node scripts/release-signatures.mjs verify "$HOME/Downloads/chain-release"
```

The verifier reads the public keys from `packaging/signing/` in the checkout. It checks all three hashes and the exact ordered filenames. For older releases use the verifier and asset list from the corresponding signed tag. It uses a temporary GnuPG keyring and makes no keyserver requests. For an independent check, verify the version you intend to install. An older signed release can still be authentic.

Homebrew checks the SHA-256 in its formula. Neither package manager runs this dual-signature check at install time. To verify before installation, check the downloaded tarball yourself.

## Create the keys once

Use a trusted Mac with FileVault, GnuPG, OpenSSL 3.5 or later and Node.js 24.8 or later. For a new identity, unlock your Cryptomator vault and set `VAULT_MOUNT` to its mount point. Confirm that `Developer` is inside the unlocked vault. The script requires a new directory and a checkout without existing public keys. For an existing identity, recover the original keys instead.

```sh
KEY_DIR="${VAULT_MOUNT:?}/Developer/Chain Release Keys"
bash scripts/setup-release-keys.sh "$KEY_DIR"
```

The public identity defaults to `Polyphonic Chain Releases`. To make the public key searchable by email, set `CHAIN_RELEASE_EMAIL` to a role address you control before setup. Keyservers may require email verification and may retain published data indefinitely.

Save two different random passphrases of at least 20 characters in a password manager you can recover independently of this Mac. Label them `Chain Releases: OpenPGP passphrase` and `Chain Releases: ML-DSA-87 passphrase`. Keep them separate from both copies of the encrypted keys. Losing a passphrase can require replacing the key.

| Location                             | Contents                                                                                                                                      |
| ------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------- |
| `$KEY_DIR/chain-release-secret.asc`  | Encrypted export of the three-year certification-only primary and one-year signing subkey. The temporary local GnuPG home is removed on exit. |
| `$KEY_DIR/<primary fingerprint>.rev` | Private revocation certificate. Anyone with this file can revoke the identity. It cannot unlock a key.                                        |
| `~/.gnupg`                           | GPG Keychain's normal keyring receives the public certificate and the private signing subkey. Git keeps its existing signing identity.        |
| `$KEY_DIR/chain-ml-dsa-87.key`       | Encrypted PKCS#8 signing key, protected with scrypt and AES-256-CBC. OpenSSL manages this key separately from GPG Keychain.                   |
| `packaging/signing/` in the checkout | Only `chain-release.asc` and `chain-ml-dsa-87.pub`. Review and commit these public files together.                                            |

Open **GPG Keychain** and select **Polyphonic Chain Releases**. Compare the full primary and subkey fingerprints with the setup output. Check the ML-DSA fingerprint independently:

```sh
openssl pkey -pubin -in "$KEY_DIR/chain-ml-dsa-87.pub" -outform DER | shasum -a 256
```

## Keep a second copy in Chain

Use `chain vault list` to select the exact Keychain vault UUID. By default, the two encrypted files sync through iCloud Keychain on approved devices when sync is enabled. The signing link stays on the Mac that holds the GnuPG keyring. Record each file's item ID and compare its contents with the original in a private session. Never print the output of `attachment read` to a terminal or CI log.

```sh
chain --vault "$VAULT_ID" attachment import "$KEY_DIR/chain-release-secret.asc" \
  --label "Chain release OpenPGP backup"
chain --vault "$VAULT_ID" attachment import "$KEY_DIR/chain-ml-dsa-87.key" \
  --label "Chain release ML-DSA-87 signing key"
chain key list --files --vault "$VAULT_ID"
chain key discover --provider homebrew
chain key link chain-cli-release --vault "$VAULT_ID" --provider homebrew \
  --fingerprint "$SIGNING_SUBKEY"
chain key list --vault "$VAULT_ID"
```

The signing link stores a public fingerprint and a reference to GnuPG. To check an encrypted file, set `ITEM_ID` to its ID and `FILENAME` to its original name. This comparison keeps the decoded bytes in memory.

```sh
chain --vault "$VAULT_ID" attachment read "$ITEM_ID" --field attachment --reveal |
  python3 -c 'import base64,json,pathlib,sys
f=pathlib.Path(sys.argv[1]); item=json.load(sys.stdin)
sys.exit(0 if item["name"]==f.name and base64.b64decode(item["data"],validate=True)==f.read_bytes() else 1)' "$KEY_DIR/$FILENAME"
```

Check the exit status for each file. Repeat the comparison on another approved device to confirm delivery. A successful read on the first Mac only verifies local storage and the synchronization attribute. Test recovery with a separate temporary GnuPG home before publishing. Lock Cryptomator after use.

Publish the fingerprints through a separate Polyphonic channel. At launch, use **Send Public Key to Key Server** in GPG Keychain to share only the public OpenPGP certificate. Some keyservers strip unverified user IDs. Distribute the ML-DSA public key with the source. Keep all private keys, revocation certificates and passphrases out of GitHub, CI and chat.

## Renewal and loss

Review expiry before each release. Renew the signing subkey with the offline primary before its first anniversary, then import the refreshed public certificate in GPG Keychain and update `packaging/signing/chain-release.asc` through review. Verification rejects expired keys, including those in old checkouts. A keyserver update alone cannot change the pinned keys.

If either signing key is lost or compromised, stop publishing. For OpenPGP, revoke the affected subkey with the offline primary or use the backup revocation certificate to revoke the whole key. Distribute the revocation. Replace affected public keys through review, announce the new fingerprints and identify affected versions. ML-DSA has no OpenPGP revocation certificate.

For a rehearsal without production keys, run `python3 Tests/release-signatures.test.py`. For the release itself, follow [the publishing steps](releasing.md).
