# Chain release keys

Each native CLI release carries two detached signatures over the same `SHA256SUMS` file. OpenPGP uses Ed25519 with SHA-512. The second signature uses [ML-DSA-87](https://csrc.nist.gov/pubs/fips/204/final), a post-quantum algorithm. The verifier requires both. This protects the release manifest. It does not give Apple signing, npm, GitHub or Homebrew post-quantum security.

## Verify a download

Use a trusted checkout for the release version, Node.js 24.8 or later and GnuPG. Get the full OpenPGP fingerprints and the SHA-256 of the ML-DSA public key from a maintainer through an independent channel. Compare them with:

```sh
node scripts/release-signatures.mjs keys
```

Put `chain-<version>.tgz`, `SHA256SUMS`, `SHA256SUMS.asc` and `SHA256SUMS.ml-dsa-87` in the same directory. Pass that directory to the verifier:

```sh
node scripts/release-signatures.mjs verify "$HOME/Downloads/chain-release"
```

The verifier reads the public keys from `signing/` in the checkout. It hashes the archive and checks that the signed file contains exactly that digest and the filename for the checkout's version. It uses a temporary GnuPG keyring and makes no keyserver requests. For an independent check, verify the version you intend to install. An older signed release can still be authentic.

Homebrew checks the SHA-256 in its formula. Neither package manager runs this dual-signature check at install time. To verify before installation, check the downloaded tarball yourself.

## Create the keys once

Use a trusted Mac with FileVault, GnuPG, OpenSSL 3.5 or later and Node.js 24.8 or later. Disconnect from the network for setup. Mount two encrypted APFS volumes with ownership enabled. The first holds the certification key and recovery material. The second travels with the release signer. Use short paths and choose directories that do not exist yet.

```sh
bash scripts/setup-release-keys.sh /Volumes/ChainBackup/chain /Volumes/ChainSigning/chain
```

The public identity defaults to `Polyphonic Chain Releases`. To make the public key searchable by email, set `CHAIN_RELEASE_EMAIL` to a role address you control before setup. Keyservers may require email verification and may retain published data indefinitely.

Choose distinct, randomly generated passphrases of at least 20 characters in the local GnuPG and OpenSSL prompts. Store them in a password manager separate from the drives. Keep an encrypted offline backup of each drive and test recovery before the first release.

| Location                                          | Contents                                                                                                                                                                   |
| ------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `/Volumes/ChainBackup/chain`                      | GnuPG home with a three-year certification-only primary, a backup of its one-year signing subkey and the revocation certificate in `openpgp-revocs.d/`. Eject after setup. |
| `~/.gnupg`                                        | GPG Keychain's normal keyring receives the public certificate and the private signing subkey. Git keeps its existing signing identity.                                     |
| `/Volumes/ChainSigning/chain/chain-ml-dsa-87.key` | Encrypted PKCS#8 signing key, protected with scrypt and AES-256-CBC. OpenSSL manages this key separately from GPG Keychain.                                                |
| `signing/` in the checkout                        | Only `chain-release.asc` and `chain-ml-dsa-87.pub`. Review and commit these public files together.                                                                         |

Open **GPG Keychain** and select **Polyphonic Chain Releases**. Compare the full primary and subkey fingerprints with the setup output. Check the ML-DSA fingerprint independently:

```sh
openssl pkey -pubin -in /Volumes/ChainSigning/chain/chain-ml-dsa-87.pub -outform DER | shasum -a 256
```

Publish the fingerprints through a separate Polyphonic channel. At launch, use **Send Public Key to Key Server** in GPG Keychain to share the public OpenPGP certificate. Distribute the ML-DSA public key with the source. Keep all private keys, revocation certificates and passphrases out of GitHub, CI, cloud sync and chat.

## Renewal and loss

Review expiry before each release. Renew the signing subkey with the offline primary before its first anniversary, then import the refreshed public certificate in GPG Keychain and update `signing/chain-release.asc` through review. Verification rejects expired keys, including those in old checkouts. A keyserver update alone cannot change the pinned keys.

If either signing key is lost or compromised, stop publishing. For OpenPGP, revoke the affected subkey with the offline primary or use the backup revocation certificate to revoke the whole key. Distribute the revocation. Replace affected public keys through review, announce the new fingerprints and identify affected versions. ML-DSA has no OpenPGP revocation certificate.

For a rehearsal without production keys, run `python3 Tests/release-signatures.test.py`. For the release itself, follow [the publishing steps](releasing.md).
