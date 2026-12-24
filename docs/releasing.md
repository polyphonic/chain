# Release the Chain CLI to npm and Homebrew

Both installers use the same signed macOS CLI tarball. After publication, the [Homebrew tap](https://github.com/polyphonic/homebrew-chain) will track `chain@next`, including prereleases. The formula keeps `chain` and `chain-tui` together in `libexec/Chain.app` and links only `chain` into `bin`. The Homebrew CLI runs without Node.js. The optional skill setup script uses Node.js.

Chain for Mac is in development and is planned as a direct download signed with Developer ID.

## Prepare the release

Before the first release, [verify both public keys](release-keys.md) on protected `production`. The workflow stops if either key or signature is missing.

Match the Claude Code and Cursor plugin versions to `package.json`. The install test uses `.build/debug/chain` by default. Rebuild it in the release checkout before testing:

```sh
make engine
swift build --force-resolved-versions --product chain
npm run test:install
npx skills add . --list
claude plugin validate .claude-plugin/marketplace.json
claude plugin validate .claude-plugin/plugin.json
```

Check that the archive includes `skills/chain`, `.claude-plugin`, `.cursor-plugin` and `brand/assets/chain-mark-flat-gold.svg`. The formula installs those files in `share/chain`. Neither installer should register an agent, run setup or change client permissions.

Increment the [Apple build number](apple-signing.md) and run `npm run build` with arm64 Node.js on an Apple silicon Mac. The package requires macOS 15 or later. Both `chain` and `chain-tui` must contain only arm64 code and load their libraries from macOS.

Sign the host and terminal with Developer ID and the correct entitlements, notarize and staple the bundle, and verify a clean installation. Check that the shared folder still reads **Chain** in Finder after an upgrade. The package includes both executables and the license notices. Validate locally before packaging:

```sh
CHAIN_PUBLISH_APPROVED=1 node scripts/check-release.mjs
version=$(node -p 'require("./package.json").version')
assets="Artifacts/v$version"
mkdir -p "$assets"
npm pack --pack-destination "$assets"
shasum -a 256 "$assets/chain-$version.tgz"
```

Review the archive and record its digest independently. On the signing Mac, set `REVIEWED_SHA256` to that lowercase digest. Mount only the signing drive and adjust its path below.

```sh
export GPG_TTY="$(tty)"
node scripts/release-signatures.mjs sign "$assets" "$REVIEWED_SHA256" \
  /Volumes/ChainSigning/chain/chain-ml-dsa-87.key
node scripts/release-signatures.mjs verify "$assets"
```

The signer checks the digest before prompting and verifies both signatures before writing the files. Attach `chain-<version>.tgz`, `SHA256SUMS`, `SHA256SUMS.asc` and `SHA256SUMS.ml-dsa-87` to the GitHub release tagged `v<version>`. Eject the signing drive. A rebuild needs a fresh review and signatures.

## Configure publishing

Require review on the GitHub `npm` environment. Restrict the `npm` and `homebrew` environments to protected `production` in `polyphonic/chain`. In `homebrew`, set `HOMEBREW_TAP_TOKEN` to a fine-grained GitHub token with **Contents: Read and write** only for `polyphonic/homebrew-chain`. The source repository's `GITHUB_TOKEN` cannot update another repository. Make the tap public at launch so Homebrew can clone it.

On npm, enable account 2FA for each maintainer and register a security key. In **chain → Settings → Publishing access**, choose **Require two-factor authentication and disallow tokens**. Review existing trusted publishers separately: OIDC can still publish directly if granted that permission.

When ready for the first release, add a [GitHub Actions trusted publisher](https://docs.npmjs.com/trusted-publishers/) for owner `polyphonic`, repository `chain`, workflow `publish.yml`, environment `npm`. Allow staging only. Leave `npm publish` and `npm dist-tag` unchecked. npm expires new connections without a successful first publish within two days.

Provide recipients with the complete corresponding source for that binary, including build scripts, at no additional charge. Link it from the package listing and release alongside the binary. Check the Swift, Rust and native dependency notices in the packed archive before approval.

The macOS build statically links libusb under LGPL 2.1 or later. Include the exact libusb source from the locked `libusb1-sys` crate, any patches and the source or object files needed to relink the executable. Verify that the release instructions let a recipient rebuild with a modified libusb without access to Polyphonic signing keys.

## Publish

Manually dispatch `publish.yml` from protected `production` with the SHA-256 recorded at review. Before unpacking, the macOS job checks that digest, the exact filename and both signatures against the keys in `signing/`. It checks the package against the checkout and verifies both architectures, Developer ID signing, Gatekeeper and the stapled ticket.

The job installs the formula from the reviewed tarball, compares the installed bundle byte for byte and runs `brew test polyphonic/chain/tap`. The next job stages those same bytes for `next` using OIDC. The runner needs npm 11.15.0 or newer. npm provenance requires a public source repository.

In npm’s [Staged Packages](https://docs.npmjs.com/staged-publishing/) tab, check the version and `next` tag. Download the staged tarball and compare its SHA-256 with the reviewed digest. **Approve** with 2FA publishes the package. Keep `latest` until a maintainer separately authorizes promotion.

The `homebrew` job waits up to 30 minutes for `chain@next` to point to the reviewed version. It downloads the public tarball and checks its SHA-256 before updating `Formula/tap.rb` on the tap's `main` branch. If approval takes longer or the tap update fails, use **Re-run failed jobs** after resolving the issue. This resumes Homebrew without staging npm again. If the digest differs, investigate the published package before retrying.

## Check installation

On a clean Mac running macOS 15 or later, test each installer separately. Both provide a command named `chain`.

```sh
brew install polyphonic/chain/tap
brew test polyphonic/chain/tap
chain --version
```

The `tap` formula installs the `chain` command. Use `brew upgrade polyphonic/chain/tap` for updates. For npm, run `npm install -g chain@next` with Node.js 22 or later and check `chain --version` against the same release.

For a local rehearsal, run `node --test Tests/homebrew.test.mjs` and `python3 Tests/homebrew-lifecycle.test.py --output .build/brew-proof` with a fresh output directory. The lifecycle test uses synthetic packages in its own Homebrew prefix. Use a directory outside system temporary storage so Homebrew can protect its own files during installation.
