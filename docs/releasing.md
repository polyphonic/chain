# Release the Chain CLI to npm and Homebrew

Both installers use the same signed macOS CLI tarball. The [Homebrew tap](https://github.com/polyphonic/homebrew-chain) tracks npm's `latest` tag. The formula keeps `chain` and `chain-tui` together in `libexec/Chain.app` and links only `chain` into `bin`. The Homebrew CLI runs without Node.js. The optional skill setup script uses Node.js.

## Version policy

Use npm `0.5.0-beta.1`, Git `v0.5.0-beta.1` and CLI bundle build `14` for the first beta. Increment the final number for each published beta. Mark the GitHub releases as prereleases. The explicit `latest` tag makes the beta the default npm install after approval. The previous default is `0.4.2`, and the registry already contains `1.0.0`. The first stable release will be `1.0.1` on the same tag. Check compatibility for consumers of the legacy `^1.0.0` range before publishing stable.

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

Increment the [Apple build number](apple-signing.md) and run `npm run build` in a clean checkout with arm64 Node.js, Python 3.12+ and Zig 0.17.1 on an Apple silicon Mac. The package requires macOS 15 or later. Both `chain` and `chain-tui` must contain only arm64 code and load their dynamic libraries from macOS.

The Mac build compiles the pinned OpenTUI sources with video disabled. Build `chain-tui` separately so Cargo keeps the Mac app's USB feature out of the terminal. Run `python3 Tests/terminal-dependencies.test.py` after fetching the locked crates. Check both executables for unexpected libraries before signing. The release verifier rejects known FFmpeg and libusb markers.

The release build remaps Rust source paths and strips the linker's debug map before signing. If verification finds a local account path, rebuild from a clean checkout. Editing a signed binary invalidates its signature and notarization ticket.

Sign the CLI with Developer ID and its `chain.cli` provisioning profile. `chain-tui` keeps its `chain.tui` signing identifier. The `notarytool` profile is a local Keychain label for Apple team credentials. It doesn't change either identifier, the entitlements or the Keychain access group. Use an approved team profile on the release Mac. Give independent release systems their own revocable credentials.

```sh
python3 scripts/build-signed.py --profile "$CHAIN_SIGNING_PROFILE"
python3 scripts/verify-bundle.py --release dist/Chain.app
ditto -c -k --keepParent dist/Chain.app .build/Chain-CLI.zip
xcrun notarytool submit .build/Chain-CLI.zip --keychain-profile "$NOTARY_PROFILE" --wait
```

Continue only after Apple reports `Accepted`. Staple the ticket before packing. Check that Finder still calls the shared folder **Chain** after an upgrade.

```sh
xcrun stapler staple dist/Chain.app
CHAIN_PUBLISH_APPROVED=1 node scripts/check-release.mjs
version=$(node -p 'require("./package.json").version')
assets="Artifacts/v$version"
mkdir -p "$assets"
npm pack --pack-destination "$assets"
shasum -a 256 "$assets/chain-$version.tgz"
```

Review the archive and record its digest independently. On the signing Mac, set `REVIEWED_SHA256` to that lowercase digest and `KEY_DIR` to the release directory in the unlocked encrypted vault.

```sh
export GPG_TTY="$(tty)"
node scripts/release-signatures.mjs sign "$assets" "$REVIEWED_SHA256" \
  "$KEY_DIR/chain-ml-dsa-87.key"
node scripts/release-signatures.mjs verify "$assets"
```

The signer checks the digest before prompting and verifies both signatures before writing the files. Lock the encrypted vault when finished. Attach `chain-<version>.tgz`, `SHA256SUMS`, `SHA256SUMS.asc` and `SHA256SUMS.ml-dsa-87` to the GitHub release tagged `v<version>`. A rebuild needs a fresh review and signatures.

## Configure publishing

Require review on the GitHub `npm` environment. Restrict the `npm` and `homebrew` environments to protected `production` in `polyphonic/chain`. In `homebrew`, set `HOMEBREW_TAP_TOKEN` to a fine-grained GitHub token with **Contents: Read and write** only for `polyphonic/homebrew-chain`. The source repository's `GITHUB_TOKEN` cannot update another repository. Make the tap public at launch so Homebrew can clone it.

On npm, enable account 2FA for each maintainer and register a security key. In **chain → Settings → Publishing access**, choose **Require two-factor authentication and disallow tokens**. Review existing trusted publishers separately: OIDC can still publish directly if granted that permission.

When ready for the first release, add a [GitHub Actions trusted publisher](https://docs.npmjs.com/trusted-publishers/) for owner `polyphonic`, repository `chain`, workflow `publish.yml`, environment `npm`. Allow staging only. Leave `npm publish` and `npm dist-tag` unchecked. npm expires new connections without a successful first publish within two days.

Provide recipients with the complete corresponding source for that binary, including build scripts, at no additional charge. Link it from the package listing and release alongside the binary. Check the Swift, Rust and native dependency notices in the packed archive before approval.

From the clean release commit, use Python 3.12+ to package the [rebuild instructions](rebuilding.md) and source. Point `OPENTUI` at a Git checkout of `anomalyco/opentui` tag `v0.9.17`. The script verifies the native source tree, locked Cargo archives and Git revisions. Attach `chain-<version>-source.tar.gz` alongside the signed package. Check the source digest separately. The signed manifest covers only the installer tarball.

```sh
python3 scripts/package-source.py --opentui "$OPENTUI" --output "$assets"
```

## Publish

Create a signed annotated `v<version>` tag on the reviewed `production` commit. GitHub must verify the tag signature. Publish the GitHub release with the reviewed assets, marking beta versions as prereleases. Manually dispatch `publish.yml` from protected `production` with the SHA-256 recorded at review. The workflow requires the tag to point to that exact commit. Before unpacking, the macOS job checks the digest, filename and both signatures against the keys in `signing/`. It compares the package with the checkout and verifies arm64, Developer ID signing, Gatekeeper and the stapled ticket.

The job installs the formula from the reviewed tarball, compares the installed bundle byte for byte and runs `brew test polyphonic/chain/tap`. The next job stages those same bytes for `latest` using OIDC. The runner needs npm 11.15.0 or newer. npm provenance requires a public source repository.

In npm’s [Staged Packages](https://docs.npmjs.com/staged-publishing/) tab, check the version and `latest` tag. Download the staged tarball and compare its SHA-256 with the reviewed digest. **Approve** with 2FA publishes the package and changes the default install immediately.

The `homebrew` job waits up to 30 minutes for `chain@latest` to point to the reviewed version. It downloads the public tarball and checks its SHA-256 before updating `Formula/tap.rb` on the tap's `main` branch. If approval takes longer or the tap update fails, use **Re-run failed jobs** after resolving the issue. This resumes Homebrew without staging npm again. If the digest differs, investigate the published package before retrying.

## Check installation

On a clean Apple silicon Mac running macOS 15 or later, test each installer separately. Both provide a command named `chain`.

```sh
brew install polyphonic/chain/tap
brew test polyphonic/chain/tap
chain --version
```

The `tap` formula installs the `chain` command. Use `brew upgrade polyphonic/chain/tap` for updates. For npm, run `npm install -g chain` with arm64 Node.js 22 or later and check `chain --version` against the same release.

Run `chain tui --demo` from each install. Check that the library opens, `/` searches sample records and Ctrl-L locks the screen. On the test Mac with the `make test-tui` environment, run `.build/tui-venv/bin/python Tests/installed-terminal.test.py "$(command -v chain)"` to exercise the installed launcher in a real terminal session.

For a local rehearsal, run `node --test Tests/homebrew.test.mjs` and `python3 Tests/homebrew-lifecycle.test.py --output .build/brew-proof` with a fresh output directory. The lifecycle test uses synthetic packages in its own Homebrew prefix. Use a directory outside system temporary storage so Homebrew can protect its own files during installation.
