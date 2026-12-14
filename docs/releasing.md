# Release the Chain CLI to npm and Homebrew

Both installers use the same signed macOS CLI tarball. The [Homebrew tap](https://github.com/polyphonic/homebrew-chain) tracks `chain@next`, including prereleases. The formula keeps the CLI's `Chain.app` bundle under `libexec` and links only `chain` into `bin`. It needs neither Node.js nor a separate ZIP. The graphical Mac and iOS apps ship through the App Store.

## Prepare the release

Build both macOS architectures with `npm run build:universal`. Sign the host and terminal with Developer ID and the correct entitlements, notarize and staple the bundle, and verify a clean installation. The package includes both executables and the license notices. Validate locally before packaging:

```sh
CHAIN_PUBLISH_APPROVED=1 node scripts/check-release.mjs
npm pack
shasum -a 256 chain-*.tgz
```

Attach `chain-<version>.tgz` to a GitHub release tagged `v<version>`. The workflow runs only on manual dispatch from protected `main`.

## Configure publishing

Require review on the GitHub `npm` environment. Restrict the `npm` and `homebrew` environments to `main` in `polyphonic/chain`. In `homebrew`, set `HOMEBREW_TAP_TOKEN` to a fine-grained GitHub token with **Contents: Read and write** only for `polyphonic/homebrew-chain`. The source repository's `GITHUB_TOKEN` cannot update another repository. Make the tap public at launch so Homebrew can clone it.

On npm, enable account 2FA for each maintainer and register a security key. In **chain → Settings → Publishing access**, choose **Require two-factor authentication and disallow tokens**. Review existing trusted publishers separately: OIDC can still publish directly if granted that permission.

When ready for the first release, add a [GitHub Actions trusted publisher](https://docs.npmjs.com/trusted-publishers/) for owner `polyphonic`, repository `chain`, workflow `publish.yml`, environment `npm`. Allow staging only. Leave `npm publish` and `npm dist-tag` unchecked. npm expires new connections without a successful first publish within two days.

Provide recipients with the complete corresponding source for that binary, including build scripts, at no additional charge. Link it from the package listing and release alongside the binary. Check the Swift, Rust and native dependency notices in the packed archive before approval.

## Publish

Dispatch `publish.yml` with the SHA-256 of the reviewed tarball. The macOS job checks the package against the checkout and verifies both architectures, Developer ID signing, Gatekeeper and the stapled ticket. It installs the formula from the reviewed tarball, compares the installed bundle byte for byte and runs `brew test polyphonic/chain/tap`. The next job stages those same bytes for `next` using OIDC. The runner needs npm 11.15.0 or newer. npm provenance requires a public source repository.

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
