# Release the Chain CLI to npm, Homebrew and WinGet

## One release for all channels

Use one signed `v<version>` tag, one immutable GitHub release and one pair of detached signatures. Never add a platform suffix to the tag. Run `publish.yml` once from protected `production` with `channel: all` to verify both platforms before either channel publishes.

Run the [Windows checks](windows.md). Put `chain.exe` and the matching `opentui.dll` at the root of `chain-<version>-windows-x64.zip`. Include the project and OpenTUI notices. Check the extracted ZIP on a clean Windows account. Record its SHA-256 and place it with the npm and source archives before signing.

After publishing the GitHub release, use the two independently reviewed SHA-256 values:

```sh
gh workflow run publish.yml --repo polyphonic/chain --ref production \
  -f channel=all -f sha256="$NPM_SHA256" -f windows_sha256="$WINDOWS_SHA256" \
  -f submit_winget=true
```

Both platforms check the signed release. A fresh Windows runner validates the manifests and installs the ZIP. It checks that `chain` resolves beside `opentui.dll`, reports the release version and passes the Rust self-test. After both platforms pass, the workflow requests approval for npm staging and submits the tested manifests to Microsoft in parallel. Leave `submit_winget` off to test WinGet while still releasing npm and Homebrew. npm requires a separate 2FA approval before Homebrew can update.

For a single channel, choose `macos` with the tarball digest or `winget` with the ZIP digest in `sha256`. For an install test alone, run `ci.yml` with `windows_sha256` set to the reviewed ZIP digest. This uses the public release matching `package.json` and has no publishing credentials.

The operator needs a fork of `microsoft/winget-pkgs` and `WINGET_TOKEN` in the `winget` environment restricted to `production`. Follow Microsoft's validation and review on the PR. If a PR already exists for this version, update that branch and repeat the Windows test for any manifest changes. Once the catalog updates, check that `winget show --moniker chain --exact --source winget` resolves to `Polyphonic.Chain` and shows the submitted version.

## macOS

For beta.3, npm and Homebrew use the same signed Apple silicon CLI tarball. The Windows x64 CLI ships separately as a ZIP. The [Polyphonic tap](https://github.com/polyphonic/homebrew-tap) and [original tap](https://github.com/polyphonic/homebrew-chain) track npm's `latest` tag. The formula keeps `chain` and `chain-tui` together in `libexec/Chain.app` and links only `chain` into `bin`. The Homebrew CLI runs without Node.js. The optional skill setup script uses Node.js. The Mac app cask has its own release process.

## Version policy

Use npm `0.5.0-beta.1`, Git `v0.5.0-beta.1` and CLI bundle build `14` for the first beta. Increment the final number for each published beta. Mark the GitHub releases as prereleases. The explicit `latest` tag makes the beta the default npm install after approval. The native beta replaced `0.4.2`. The registry also contains `1.0.0` from an unrelated project. The first stable release will be `1.0.1` on the same tag. Check compatibility for consumers of the legacy `^1.0.0` range before publishing stable.

## Protect the release branch

`production` is the default branch. Use an up-to-date, signed topic branch in this repository and open a pull request. The required **Chain preflight** check runs on the branch commit using GitHub-hosted Actions, without deployment credentials. Resolve open review threads. A release candidate must retain the operator’s OpenPGP signature on its final commit. Verify the exact commit on `production` before building. A squash or rebase can replace the original signature.

Protect `v*` tags against updates and deletion. GitHub release immutability must be on before publishing. Upload every file while the release is a draft. After publication the staging job refuses mutable releases. Never move a released tag to correct a mistake. The [first beta’s verification record](release-evidence/v0.5.0-beta.1.md) records its source hash separately because that release predates this policy.

Keep the OIDC stage on a [GitHub-hosted runner supported by npm](https://docs.npmjs.com/trusted-publishers/). A self-hosted Mac can independently test trusted, signed builds, but it must not receive package credentials or run untrusted public pull requests. The `npm` and `homebrew` environments allow the `production` branch only, not other protected branches or tags.

## Review the release notes

[Draft CLI release notes](../.github/workflows/release-plan.yml) runs on changes to the CLI, release tooling and notes on protected `production`. The job proposes a stable version from Conventional Commits and the last stable tag. During the beta, increment the beta counter manually. Keep the package lock, plugin manifests, CLI version and Apple build in sync.

Read the draft in the Actions summary. The `release-notes` environment supplies the existing AI Gateway credential for the drafting step only. It sends filtered CLI changes since the previous native tag and short excerpts of the relevant public guides. The job has no publishing permissions. If it finds no eligible changes or drafting fails, write the entry manually. Never paste a Git log into the changelog.

Download `review-cli-notes`, check each claim against the candidate and edit the text. Explain what a user can do differently, any migration or recovery steps and who gets a credential. Commit `site/releases/<version>.json` with the exact `version`, the new Apple `build` as a number, a `title`, one to five plain `paragraphs` and `status` set to `reviewed`. Check the rendered Actions summary for that revision. Only `released` entries reach the public changelog and version badge. The repository and workflow summaries are public, so keep private material out of them.

## Prepare the release

Before each release, [verify both public keys](release-keys.md) on protected `production`. The workflow stops if either key or signature is missing.

Match the Claude Code and Cursor plugin versions to `package.json`. The install test uses `.build/debug/chain` by default. Rebuild it in the release checkout before testing:

```sh
make engine
swift build --force-resolved-versions --product chain
npm run test:install
npx skills add . --list
claude plugin validate .claude-plugin/marketplace.json
claude plugin validate .claude-plugin/plugin.json
```

Check that the archive includes `skills/chain`, `.claude-plugin`, `.cursor-plugin` and `packaging/brand/assets/chain-mark-flat-gold.svg`. The formula installs those files in `share/chain`. Neither installer should register an agent, run setup or change client permissions.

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

Package the corresponding source before sign-off. Review all three archives and record their SHA-256 values independently. Use a fresh output directory for each build, even if the npm version hasn't changed. Never replace a published asset.

## Configure publishing

Set the repository variables `RELEASE_OPERATOR` to the designated GitHub login and `RELEASE_GIT_FINGERPRINT` to the full, uppercase OpenPGP fingerprint for signing Git commits and tags. The key must be registered with that account. Do not use the installer signing key for Git. The workflow checks the dispatcher, reruns, release author and asset uploaders. Require review on the GitHub `npm` environment. Restrict the `npm` and `homebrew` environments to protected `production` in `polyphonic/chain`. In `homebrew`, set `HOMEBREW_TAP_TOKEN` to a fine-grained GitHub token with **Contents: Read and write** only for `polyphonic/homebrew-tap` and `polyphonic/homebrew-chain`. The source repository's `GITHUB_TOKEN` cannot update another repository. Before enabling the new command, seed the new tap's `main` branch with the reviewed beta.3 formula and verify installation in a clean prefix. Keep the original tap available for upgrades.

On npm, enable account 2FA for each maintainer and register a security key. In **chain → Settings → Publishing access**, choose **Require two-factor authentication and disallow tokens**. Review existing trusted publishers separately: OIDC can still publish directly if granted that permission.

Maintain a [GitHub Actions trusted publisher](https://docs.npmjs.com/trusted-publishers/) for owner `polyphonic`, repository `chain`, workflow `publish.yml`, environment `npm`. Allow staging only. Leave `npm publish` and `npm dist-tag` unchecked. npm expires new connections without a successful first publish within two days.

Provide recipients with the complete corresponding source for that binary, including build scripts, at no additional charge. Link it from the package listing and release alongside the binary. Check the Swift, Rust and native dependency notices in the packed archive before approval.

From the clean release commit, use Python 3.12+ to package the [rebuild instructions](rebuilding.md) and source. Point `OPENTUI` at a Git checkout of `anomalyco/opentui` tag `v0.9.17`. The script verifies the native source tree, locked Cargo archives and Git revisions. Attach `chain-<version>-source.tar.gz` alongside the signed package. Both signatures and the signed tag cover all three digests.

```sh
python3 scripts/package-source.py --opentui "$OPENTUI" --output "$assets"
```

## Sign off

Run `npm ci --prefix site --ignore-scripts` in the reviewed checkout. With all three archives in the same directory, prepare the exact notes and tag message before signing:

```sh
(cd site && node scripts/review.mjs prepare "../$assets")
```

Read the notes and compare all three digests with your independent record. Confirm the release commit and the build number. The signing operator must authorize both [detached signatures](release-keys.md). Use the independent lowercase digests in this order:

```sh
node scripts/release-signatures.mjs sign "$assets" "$NPM_SHA256" "$SOURCE_SHA256" "$WINDOWS_SHA256" "$ML_DSA_KEY"
node scripts/release-signatures.mjs verify "$assets"
```

Any change to an archive requires fresh review. Use the generated `tag.txt` as the annotation and `release.md` as the GitHub release body. Do not upload those two working files.

## Publish

Create a signed annotated `v<version>` tag on the reviewed `production` commit. GitHub must verify the tag signature. Create a draft named `Chain CLI <version>` and mark betas as prereleases. Attach exactly `chain-<version>.tgz`, `chain-<version>-source.tar.gz`, `chain-<version>-windows-x64.zip`, `SHA256SUMS`, `SHA256SUMS.asc` and `SHA256SUMS.ml-dsa-87`. Check the draft body, uploader and attachments before publishing. The workflow checks those fields against the reviewed notes and signed tag, then shows the notes again in the verification job summary before npm approval.

Start the [combined run](#one-release-for-all-channels) while `production` still points to the signed release commit. Before unpacking, the macOS job checks the digest, filename and both signatures against the keys in `packaging/signing/`. It compares the package with the checkout and verifies arm64, Developer ID signing, Gatekeeper and the stapled ticket.

The job installs the formula from the reviewed tarball, compares the installed bundle byte for byte and runs `brew test polyphonic/tap/chain`. The next job stages those same bytes for `latest` using OIDC. The runner needs npm 11.15.0 or newer. npm provenance requires a public source repository.

In npm’s [Staged Packages](https://docs.npmjs.com/staged-publishing/) tab, check the version and `latest` tag. Download the staged tarball and compare its SHA-256 with the reviewed digest. **Approve** with 2FA publishes the package and changes the default install immediately.

The `homebrew` job waits up to 30 minutes for `chain@latest` to point to the reviewed version. It downloads the public tarball and checks its SHA-256 before updating `Formula/chain.rb` in `homebrew-tap` and `Formula/tap.rb` in `homebrew-chain`. If approval takes longer or either update fails, use **Re-run failed jobs** after resolving the issue. This resumes Homebrew without staging npm again. If the digest differs, investigate the published package before retrying.

## Update the websites

After both channels pass installation checks, review each site separately:

1. **Developer site.** Change only the matching entry’s status to `released`. Run `(cd site && node scripts/releases.mjs && npm test)` and commit the JSON and generated `site/content/docs/guide/releases.mdx` together. The build generates the homepage version from the newest released entry. After the approved deployment, compare [the homepage](https://chainpass.dev), [latest.json](https://chainpass.dev/latest.json) and [release notes](https://chainpass.dev/docs/guide/releases) with `chain --version`.
2. **Chain Support.** GitHub’s `release.published` webhook creates a changelog draft. Review the title, download links and platform requirements before approving publication. Check the [changelog](https://support.chainpasswords.com/changelog) and [RSS feed](https://support.chainpasswords.com/changelog.rss) for the new version. Review [installation help](https://support.chainpasswords.com/help/install-chain) and [platform availability](https://support.chainpasswords.com/help/app-availability) separately. Publishing the changelog leaves Help articles unchanged.

## Check installation

On a clean Apple silicon Mac running macOS 15 or later, test each installer separately. Both provide a command named `chain`.

```sh
brew install polyphonic/tap/chain
brew test polyphonic/tap/chain
chain --version
```

Use `brew upgrade polyphonic/tap/chain` for updates. Existing installations can keep using `brew upgrade polyphonic/chain/tap`. Uninstall the original formula before switching because both link `chain`. For npm, run `npm install -g chain` with arm64 Node.js 22 or later and check `chain --version` against the same release.

Run `chain tui --demo` from each install. Check that the library opens, `/` searches sample records and Ctrl-L locks the screen. On the test Mac with the `make test-tui` environment, run `.build/tui-venv/bin/python Tests/installed-terminal.test.py "$(command -v chain)"` to exercise the installed launcher in a real terminal session.

[Compare the public CLI, a reviewed tarball or a local build](try-cli.md) without changing PATH. For a local rehearsal, run `node --test Tests/homebrew.test.mjs` and `python3 Tests/homebrew-lifecycle.test.py --output .build/brew-proof` with a fresh output directory. The lifecycle test uses synthetic packages in its own Homebrew prefix. Use a directory outside system temporary storage so Homebrew can protect its own files during installation.
