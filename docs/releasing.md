# Native npm release

This guide covers the CLI. Chain for Mac is in development and is planned as a direct download signed with Developer ID.

## Prepare release notes

The [notes workflow](../.github/workflows/release-plan.yml) drafts changes since the previous native CLI tag, including prerelease tags. Git-cliff separately proposes a stable version from stable `vX.Y.Z` tags. With no native stable tag it proposes `v1.0.1`, since npm already has `chain@1.0.0`. Choose prerelease versions on `next` separately. The draft uses the actual package version. Rerun the workflow on the release revision after a version change.

From the repository root, check the proposal with git-cliff 2.14.2:

```sh
python3 Tests/release-plan.test.py "$(command -v git-cliff)"
git cliff --config cliff.toml --no-exec --unreleased --bumped-version
```

The test uses a temporary clone. The proposal covers changes under `Sources/`, `rust/`, `bin/` and the root `package.json`. A site-only change leaves the CLI version alone. Omit `--bumped-version` to inspect the changes. The summary lists each identical line once per section. Check for overlapping changes and distinct migration instructions before updating the manifest.

The `release-notes` GitHub environment supplies `AI_GATEWAY_API_KEY` to the drafting step only. The job sends filtered change subjects, short body excerpts and component names through Vercel AI Gateway. It includes excerpts from the relevant CLI and terminal guides so the writer can check commands and shortcuts. Keep secrets out of Git history. Download the private `review-cli-notes` artifact from the workflow run. Check its claims against the signed build, edit the wording with Humanizer and remove anything that did not ship.

Save the reviewed JSON as `site/releases/<version>.json`. Keep `status` set to `preview` until the tagged package is available on GitHub and npm. Then set it to `released`, run `node scripts/releases.mjs` from `site` and commit the entry and [generated page](../site/content/docs/guide/releases.mdx) together. Use the same reviewed text on the GitHub release. The website links each released version to its tag and exact npm version. The draft job has no publishing permissions.

## Verify the package

Build both macOS architectures with `npm run build:universal`. Sign the host and terminal with Developer ID and the correct entitlements, notarize and staple the bundle, and verify a clean installation. The package includes both executables and the license notices. Validate locally before packaging:

```sh
CHAIN_PUBLISH_APPROVED=1 node scripts/check-release.mjs
npm pack
shasum -a 256 chain-*.tgz
```

Attach the reviewed tarball to a GitHub release tagged `v<package version>`. Protect `production` and require review on the GitHub `npm` environment. The workflow runs only on manual dispatch from protected `production`.

On npm, enable account 2FA for each maintainer and register a security key. In **chain → Settings → Publishing access**, choose **Require two-factor authentication and disallow tokens**. Review existing trusted publishers separately: OIDC can still publish directly if granted that permission.

When ready for the first release, add a [GitHub Actions trusted publisher](https://docs.npmjs.com/trusted-publishers/) for owner `polyphonic`, repository `chain`, workflow `publish.yml`, environment `npm`. Allow staging only. Leave `npm publish` and `npm dist-tag` unchecked. npm expires new connections without a successful first publish within two days.

Provide recipients with the complete corresponding source for that binary, including build scripts, at no additional charge. Link it from the package listing and release alongside the binary. Check the Swift, Rust and native dependency notices in the packed archive before approval.

The macOS build statically links libusb under LGPL 2.1 or later. Include the exact libusb source from the locked `libusb1-sys` crate, any patches and the source or object files needed to relink the executable. Verify that the release instructions let a recipient rebuild with a modified libusb without access to Polyphonic signing keys.

Dispatch `publish.yml` with the SHA-256 of the reviewed tarball. It checks the package against the checkout, verifies both architectures, Developer ID signing, Gatekeeper and the stapled ticket, then stages the verified bytes for `next` using OIDC. The runner needs npm 11.15.0 or newer. npm provenance requires a public source repository.

In npm’s [Staged Packages](https://docs.npmjs.com/staged-publishing/) tab, check the version and `next` tag. Download the staged tarball and compare its SHA-256 with the reviewed digest. **Approve** with 2FA publishes the package. Keep `latest` until a maintainer separately authorizes promotion.
