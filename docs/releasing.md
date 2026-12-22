# Native npm release

Match the Claude Code and Cursor plugin versions to `package.json`. Run `npm run test:install`, `npx skills add . --list` and `claude plugin validate` with each `.claude-plugin` manifest path. Check the packed `skills/chain` directory, both plugin directories and the Cursor logo before testing the Homebrew formula. Neither installer should run the skill’s setup script.

Increment the [Apple build number](apple-signing.md) and run `npm run build` with arm64 Node.js on an Apple silicon Mac. The package requires macOS 15 or later. Both `chain` and `chain-tui` must contain only arm64 code and load their libraries from macOS.

Sign the host and terminal with Developer ID and the correct entitlements, notarize and staple the bundle, and verify a clean installation. Check that the shared folder still reads **Chain** in Finder after an upgrade. The package includes both executables and the license notices. Validate locally before packaging:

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
