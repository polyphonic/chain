# Native npm release

Build both macOS architectures with `npm run build:universal`. Sign the host and terminal with Developer ID and the correct entitlements, notarize and staple the bundle, and verify a clean installation. The package includes both executables and the license notices. Validate locally before packaging:

```sh
CHAIN_PUBLISH_APPROVED=1 node scripts/check-release.mjs
npm pack
shasum -a 256 chain-*.tgz
```

Attach the reviewed tarball to a GitHub release tagged `v<package version>`. Set up npm trusted publishing for GitHub Actions, owner `polyphonic`, repository `chain`, workflow `publish.yml`, environment `npm`. Require reviewer approval on that GitHub environment and protect `main`. Trusted publishing uses OIDC, without an npm token in the repository.

Provide recipients with the complete corresponding source for that binary, including build scripts, at no additional charge. Link it from the package listing and release alongside the binary. Check the Swift, Rust and native dependency notices in the packed archive before approval.

The workflow runs only on manual dispatch from protected `main`. Supply the SHA-256 of the reviewed tarball. It checks the package against this checkout, verifies both architectures, Developer ID signing, Gatekeeper and the stapled ticket, then publishes those exact bytes under `next`. A tag or merge alone does not publish. Keep the current `latest` tag until a maintainer separately authorizes promotion.
