# Contributing

We welcome pull requests for documentation, examples, client integrations, tests and interface improvements. Open an issue first if you want feedback on a larger change. Chain core uses the [GPL-3.0-only license](LICENSE).

## When to request verification

Changes to vault storage, authentication, agent permissions, signing or distribution require maintainer verification before merge. The same applies to build scripts, dependencies and automation that can change what ships. You can propose a change to any of these areas.

Before starting, contact [Chain support](mailto:support@chainpasswords.com?subject=Chain%20core%20verification) with your GitHub handle, the paths you expect to change and a short explanation of how you will test it. A maintainer will agree on the scope with you and independently check the change against a disposable vault or build. Use the [private security reporting form](https://github.com/polyphonic/chain/security/advisories/new) for vulnerabilities.

The [Core verification check](.github/workflows/verification.yml) lists sensitive areas in its run summary. For pull requests from forks and Dependabot, look there for the warning. On other pull requests, the bot also updates a comment. If the check flags an unrelated file, revert that file or split the changes into separate pull requests. If the change needs that file, explain why and link the public discussion if there is one. The warning is advisory. Maintainers verify the final diff, including changes outside the flagged paths.

## Dependency updates

Dependabot opens Cargo pull requests for security fixes only. Review routine Rust upgrades monthly. Check native library pins on each platform, regenerate the Rust notices and run the workspace and integration tests before merging. Review security alerts as they arrive.

For npm, Dependabot waits seven days before proposing routine updates. The site, root development tools and independent test host can receive automatic patch and minor updates after preflight and PR checks pass. Only signed Dependabot changes to an existing set of exact pins and its lockfile qualify. Major updates, minor updates below 1.0, lockfile-only changes and GitHub Actions updates need review.

Every branch runs the distribution, dependency policy and brand checks on Linux. Preflight tests the root npm tools when their pins change. Changes to the site or its inputs also trigger a site build and Chromium tests.

Swift CodeQL runs on pull requests and production pushes that touch native code, its build inputs or `Tests/host`. For Dependabot SDK updates, the Mac job also tests the host against a Swift fixture. GitHub checks only the first 300 changed files for workflow triggers. If a large native change misses the scan, start Swift CodeQL manually on the branch. It also runs weekly on `production`.

## Testing

[Report a bug](https://github.com/polyphonic/chain/issues) with a reproducible example, or ask about the project on Discord. For build instructions and terminal examples, see the [terminal guide](docs/terminal-guide.md). [Test a candidate beside Homebrew](docs/try-cli.md) without replacing your installed CLI.

Report security issues privately as described in [SECURITY.md](SECURITY.md). Use synthetic vaults and credentials. Never attach a real vault, password or recovery code.

On an Apple silicon Mac with Xcode, Swift 6.4 and Rust 1.89:

```sh
rustup target add aarch64-apple-darwin aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios
make test
make test-tui
make test-owner test-mcp
```

`npm ci` installs the maintainer hooks. Use signed, feature-sized Conventional Commits. Include the regression test for a change in credential handling. Record which checks used a signed host and which used synthetic fixtures. [Signing](docs/apple-signing.md) and [distribution](docs/releasing.md) have separate prerequisites.
