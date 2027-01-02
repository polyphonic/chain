# Working on Chain

- Use signed Conventional Commits: `type(scope): short summary`. Group a complete feature with its tests. Leave the body empty unless a crucial detail, such as a security invariant or an incompatible migration, would otherwise be lost. Roughly five commits in a hundred should need a body; this is a guideline, not a quota.

- Use the `humanizer` skill on all prose for notes, documentation, release notes, package listings and websites, including drafts produced by release tools. Check the edited copy against the actual build and install commands.
- The only theme names are **18K** and **999**, including in the terminal, design guide and accessible labels. Use uppercase K and never add a metal name. Describe light and dark appearance separately. Preserve compatibility with saved preferences.

- Sign every commit with the user's configured GPG key. Never disable `commit.gpgsign`, use `--no-gpg-sign`, or substitute another signing identity. If GPG access fails, keep the changes uncommitted and report the access error; do not publish unsigned commits.
- Read README.md, docs/mcp.md, and docs/threat-model.md before changing credential behavior.
- Use only synthetic credentials in tests, examples, logs, and screenshots.
- Reuse Apple Security/LocalAuthentication/CryptoKit and upstream encryption engines. Do not implement custom vault cryptography or use private Apple APIs.
- Keep core dependencies to a minimum. Review transitive and statically linked code, pin required versions and enable only the features each target needs. Keep optional dependencies in their plugins. Installing a plugin grants no vault access.
- Keep ChainCore portable to Swift apps. Keep Process-based integrations in ChainCLI or the dedicated macOS ChainClient host adapter, never in ChainCore/ChainApple or an app extension.
- Default deny for agents; never expose grant mutation, generic shell execution, or arbitrary Keychain searches through MCP.
- Preserve the distinction between Chain-owned Keychain items and Apple Passwords. Document unsupported features explicitly.
- Verify behavior with Swift tests and the real stdio protocol test. A skipped native integration test is not a successful proof.
- Preserve user changes and existing history.
- Packaging/publishing instructions live in docs/releasing.md. Never publish merely because a package or workflow exists.
- Follow any additional checkout instructions in `AGENTS.local.md`.
- Preserve the terminal direction: calm defaults with advanced shortcuts. Security-sensitive editing, lock behavior and accessible focus/contrast take precedence over cosmetic changes.

## Development vaults

- `HQ` and `Mac` are real, owner-managed vaults. Treat their files, registrations, backups and synced copies as off-limits during development. Never open, copy, modify, reset, share or grant access to them for a test. Leave all other existing vaults alone too.
- Create disposable vaults from scratch for each run. Use invented records, an explicit test path or UUID and a private temporary directory outside sync. Never fall back to the default vault or use a copy of a real vault as a fixture.
- For standalone tests, give each run its own `CHAIN_HOME`. Signed Mac builds share persistent Keychain and App Group state outside `CHAIN_HOME`. Run signed vault tests in a disposable macOS login with no personal iCloud account. See `docs/apple-signing.md`.
- Only clean up files and registrations created by the current run. If a target is ambiguous, stop. Never ask for a real master password or put credentials in test evidence.
