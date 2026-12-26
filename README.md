# Chain

<p align="center">
  <img src="chain.png" alt="A gold chain" width="720">
</p>

<p align="center">
  <strong
    >We're not asking you to trust us. We're asking you to trust
    yourself.</strong
  >
</p>

Chain is a password manager for the Mac terminal. Search logins, copy verification codes and manage SSH keys. Open a KeePass `.kdbx` file or create a Chain vault in iCloud Keychain. Your KeePass file still opens in other KeePass apps.

[Join the app beta](https://chainpasswords.com/beta) for TestFlight invitations on iPhone and iPad or a separate Mac invitation by email. You can use the CLI today without an invitation.

## Try Chain

On an Apple silicon Mac with macOS 15 or later:

```sh
brew install polyphonic/chain/tap
chain tui --demo
```

Press `/` to search the sample logins, Enter to open one and Ctrl-L to lock. Run `chain tui` to open your own vault.

Prefer npm? With arm64 Node.js 22 or later, use `npm install -g chain` **instead of** Homebrew. Both install the same signed beta. Older npm releases through `0.4.2` and `1.0.0` belong to a different project.

## Let an agent use a credential

An agent can ask which AWS account a profile belongs to. With Chainpass, you choose the profile and approve the check on your Mac. The AWS CLI gets the credential. The agent gets the account number. You can review the request in Chain’s activity history.

A [scoped MCP read](https://chainpass.dev/docs/mcp) works differently: the requesting host receives the field you grant in plain text. [Choose the right connection](https://github.com/polyphonic/chain/blob/production/docs/mcp.md).

[Terminal guide](https://chainpass.dev/docs/tui) · [CLI reference](https://chainpass.dev/docs/cli) · [Release notes](https://chainpass.dev/docs/guide/releases) · [Support](https://support.chainpasswords.com/)

Chain core is [open source](https://github.com/polyphonic/chain/blob/production/LICENSE) under GPL-3.0-only. For security reasons, only maintainers make code changes. Read our [contributing policy](https://github.com/polyphonic/chain/blob/production/CONTRIBUTING.md) or [report a security issue privately](https://github.com/polyphonic/chain/blob/production/SECURITY.md).

[Signed downloads and corresponding source](https://github.com/polyphonic/chain/releases) · [Build and usage guide](https://github.com/polyphonic/chain/blob/production/docs/terminal-guide.md) · [Notices](https://github.com/polyphonic/chain/blob/production/NOTICE)
