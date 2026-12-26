<p align="center">
  <img
    src="https://raw.githubusercontent.com/polyphonic/chain/dbd908765466c00b33b2ce51146aa6e31d13819e/brand/assets/banners/veil/LinkedIn-Profile-1584x396.png"
    alt="Chain"
    width="100%"
  >
</p>

<p align="center">
  <strong>Open-source password manager for humans and agents.</strong>
</p>

Search logins, copy verification codes and manage SSH keys from your Mac terminal. Open a KeePass `.kdbx` file or create a Chain vault in iCloud Keychain. Your KeePass file still opens in other KeePass apps.

<p align="center">
  <a href="https://chainpasswords.com/beta">
    <img
      src="https://testflight.apple.com/images/tf-web-ios-512-light.png"
      width="48"
      height="48"
      alt=""
    ><br>
    <strong>Join the Chain beta waitlist</strong>
  </a><br>
  We send iPhone and iPad invitations through TestFlight and Mac invitations by
  email.<br>
  Windows and Linux support is coming soon.
</p>

## Try Chain

You can use the CLI without an invitation. On an Apple silicon Mac with macOS 15 or later:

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
