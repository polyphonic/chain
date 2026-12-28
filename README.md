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

Find a login, copy a verification code or manage your SSH keys without leaving the terminal. Open the KeePass `.kdbx` file you already use or start a Chain vault in iCloud Keychain. You choose exactly which fields your agents can read.

<p align="center">
  <a href="https://chainpasswords.com/beta">
    <img
      src="https://testflight.apple.com/images/tf-web-ios-512-light.png"
      width="48"
      height="48"
      alt=""
    ><br><br>
    <strong>Join the TestFlight</strong>
  </a>
</p>

[Architecture](ARCHITECTURE.md) · [Apple](apple/ARCHITECTURE.md) · [Windows](windows/ARCHITECTURE.md) · [Linux](linux/ARCHITECTURE.md) · [Terminal](terminal/chain-tui/README.md)

## Install Chain

On Linux, [build the KeePass CLI, terminal UI and MCP server from source](linux/ARCHITECTURE.md). This is a development build for x86-64 and ARM64 Linux with glibc.

The packaged CLI beta runs on Apple silicon Macs with macOS 15 or later. Windows support is coming soon.

Choose one installer. Both include the same signed CLI and terminal UI.

**npm** (arm64 Node.js 22 or later)

```sh
npm install -g chain
```

**Homebrew** (no Node.js required)

```sh
brew install polyphonic/chain/tap
```

Chain’s first native npm release was `0.5.0-beta.1`. Versions through `0.4.2` and `1.0.0` belong to a different project.

## Try the demo

```sh
chain tui --demo
```

Press `/` to search the sample logins, Enter to open one and Ctrl-L to lock. When you’re ready, run `chain tui` to open your own vault.

## Let an agent use a credential

An agent can ask which AWS account a profile belongs to. With Chainpass, you choose the profile and approve the check on your Mac. The AWS CLI gets the credential. The agent gets the account number. You can review the request in Chain’s activity history.

A [scoped MCP read](https://chainpass.dev/docs/mcp) works differently: the requesting host receives the field you grant in plain text. [Choose the right connection](https://github.com/polyphonic/chain/blob/production/docs/mcp.md).

[Terminal guide](https://chainpass.dev/docs/tui) · [CLI reference](https://chainpass.dev/docs/cli) · [Release notes](https://chainpass.dev/docs/guide/releases) · [Support](https://support.chainpasswords.com/)

Chain core is [open source](https://github.com/polyphonic/chain/blob/production/LICENSE) under GPL-3.0-only. We welcome pull requests. Changes to sensitive code require maintainer verification. Read the [contribution guide](https://github.com/polyphonic/chain/blob/production/CONTRIBUTING.md) or [report a security issue privately](https://github.com/polyphonic/chain/blob/production/SECURITY.md).

[Signed downloads and corresponding source](https://github.com/polyphonic/chain/releases) · [Build and usage guide](https://github.com/polyphonic/chain/blob/production/docs/terminal-guide.md) · [Notices](https://github.com/polyphonic/chain/blob/production/NOTICE)
