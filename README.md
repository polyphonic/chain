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
    <strong>Request iOS Early Access</strong>
  </a>
</p>

## Install Chain

On Apple silicon Macs with macOS 15 or later, choose either installer. Both include the same signed CLI and terminal UI.

**npm** (arm64 Node.js 22 or later)

```sh
npm install -g chain
```

**Homebrew** (no Node.js required)

```sh
brew install polyphonic/tap/chain
```

Already using the original tap? Run `brew upgrade polyphonic/chain/tap`. Both formulas link the same `chain` command, so install only one.

**Mac app:** [Download Chain Beta](https://chainpasswords.com/downloads) for Apple silicon with macOS 26 or later, or run `brew install --cask polyphonic/tap/chain-beta`. The app and CLI install separately.

Chain’s first native npm release was `0.5.0-beta.1`. Versions through `0.4.2` and `1.0.0` belong to a different project.

**Windows x64:** Download the [CLI beta ZIP](https://github.com/polyphonic/chain/releases/tag/v0.5.0-beta.3) and extract it. Keep `chain.exe` and `opentui.dll` together.

**Linux:** [Build the KeePass CLI, terminal UI and MCP server from source](linux/ARCHITECTURE.md). This is a development build for x86-64 and ARM64 Linux with glibc.

Keep your Chain clients up to date for security fixes.

## Try the demo

```sh
chain tui --demo
```

Press `/` to search the sample logins, Enter to open one and Ctrl-L to lock. When you’re ready, run `chain tui` to open your own vault.

## Let an agent use a credential

An agent can ask which AWS account a profile belongs to. With Chainpass, you choose the profile and approve the check on your Mac. The AWS CLI gets the credential. The agent gets the account number. You can review the request in Chain’s activity history.

A [scoped MCP read](https://chainpass.dev/docs/mcp) works differently: the requesting host receives the field you grant in plain text. [Choose the right connection](https://github.com/polyphonic/chain/blob/production/docs/mcp.md).

[Terminal guide](https://chainpass.dev/docs/tui) · [CLI reference](https://chainpass.dev/docs/cli) · [Release notes](https://chainpass.dev/docs/guide/releases) · [Support](https://support.chainpasswords.com/)

## Architecture

[Overview](ARCHITECTURE.md) · [Apple](apple/ARCHITECTURE.md) · [Windows](windows/ARCHITECTURE.md) · [Linux](linux/ARCHITECTURE.md) · [Terminal](terminal/chain-tui/README.md)

Chain core is [open source](https://github.com/polyphonic/chain/blob/production/LICENSE) under GPL-3.0-only. We welcome pull requests. Changes to sensitive code require maintainer verification. Read the [contribution guide](https://github.com/polyphonic/chain/blob/production/CONTRIBUTING.md) or [report a security issue privately](https://github.com/polyphonic/chain/blob/production/SECURITY.md).

[Signed downloads and corresponding source](https://github.com/polyphonic/chain/releases) · [Build and usage guide](https://github.com/polyphonic/chain/blob/production/docs/terminal-guide.md) · [Notices](https://github.com/polyphonic/chain/blob/production/NOTICE)
