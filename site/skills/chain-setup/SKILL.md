---
name: chain-setup
description: Install the Chain CLI beta on an Apple silicon Mac and try it with sample data.
---

# Install Chain on macOS

1. Ask before running commands or making changes. Confirm Apple silicon and macOS 15 or later. Check the [setup guide](https://chainpass.dev/docs/guide.md). The CLI works without the Mac app or a TestFlight invitation.
2. Choose one installer with the owner. Verify it against [Polyphonic’s release](https://github.com/polyphonic/chain/releases) before installing.
   - Prefer Homebrew. Confirm Homebrew is available and check the [chain formula](https://github.com/polyphonic/homebrew-tap/blob/HEAD/Formula/chain.rb). With approval, run `brew install polyphonic/tap/chain`.
   - For npm, check `node -p process.arch` for `arm64` and `node --version` for Node.js 22 or later. Check `npm view chain@latest version bin repository.url` for the `chain` executable and the `polyphonic/chain` repository. With approval, run `npm install -g chain`.
3. Check `chain --version` and `chain help --all`. If the version differs, check `type -a chain` with the owner before continuing. Show how to run `chain tui --demo`, press `/` to search, Down and Enter to open a result, Ctrl-L to lock and `q` to quit while browsing.

Use sample data only. Never request credentials, open a real vault or change permissions during setup. If a check fails, stop and explain it. Don’t switch installers without approval.

For [MCP](https://chainpass.dev/docs/mcp.md), leave vault settings, grants and approvals to the owner. A successful `chain_read` gives the host plaintext. For a supported check, [Chainpass](https://chainpass.dev/docs/mcp/chainpass.md) returns a result without giving the host the credential. Never fall back to a read if a check fails.
