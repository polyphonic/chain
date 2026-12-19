---
name: chain-setup
description: Check package availability, install the Chain CLI on macOS and try it with sample data.
---

# Install Chain on macOS

1. Ask before running commands or making changes. Confirm macOS 15 or later and the owner's preferred package manager. Check `/docs/guide.md` on the documentation host. The native packages are pending publication. Stop if you cannot verify the chosen package.
2. For npm or pnpm, check for Node.js 22 or later and verify Polyphonic's native `chain` executable with `npm view chain@next version bin`. Skip the legacy package. For Homebrew, verify that Polyphonic has published the `polyphonic/chain/tap` formula.
3. With approval, run just one command: `npm install -g chain@next`, `pnpm add -g chain@next` or `brew install polyphonic/chain/tap`. Check `chain --version` and `chain help --all`. Use `chain tui --demo` for sample data. Explain `/` to search, Enter for details, Ctrl-L to lock and `q` to quit.
4. For MCP questions, read `/docs/mcp.md` and `/docs/mcp/grants.md`. New vaults deny agent access by default. Explain that the calling host receives each authorized value. Leave device settings, vault access, approvals and grants to the owner.

Never request, retrieve, log or paste a secret. Never open a real vault or modify permissions as part of setup. If the user needs a host that never sees plaintext, explain why `chain_read` does not meet that requirement.
