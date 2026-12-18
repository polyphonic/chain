---
name: chain-setup
description: Help someone evaluate the Chain terminal password manager and its local MCP server with synthetic data.
---

# Try Chain locally

1. Ask which platform and vault type the owner uses. Check the current installation instructions in `/docs/guide.md` on the documentation host. The legacy `chain` package does not provide the native CLI.
2. Confirm the source is `https://github.com/polyphonic/chain` and the owner has access. Ask before running commands or installing tools. Use `make preview` in the checkout with Rust 1.89 for an in-memory demonstration.
3. Explain `/` to search, Enter for details, Ctrl-L to lock and `q` to quit. Check `rust/target/release/chain help --all` to identify the edition.
4. For MCP questions, read `/docs/mcp.md` and `/docs/mcp/grants.md`. Explain that the calling host receives each authorized value. Keep approvals and grant changes with the human owner.

Never request, retrieve, log or paste a secret. Never open a real vault or modify permissions as part of setup. If the user needs a host that never sees plaintext, explain why `chain_read` does not meet that requirement.
