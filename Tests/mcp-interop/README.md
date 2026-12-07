# Current independent MCP client checks

These official SDK clients launch `ChainMCPFixture`, which uses the production
MCP server and stdio transport with synthetic memory storage. They do not access
Keychain, open authentication dialogs or change an installed host's settings.

The TypeScript client is pinned to `@modelcontextprotocol/client` 2.4.0 with its
npm integrity lock. Python uses MCP 2.3.0 and the existing 28-package
[CPython 3.12/macOS arm64 wheel lock](../host-python/requirements-macos-arm64-py312.txt).
Both are test dependencies, excluded from the shipped product. The earlier
TypeScript 1.x and Python client proofs remain useful compatibility coverage.

From the repository root, on macOS arm64 with Python 3.12 and Node 20 or newer:

```sh
npm ci --prefix Tests/mcp-interop --ignore-scripts --no-audit --no-fund
python3.12 -m venv .build/mcp-interop-python
.build/mcp-interop-python/bin/python -m pip install -r Tests/host-python/requirements-macos-arm64-py312.txt
.build/mcp-interop-python/bin/python -m pip check
make engine
swift build --force-resolved-versions --product ChainMCPFixture --jobs 2
node --test Tests/mcp-interop/typescript.test.mjs
.build/mcp-interop-python/bin/python Tests/mcp-interop/python_test.py
```

Build the Rust Apple artifact first if needed with
`python3 scripts/build-rust-engine.py --apple`; there is no engine fallback.
Run the two engine configurations sequentially. `CHAIN_MCP_FIXTURE_BINARY` can
select a saved fixture build; each script refuses a differently named executable.

Seven TypeScript and six Python cases exercise legacy/automatic negotiation,
fresh reconnects, schemas/annotations, legacy lists and metadata pages with granted field descriptors and scope expiry,
reads using the discovered ID/name, redacted error guidance, exact field grants, denial, revocation,
cancellation and disconnect during approval, and a record changed before output.
Legacy ping calls produce expected Python deprecation warnings, which are not
suppressed. The raw process suite additionally covers malformed/oversized frames,
notifications, slow readers and incomplete output:

```sh
CHAIN_TEST_BINARY=.build/debug/chain node --test Tests/protocol.test.mjs Tests/mcp-transport.test.mjs Tests/owner-protocol.test.mjs
```

Chain supports the `2025-06-18` and `2025-11-25` handshake protocols. Both SDKs
negotiate `2025-11-25` in the tested automatic and legacy modes. Chain does not
implement `2026-07-28`. An explicit modern pin has different SDK semantics:

- [TypeScript](https://ts.sdk.modelcontextprotocol.io/v2/protocol-versions)
  probes support and rejects connection with `ERA_NEGOTIATION_FAILED`.
- [Python](https://py.sdk.modelcontextprotocol.io/protocol-versions/)
  adopts the pin locally without negotiation; its first tool request fails
  against Chain's handshake requirement. Reading a locally pinned version is
  not evidence that a server supports it.

These are two independently implemented SDK client processes, not acceptance
tests of Claude Desktop, Codex or another installed host's UI/configuration.
Native custody, authentication and shipping-bundle acceptance remain separate.
