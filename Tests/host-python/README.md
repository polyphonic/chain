# Independent Python MCP client proof

This uses the official Python MCP SDK against `ChainMCPFixture`, which serves the
production stdio transport with synthetic memory storage. It does not connect to
a real vault or change native Keychain preferences. The SDK is a test dependency;
it is not included in the shipped CLI or npm package.

The wheel lock currently covers **CPython 3.12 on macOS arm64**. It pins all 28
resolved packages and the exact wheel hashes used for this proof. Other Python
versions/platforms need separately reviewed wheel hashes; do not bypass hash
checking to run this file. A lock is reproducibility evidence, not a security
audit of all upstream packages.

From the repository root:

```sh
swift build --force-resolved-versions --product ChainMCPFixture
python3.12 -m venv .build/python-host-venv
.build/python-host-venv/bin/python -m pip install --require-hashes -r Tests/host-python/requirements-macos-arm64-py312.txt
.build/python-host-venv/bin/python -m pip check
.build/python-host-venv/bin/python Tests/host-python/memory-proof.py
```

`CHAIN_MCP_FIXTURE_BINARY` can select another build of the synthetic fixture.
Do not point it at the production CLI. The default resolves independently of the
calling directory. Each connection and request has a deadline; exiting the SDK
context closes its child. Tests never print a disclosed value on success.

Seven tests cover automatic discovery fallback and explicit legacy negotiation,
default denial after reconnect, exact field scope, forbidden owner tools,
revocation during storage, changed approval, expiry, unknown policy, oversized
results, and cancellation during storage/approval. The cancellation tests wait
for a synthetic operation marker before cancelling and check the following
response/audit. The raw protocol suite separately asserts that no secret bytes
are emitted after cancellation.

Python SDK 2.3.0's [automatic negotiation](https://py.sdk.modelcontextprotocol.io/protocol-versions/)
falls back to Chain's `2025-11-25` handshake. This does not add support for the
`2026-07-28` protocol or prove acceptance in a desktop agent host. Run the
independent TypeScript SDK and raw transport tests as well; see
[the MCP contract](../../docs/mcp.md).
