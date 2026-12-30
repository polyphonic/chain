# Local plugin API: scoped-read v1

A trusted local plugin can request one owner-granted field by item UUID and field name. The plugin process receives the value. The same protocol runs over private MCP stdio for Chain vaults in Apple Keychain and registered KeePass files. Installing a plugin, negotiating the interface and opening a transport create no grants.

On Mac, the owner must [check device and vault access](mcp.md#control-access-on-mac) before connecting. New vaults deny agent access. Use `--vault UUID` for Keychain or `--db UUID` for a KeePass registration. Disabling access stops further reads on open connections and leaves existing grants in place.

1. The owner chooses the binary, vault, item, field, expiry and approval mode. The trusted launcher supplies the agent label as a process argument. For unattended use, pass `--no-prompt`; a prompt-required grant is then denied. A KeePass vault also needs an open sharing window for the label.
2. Send MCP `initialize` with a request ID, `clientInfo`, `protocolVersion: "2025-11-25"` and this client capability:

   ```json
   {"experimental":{"chain/scoped-read":{"version":"1"}}}
   ```

   Require the same protocol version and exact scoped-read object under `result.capabilities.experimental` before sending any credential reference. An unsupported version returns an initialization error; an older binary may ignore the capability. Stop in both cases.
3. Send `notifications/initialized`. In this session `tools/list` advertises only `chain_read`; `tools/call` accepts only that tool. Its arguments are exactly `{"id":"<item UUID>","field":"<field name>"}`. Each call needs its own request ID. Keep stdin open through the response. Check JSON-RPC errors and `result.isError` before decoding the single text content block as JSON and reading `value`. Treat failed batches as unavailable. Never log the response or retry under another identity or prompt policy.

This profile narrows a cooperative local client's session. The owner's grants govern disclosure; a launcher label is not a verified remote workspace identity. A receipt records Chain's authorization and handoff, not the eventual use of the value.

## Hermes reference integration

| Operation                 | Required launcher label | Plaintext recipient and destination                                                                                                                                              |
| ------------------------- | ----------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Resolve a startup mapping | `hermes-startup`        | Hermes process environment, under an explicitly configured variable name. Requires noninteractive approval.                                                                      |
| Fill a login              | `hermes-fill`           | Hermes' supervised login backend, then the password field at an owner-configured exact HTTPS origin. The model-facing result is a status. Requires a backend admitted by Hermes. |

The owner revokes either grant through Chain. Future calls fail; revocation cannot recall an earlier disclosure. The [Hermes adapter](../integrations/hermes-chain/README.md) shows the configuration and conformance suite. Remote workload pairing, operation-only provider calls and replay reconciliation require a separate broker and are not provided by scoped-read.

## Environment files

The [dotenvx adapter](../integrations/dotenvx/README.md) is a separate owner command. It uses the same authenticated file records as the CLI. It receives the selected document and key in its own process. It cannot use scoped-read to retrieve an attachment. Chain loads neither adapter into the vault process.
