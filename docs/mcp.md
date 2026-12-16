# Agent access over stdio

Each server process uses one vault and one agent name. Configure a separate named connection in the host for each vault. The agent cannot list vaults or switch between them through a tool call.

For a Chain vault in Apple Keychain, find the UUID with `chain vault list`. Set the trusted launcher to run `chain --vault UUID mcp --agent NAME`. For a registered KeePass vault, open the sharing window in the terminal and use the exact `chain mcp --db UUID --agent NAME` command it displays. This UUID identifies the local registration. Older configurations using `--kdbx-vault` still work.

On Mac, the device and selected vault must both permit agent access. The owner grants access to specific items and fields. Grants can expire or require approval on each read. `--no-prompt` denies reads that require approval.

## Find and read a granted field

After `initialize` and `notifications/initialized`, the host uses `tools/list` for discovery. The default tools support this sequence:

1. Call `chain_list` with `{"search":"fixture","limit":10,"includeFields":true}`. Search matches titles. Each matching item includes an `id` and `fieldScopes` with granted names, approval requirements and expiry. To fetch another page, pass `nextCursor` as `cursor` with the same filters and limit.
2. Pass the item's `id` and the chosen scope's `name` to `chain_read`, for example `{"id":"00000000-0000-0000-0000-000000000042","field":"value"}`. Chain rechecks permission. On success, parse `result.content[0].text` as JSON and read `value`. The host receives the secret and may retain it.
3. Call `chain_audit` with `{}` to see this agent's recent receipts.

Clients that negotiate `io.polyphonic.chain/scoped-read` version `1` get only `chain_read` and must already know the item ID and field. A denied request cannot create a grant. Check `result.structuredContent.error` for guidance. Do not retry a denial or audit failure as a transport error.

The server supports stdio protocol versions `2025-06-18` and `2025-11-25`. See the [interoperability tests](../Tests/mcp-interop/README.md) for version negotiation.
