# Agent access over stdio

Each server process uses one vault and one agent name. Configure a separate named connection in the host for each vault. The agent cannot list vaults or switch between them through a tool call.

For a Chain vault in Apple Keychain, find the UUID with `chain vault list`. Set the trusted launcher to run `chain --vault UUID mcp --agent NAME`. For a registered KeePass vault, open the sharing window in the terminal and use the exact `chain mcp --db UUID --agent NAME` command it displays. This UUID identifies the local registration. Older configurations using `--kdbx-vault` still work.

## Control access on Mac

The signed CLI works with the Mac app closed. New vaults deny agent access. Check the device setting and enable only the vault you intend to share:

```sh
chain agent access status --device
chain agent access enable --vault UUID
chain agent access status --vault UUID
chain agent access disable --vault UUID
```

For a KeePass file, use `--db UUID` with the terminal registration ID. Each change requires Mac authentication. `chain agent access pause --device` stops reads across all vaults on this Mac. `chain agent access resume --device` restores the individual settings. Enabling a vault while paused leaves the pause in place.

`active` means both settings allow access. The owner must still grant specific items and fields. Disabling access stops further reads on open connections and preserves the grants. Revoke a grant to remove it permanently. Grants can expire or require approval on each read. `--no-prompt` denies reads that require approval.

## Find and read a granted field

After `initialize` and `notifications/initialized`, the host uses `tools/list` for discovery. The default tools support this sequence:

1. Call `chain_list` with `{"search":"fixture","limit":10,"includeFields":true}`. Search matches titles. Each matching item includes an `id` and `fieldScopes` with granted names, approval requirements and expiry. To fetch another page, pass `nextCursor` as `cursor` with the same filters and limit.
2. Pass the item's `id` and the chosen scope's `name` to `chain_read`, for example `{"id":"00000000-0000-0000-0000-000000000042","field":"value"}`. Chain rechecks permission. On success, parse `result.content[0].text` as JSON and read `value`. The host receives the secret and may retain it.
3. Call `chain_audit` with `{}` to see this agent's recent receipts.

Clients that negotiate `chain/scoped-read` version `1` get only `chain_read` and must already know the item ID and field. A denied request cannot create a grant. Check `result.structuredContent.error` for guidance. Do not retry a denial or audit failure as a transport error.

The server supports stdio protocol versions `2025-06-18` and `2025-11-25`. See the [interoperability tests](../Tests/mcp-interop/README.md) for version negotiation.

## Configure a client

On Mac, run `chain agent config --client opencode --agent build --vault UUID` to print a server entry. Replace `--vault UUID` with `--db UUID` for a registered KeePass vault. If the Mac app gave you a `CHAIN_HOME` directory for file sharing, set it in the server environment as well. Keep the file sharing window open.

Choose `opencode`, `hermes`, `claude`, `cursor` or `vscode` for `--client`. Review the output before adding it to your client settings. The command leaves your settings and grants unchanged.

The [Chain skill](../skills/chain/SKILL.md) includes an optional setup script. With `chain` on your `PATH`, run `node skills/chain/scripts/setup.mjs --client opencode --agent build --vault UUID` from the repository root to preview the destination and configuration. Add `--write` to create a new private file. If the file already exists, merge the preview into it yourself. Setup creates no grants.

`chain agent reference ITEM --field value --vault UUID` returns a `chain://keychain/UUID/ITEM/value` reference. `chain agent resolve URI --vault UUID` checks the backend and vault, then prints the exact `chain_read` arguments. For files, use `--db UUID` on both commands. References contain identifiers and a field name. They confer no permission. Only the MCP request reads a value.

Run `chain agent instructions` for client guidance. `chain agent monitor --vault UUID --agent build --limit 20` shows one snapshot of the agent's Keychain activity. For files use `chain db audit FILE`. Match the start and completion by request ID. A successful read confirms delivery to the host only.
