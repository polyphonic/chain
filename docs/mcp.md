# Agent access over stdio

The trusted launcher starts `chain --vault UUID mcp --agent NAME`. For a registered KeePass file, open the sharing window from the terminal and use the exact `chain mcp --kdbx-vault UUID --agent NAME` command it displays. On Mac the device and selected vault must permit agent access. Unlocking a vault alone grants nothing.

After the MCP `initialize` and `notifications/initialized` handshake, `chain_list` lists permitted metadata, `chain_read` returns one authorized field, and `chain_audit` returns this agent's recent receipts. The host receives a disclosed value and may retain it. Grants are created by the owner, scoped to an agent, item and field, and may expire or require approval for each read. A denied request cannot create a grant. A client should not retry a denial or audit failure as if it were a transport error.

The server supports stdio protocol versions `2025-06-18` and `2025-11-25`. See the [interoperability tests](../Tests/mcp-interop/README.md) for version negotiation.
