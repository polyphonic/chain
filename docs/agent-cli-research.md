# Agent CLI decisions, 18 December 2026

The [Proton Pass CLI guide](https://developer.proton.me/pass-cli/guides/get-started) shows how to use a password manager from a developer tool. Chain adopts three parts of that workflow. See [MCP setup](mcp.md) for commands.

- [Agent instructions](https://developer.proton.me/pass-cli/guides/ai-agents): `chain agent instructions` gives the host a short guide. The installable skill covers ambiguous searches, denied reads and how to report a request ID. Config generation needs an explicit vault and agent. It never creates a grant.
- [Secret references](https://developer.proton.me/pass-cli/reference/secret-references): Chain uses a backend, vault UUID, item UUID and field name. This avoids guessing which login a title refers to. `resolve` checks the supplied scope and returns MCP arguments. The host must still use the matching connection. Only the server can check that the record exists and the grant is current.
- [Agent monitoring](https://developer.proton.me/pass-cli/reference/agent): `chain agent monitor` filters recent Keychain events by agent. For a file, inspect `chain db audit FILE`. A start receipt can survive an interruption. Pair it with the outcome by request ID.

## Where the security models differ

Proton documents two-hour agent sessions and requires a reason of up to 300 characters for audited actions. Chain keeps local, revocable field grants with optional approval, expiry and device and vault controls. The skill asks for an explanation before a read. Chain does not record that explanation. Free text can include credentials or private project details, and portable file receipts currently use unencrypted local JSON. Enforcing reasons would require a versioned protocol, a retention policy and protected storage across both backends.

Proton’s [run](https://developer.proton.me/pass-cli/reference/run) resolves environment values and masks matching output by default. A child can still read the environment and transform or forward a value. [Template injection](https://developer.proton.me/pass-cli/reference/inject) can leave a plaintext file. Chain keeps execution and rendering outside MCP. The [SSH agent](https://developer.proton.me/pass-cli/guides/ssh-agent) offers a useful alternative for signing without handing a host the key. Chain would need a separate signing policy, socket ownership checks and approval for each destination before adopting it.
