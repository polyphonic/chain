# Agent access over stdio

Each server process uses one vault and one agent name. Configure a separate named connection in the host for each vault. The agent cannot list vaults or switch between them through a tool call.

Only the owner can import files or keys, using the app or terminal. Keychain accepts up to 16 KiB (16,384 bytes) per file. KeePass accepts up to 16 MiB per import. Never send file contents or key material in an MCP request.

Run `chain vault list` in the same environment as the launcher. Use `chain --vault my-company mcp --agent build` for a Keychain vault. For a registered KeePass vault, open its sharing window and use `chain mcp --db my-company-2 --agent build`. `--vault`, `--db` and the legacy `--kdbx-vault` accept a UUID or local alias wherever they select a vault by ID. File paths and item IDs keep their existing syntax.

Aliases are local to the device and catalog. A vault rename leaves the alias unchanged. Change the alias separately with `chain vault alias --db my-company-2 --name work-file`. For saved launchers, `chain agent config` writes the resolved UUID into the preview, so later alias edits cannot change the connection.

## Share a KeePass field on Linux

Use the [Linux source build](../linux/ARCHITECTURE.md). In the owner's terminal, run `chain vault list` and substitute the registered alias for `example`:

```sh
chain agent config --db example --agent build --client hermes
chain tui --db example
```

Review the JSON and merge the server entry into the client's settings. The command also accepts `opencode`, `claude`, `cursor` and `vscode`. Generate it from the installed executable because it records the absolute path. To configure a client manually, use `chain mcp --db UUID --agent build` over stdio.

1. Open the vault, press F2 and choose **Agent permissions**. Grant one field to `build` for a specific duration. **Ask on each read** requires biometric FIDO2 quick unlock in this session. Without a compatible device and the `fido2-cred` and `fido2-assert` tools, those requests are denied. `--no-prompt` also denies them.
2. Choose **Open agent sharing window** in Vault tools and enter `build`. Leave that terminal focused. The window closes after five minutes at most, on an idle keypress, or when the terminal reports focus loss.
3. Run the MCP client as the same Linux user on the same machine. Both processes need access to the same private Unix socket directory under `/tmp`. The launcher name is a label. Another process running as you can use the same name, so only choose **Automatic** for fields you would let that process read during the window.

The server can start with no sharing window. It denies field reads until the owner opens one with a matching grant. For clients that request scoped reads, only `chain_read` is available. Closing the window stops further reads. The host can retain values already returned.

## Control access on Mac

In the Mac app, choose **Settings → Agents**. You can pause access across all vaults while Chain is locked. Unlock the library to resume access or review individual permissions.

Closing the last window leaves Chain in the menu bar if you’ve enabled it. **Settings → General → Open Chain at login** starts the same app when you sign in. The signed CLI can prompt for approval even after you quit the Mac app. Starting Chain at login grants no access.

New vaults deny agent access. Check the device setting and enable only the vault you intend to share:

```sh
chain agent access status --device
chain agent access enable --vault UUID
chain agent access status --vault UUID
chain agent access disable --vault UUID
```

For a KeePass file, use `--db UUID` with the terminal registration ID. Each change requires Mac authentication. `chain agent access pause --device` stops reads across all vaults on this Mac. `chain agent access resume --device` restores the individual settings. Enabling a vault while paused leaves the pause in place.

`active` means both settings allow access. The owner must still grant specific items and fields. Disabling access stops further reads on open connections and preserves the grants. Revoke a grant to remove it permanently. Grants can expire or require approval on each read. `--no-prompt` denies reads that require approval.

For a Keychain read that needs approval, the prompt shows the configured agent name, field, item title and a short item ID. The name comes from the launcher. It cannot prove which application sent the request. Check the item and field before you approve. Cancel an unexpected request.

**Chainpass** lets an agent request an operation without receiving the credential. For example, the Git tool can return a signed commit ID while GnuPG keeps the private key. A `chain_read` grant releases the field value to the host, which can keep it.

## Check a credential with Chainpass on Mac

Use a signed Mac build that lists `chain help pass config`. Enable agent access for the device and the selected Chain Keychain vault. Keep the credential out of field grants. Each check requires Touch ID or your Mac password, even with vault access enabled. You can approve a single use without creating a grant. If you pause the device or disable the vault, the check stops without offering an override.

For a staging site that uses HTTP Basic authentication, save a dedicated login with the site's root URL. Use the login ID in the preview:

```sh
chain login add --label Staging --url https://staging.example.org/ --vault my-company
chain pass config --client opencode --agent build --vault my-company \
  --item ID --operation https-basic --target staging.example.org
```

Use `--client hermes` for Hermes. The preview contains an absolute launcher path, vault and item UUIDs, an agent label, an operation and its target. Review these settings before merging the one server entry into your private client config. The command makes no edits. Each AWS profile gets a distinct server name even when several profiles share a file. Remove obsolete entries when changing scope.

| Operation        | `--target`                                 | What to save in Chain                                                                                                                                       |
| ---------------- | ------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `https-basic`    | Lowercase hostname, without a path or port | Login with a username, password and `https://HOST/` as its website. The trailing slash is optional.                                                         |
| `aws-identity`   | Exact profile name, such as `work`         | [A file attachment](terminal-guide.md#store-a-small-file) containing static AWS credentials. Requires the Amazon package at `/usr/local/aws-cli/aws`.       |
| `vercel-project` | Project ID                                 | API key with a bearer token in `value` and `https://api.vercel.com/v9/projects/ID` in `url`.                                                                |
| `neon-project`   | Project ID                                 | API key with a bearer token in `value` and `https://console.neon.tech/api/v2/projects/ID` in `url`.                                                         |
| `gcp-project`    | Numeric project number                     | API key with an OAuth access token in `value` and `https://cloudresourcemanager.googleapis.com/v3/projects/NUMBER` in `url`. Expired tokens need replacing. |

For a project check, use a dedicated token with the least access the provider allows. In a trusted owner terminal, pipe just the access token to `chain pass adopt`. For example, with the intended Google Cloud account already selected:

```sh
gcloud auth print-access-token | chain pass adopt --vault UUID --operation gcp-project --target 123456789012 --stdin
```

Check the vault and destination in the Mac prompt. The command saves the API key in iCloud Keychain and returns a receipt with the item ID for `pass config`. It leaves the original session in place. Adoption does not validate the token with the provider or narrow its permissions. The first approved project check tests access. Use the same command with `vercel-project` or `neon-project` and a trusted source of raw token bytes. Keep tokens out of command arguments, shell history and chat. Never pipe in a credentials file, refresh token or service account key.

Alternatively, create an **API Key** in the terminal editor. Fill in `value` and `url` together. Choose a short title without secrets. Chain declines titles over 80 UTF-8 bytes or with hidden formatting characters. When a token expires, update the value in the owner editor and restart the connection. Chain does not refresh tokens.

The agent calls the single advertised `chainpass_*` tool with `{}`. Verify the destination, item and requested result in the Mac prompt. The launcher name is unverified. Deny any unexpected or truncated request. AWS returns `{"account":"123456789012"}`. The other checks return `{"verified":true}`. The agent receives no provider response body, browser session or session cookie.

Keep the original credential files out of the agent's reach. Importing a file leaves its original in place. The project checks use fixed API requests. They do not read the local gcloud, Neon or Vercel CLI session. The HTTPS check requires a `401 Basic` challenge followed by `200` on `HEAD /`. It cannot sign in to a web form, complete MFA or give an agent control of a logged-in browser.

Use a fresh request ID for each explicit request. The connection accepts five approval requests per minute and up to 512 distinct calls before reconnecting. A request has 60 seconds including queue time. An item revision change requires a new connection. A timeout or failed receipt can occur after the provider received the request. Check activity before trying again:

```sh
chain agent monitor --vault my-company --agent build --details --limit 20
```

The Mac asks you to authenticate before showing `--details`. Match the `started` and final events by `requestID`. For Chainpass, `operation` is `authentication` and `fields` holds the tool name. A missing final event leaves the outcome unknown. If a later denial or failure shares the same request ID, it supersedes the earlier success. The [security notes](threat-model.md#chainpass-checks-on-mac) describe what each process can see.

## Find and read a granted field

After `initialize` and `notifications/initialized`, the host uses `tools/list` for discovery. The default tools support this sequence:

1. Call `chain_list` with `{"search":"fixture","limit":10,"includeFields":true}`. Search matches titles. Each matching item includes an `id` and `fieldScopes` with granted names, approval requirements and expiry. To fetch another page, pass `nextCursor` as `cursor` with the same filters and limit.
2. Pass the item's `id` and the chosen scope's `name` to `chain_read`, for example `{"id":"00000000-0000-0000-0000-000000000042","field":"value"}`. Chain rechecks permission. On success, parse `result.content[0].text` as JSON and read `value`. The host receives the secret and may retain it.
3. Call `chain_audit` with `{}` to see this agent's recent receipts.

Clients that negotiate `chain/scoped-read` version `1` get only `chain_read` and must already know the item ID and field. A denied request cannot create a grant. Check `result.structuredContent.error` for guidance. Do not retry a denial or audit failure as a transport error.

The server supports stdio protocol versions `2025-06-18` and `2025-11-25`. See the [interoperability tests](../Tests/mcp-interop/README.md) for version negotiation.

## Request a signed Git commit on Mac

Use a separate stdio connection for a trusted worktree. First [link an existing signer](terminal-guide.md#sign-a-git-commit-with-an-existing-openpgp-key-on-mac). Run `chain key list --vault UUID` and use the link’s item ID for `ID`. Set the launcher’s arguments yourself:

```sh
chain git mcp --agent build --vault UUID --key ID --repo /absolute/path/to/project
```

Use the worktree root. Both device and vault agent access must be active. This connection offers one tool, `chain_git_commit`, with one argument:

```json
{ "message": "Update the examples" }
```

The message must fit in 120 UTF-8 bytes on one line. The client cannot stage files, select a different repository or signer, pass Git flags, read vault fields or sign arbitrary data. Ordinary `chain mcp` connections cannot request a commit. Field grants give no signing permission.

Review `git diff --cached` yourself. Approve the first prompt only if you trust the worktree, Git configuration and hooks. They can run code on your Mac before you review the signature. Check the agent name and exact signing request at the second prompt. GnuPG may also ask for your passphrase or hardware token.

On success, parse `result.content[0].text` as JSON. The only field is `commit`, the new object ID. Each connection allows up to five signing requests per minute. The 60-second request deadline includes both approvals and GnuPG. A timeout, cancellation, connection loss or late failure can leave a commit in place. Check Git history before any retry.

To stop signing requests, close the connection and remove its launcher entry. Disabling agent access for the vault or pausing this Mac also blocks requests. After restoring or replacing a link, check the link ID and restart the connection.

## Configure a client

On Mac, run `chain agent config --client opencode --agent build --vault UUID` to print a server entry. Replace `--vault UUID` with `--db UUID` for a registered KeePass vault. If the Mac app gave you a `CHAIN_HOME` directory for file sharing, set it in the server environment as well. Keep the file sharing window open.

Choose `opencode`, `hermes`, `claude`, `cursor` or `vscode` for `--client`. Review the output before adding it to your client settings. The command leaves your settings and grants unchanged.

The [Chain skill](../skills/chain/SKILL.md) includes an optional setup script. With `chain` on your `PATH`, run `node skills/chain/scripts/setup.mjs --client opencode --agent build --vault UUID` from the repository root to preview the destination and configuration. Add `--write` to create a new private file. If the file already exists, merge the preview into it yourself. Setup creates no grants.

`chain agent reference ITEM --field value --vault UUID` returns a `chain://keychain/UUID/ITEM/value` reference. `chain agent resolve URI --vault UUID` checks the backend and vault, then prints the exact `chain_read` arguments. For files, use `--db UUID` on both commands. References contain identifiers and a field name. They confer no permission. Only the MCP request reads a value.

Run `chain agent instructions` for client guidance. `chain agent monitor --vault UUID --agent build --limit 20` shows one snapshot of the agent's Keychain activity. For files use `chain db audit FILE`. Match the start and completion by request ID. A successful read confirms delivery to the host only.

## Install the Chain skill

From a reviewed checkout, run `npx skills add . --skill chain` and choose the clients you want. For Claude Code, run `/plugin marketplace add ./` from the checkout, then `/plugin install chain@polyphonic-chain`. Start a new session and use `/chain:chain`. The `claude` setup script target is Claude Desktop, a different client.

For Cursor, choose Cursor in the Skills CLI. The repository also includes a [single-plugin manifest](../.cursor-plugin/plugin.json) for review in a Cursor marketplace. It points to the same skill directory by convention. No public listing is required for local use.

Once this revision is on the public default branch, the remote commands are `npx skills add polyphonic/chain --skill chain` and `/plugin marketplace add polyphonic/chain`. For a release that includes the skill, use the local directory `$(npm root -g)/chain` or `$(brew --prefix polyphonic/chain/tap)/share/chain` in place of `.` with the Skills CLI. Pass the expanded absolute directory to Claude Code.

Installing the skill adds instructions only. It starts no server, creates no grant and makes no edits to your MCP configuration. Set up a connection separately and keep the vault UUID in saved launchers.
