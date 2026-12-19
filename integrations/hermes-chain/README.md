# Chain for Hermes

The plugin uses two Hermes APIs. Choose the one appropriate to the credential:

| Purpose                                 | Hermes API                      | Who receives the value                                                                                                                                                       |
| --------------------------------------- | ------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Supply a provider key at startup        | `SecretSource`, `secrets.chain` | Hermes receives the configured value in its process environment. Enabled plugins and code with process access can read it.                                                   |
| Fill a login without a password in chat | `LoginBackend`, `vault.chain`   | Hermes' browser supervisor writes to the password field on the configured HTTPS origin. The model sees a handle and fill status. The destination site receives the password. |

Both require Chain's [scoped-read plugin API v1](../../docs/plugin-api.md). Plugin 0.2 refuses older binaries before sending any item or field reference. Neither integration uses an owner pipe, reads the KDBX file, receives a master password, enumerates the Keychain, or creates grants. Keep browser passwords out of startup mappings and do not also expose `chain_read` as a model tool for the same grants.

## Try the secret source

1. Build `chain` from this revision. For Apple Keychain, use the [provisioned Mac CLI](../../docs/apple-signing.md). For a standalone KeePass terminal, follow the Rust build below.
2. On Mac, have the owner [check access](../../docs/mcp.md#control-access-on-mac). New vaults start with agent access off. Grant `hermes-startup` the exact synthetic item and field with a short expiry and automatic approval. For KeePass, open the terminal sharing window for that label. Copy the registration UUID after `--db` in its MCP command. For Keychain, use the vault UUID from `chain vault list --json`.
3. For a new test profile, copy this directory as `plugins/hermes-chain` under its `HERMES_HOME` and add `hermes-chain` to `plugins.enabled` for that profile. Merge this example into the same profile's `config.yaml`:

   ```yaml
   secrets:
     chain:
       enabled: true
       backend: keepass             # or keychain on a signed Mac
       binary: /absolute/path/to/chain
       vault_id: "00000000-0000-4000-8000-000000000001"
       env:
         EXAMPLE_API_KEY: "00000000-0000-4000-8000-000000000042/value"
   ```

4. Start Hermes. The startup read uses `--no-prompt`: approval-required reads are denied, even if the grant changed after configuration. No prompt, automatic grant creation, or fallback to a different vault. Each batch is limited to 20 mappings; any refusal discards the batch. Revocation prevents a new read but cannot withdraw a value Hermes already received.

## Browser fill

Hermes only registers login backends from bundled plugins or reviewed `verified`/`official` catalog pins. A local copy can supply startup secrets. It **cannot** add a browser login backend to a live profile. Vendor catalog review is pending.

On an admitted build, enable the backend for the profile and bind each login ID to one exact origin:

```yaml
vault:
  chain:
    enabled: true
    backend: keepass
    binary: /absolute/path/to/chain
    vault_id: "00000000-0000-4000-8000-000000000001"
    logins:
      "00000000-0000-4000-8000-000000000042": https://login.example.com
```

In Chain, grant `hermes-fill` the `password` field on that item. Choose on-use approval if each fill should require the owner. For KeePass, open the `hermes-fill` sharing window. In Hermes use `browser_vault` to list the handle and fill it on the selected site. Hermes checks the page against the origin in the owner's profile before resolving the password and again before writing it. Changing the vault, item or origin during a fill must not redirect its password. The plugin neither uses the clipboard nor submits the form.

## Verify with synthetic data

Use a Hermes checkout that provides the [secret-source](https://hermes-agent.nousresearch.com/docs/developer-guide/secret-source-plugin) and [browser-vault](https://hermes-agent.nousresearch.com/docs/developer-guide/browser-vault-plugin) APIs, its test kit and pytest. Set `HERMES_CHECKOUT` to that checkout. Run from the Chain root with a disposable profile.

On macOS the Swift MCP fixture checks both launch commands and tests granted and denied reads in memory. The two real sharing-window cases run on Linux.

```sh
make engine
swift build --force-resolved-versions --product ChainMCPFixture
HERMES_HOME="$(mktemp -d)" PYTHONPATH="$HERMES_CHECKOUT" \
  "$HERMES_CHECKOUT/venv/bin/python" -m pytest -q Tests/test_hermes_chain.py
```

On Linux, build the terminal and run the real owner-window cases, including a one-minute expiry. Exclude the Mac fixture:

```sh
export OPENTUI_LIB_DIR="$(sh scripts/opentui-native.sh)"
cargo +1.89.0 build --release --locked --manifest-path rust/Cargo.toml -p chain-tui
HERMES_HOME="$(mktemp -d)" CHAIN_TEST_GRANT_EXPIRY=1 PYTHONPATH="$HERMES_CHECKOUT" \
  "$HERMES_CHECKOUT/venv/bin/python" -m pytest -q Tests/test_hermes_chain.py \
  -k 'not test_startup_against_chain_stdio'
```

Set `CHAIN_TERMINAL_BINARY` to test another absolute executable path. The tests grant fields in a disposable KeePass vault through the Rust terminal. They check revocation, closed windows and rejection of a mixed batch. The login backend uses Hermes' origin checks, fill and redaction code with a simulated page. Live browser acceptance still needs an admitted distribution.
