//! Windows owner previews. Only the registration is needed. Never open the
//! database, fetch a login or connect to a sharing window while generating JSON.
use chain_engine::cli::{AgentPreview, WindowsAgent};
use chain_vault::{catalog, credential_manager::Vault};
use serde_json::{json, Value};
use std::{ffi::OsString, io};

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "Check the vault and arguments. See chain help agent.",
    )
}

pub(crate) fn command(args: &[OsString]) -> io::Result<()> {
    let words = args
        .iter()
        .map(|arg| arg.to_str().map(str::to_owned).ok_or_else(invalid))
        .collect::<io::Result<_>>()?;
    let request = WindowsAgent::parse(words).map_err(|_| invalid())?;
    let (backend, vault) = if request.windows {
        let id = super::parse_id(&request.selector)?;
        Vault::open(&catalog::default_directory()?, id)?;
        ("windows", id)
    } else {
        ("db", super::aliases::registered_id(&request.selector)?)
    };
    let id = vault.to_string();
    let output = match request.preview(&id).map_err(|_| invalid())? {
        AgentPreview::Config {
            name,
            client,
            no_prompt,
        } => config(backend, &id, &name, &client, no_prompt)?,
        AgentPreview::Reference { uri, item, field } => {
            json!({"reference":uri, "tool":"chain_read", "arguments":{"id":item, "field":field}})
        }
    };
    println!("{output}");
    Ok(())
}

fn config(backend: &str, id: &str, name: &str, client: &str, no_prompt: bool) -> io::Result<Value> {
    let path = std::env::current_exe()?;
    let executable = path
        .to_str()
        .filter(|_| path.is_absolute())
        .ok_or_else(invalid)?;
    let key = format!("chain-{backend}-{id}-{name}");
    let selector = format!("--{backend}");
    let mut args = vec!["mcp", &selector, id, "--agent", name];
    if no_prompt {
        args.push("--no-prompt");
    }
    if client == "opencode" {
        args.insert(0, executable);
        return Ok(json!({
            "$schema":"https://opencode.ai/config.json",
            "mcp":{"servers":{(key):{"type":"local", "command":args, "protocol":"legacy"}}}
        }));
    }
    let section = match client {
        "hermes" => "mcp_servers",
        "claude" | "cursor" => "mcpServers",
        "vscode" => "servers",
        _ => return Err(invalid()),
    };
    Ok(json!({(section):{(key):{"command":executable,"args":args}}}))
}
