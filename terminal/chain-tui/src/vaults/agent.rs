//! Windows owner previews. Only the registration is needed. Never open the
//! database, fetch a login or connect to a sharing window while generating JSON.
use chain_engine::cli::{AgentPreview, WindowsAgent};
use serde_json::{json, Value};
use std::{ffi::OsString, io};

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "Check the vault and arguments. See chain help agent.",
    )
}

pub(crate) fn command(args: &[OsString]) -> io::Result<()> {
    if args.first().is_some_and(|s| s == "access") {
        return super::command::agent_access(&args[1..]);
    }
    let words = args
        .iter()
        .map(|arg| arg.to_str().map(str::to_owned).ok_or_else(invalid))
        .collect::<io::Result<_>>()?;
    let request = WindowsAgent::parse(words).map_err(|_| invalid())?;
    let id = super::aliases::resolve(&request.selector, true)?.to_string();
    let output = match request.preview(&id).map_err(|_| invalid())? {
        AgentPreview::Config {
            name,
            client,
            no_prompt,
        } => config(&id, &name, &client, no_prompt)?,
        AgentPreview::Reference { uri, item, field } => {
            json!({"reference":uri, "tool":"chain_read", "arguments":{"id":item, "field":field}})
        }
    };
    println!("{output}");
    Ok(())
}

fn config(id: &str, name: &str, client: &str, no_prompt: bool) -> io::Result<Value> {
    let path = std::env::current_exe()?;
    let executable = path
        .to_str()
        .filter(|_| path.is_absolute())
        .ok_or_else(invalid)?;
    let key = format!("chain-db-{id}-{name}");
    let mut args = vec!["mcp", "--db", id, "--agent", name];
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
