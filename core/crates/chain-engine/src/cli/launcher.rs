//! KeePass stdio launchers. The owner host resolves aliases before rendering a
//! client entry. Starting a server never creates a grant or unlocks a file.
use super::{check, valid_agent, Args, Code, Result};

#[derive(Debug, PartialEq, Eq)]
pub enum Client {
    OpenCode,
    Hermes,
    VSCode,
    ClaudeOrCursor,
}

impl Client {
    pub(super) fn parse(value: &str) -> Result<Self> {
        match value {
            "opencode" => Ok(Self::OpenCode),
            "hermes" => Ok(Self::Hermes),
            "vscode" => Ok(Self::VSCode),
            "claude" | "cursor" => Ok(Self::ClaudeOrCursor),
            _ => Err(Code::InvalidInput),
        }
    }
}

pub struct FileLauncher {
    pub selector: String,
    pub agent: String,
    pub no_prompt: bool,
    pub client: Option<Client>,
}

impl FileLauncher {
    pub fn parse(values: Vec<String>) -> Result<Self> {
        let mut args = Args { values };
        let client = match args.positional()?.as_str() {
            "mcp" => None,
            "agent" if args.positional()? == "config" => {
                Some(Client::parse(&args.require("--client")?)?)
            }
            _ => return Err(Code::InvalidInput),
        };
        let selector = match args.option("--db")? {
            Some(selector) => selector,
            None if client.is_none() => args.require("--kdbx-vault")?,
            None => return Err(Code::InvalidInput),
        };
        check((1..=64).contains(&selector.len()))?;
        let agent = args.require("--agent")?;
        check(valid_agent(agent.as_bytes()))?;
        let no_prompt = args.flag("--no-prompt");
        args.finish()?;
        Ok(Self {
            selector,
            agent,
            no_prompt,
            client,
        })
    }

    #[cfg(feature = "wire")]
    pub fn config(&self, executable: &str, registered_id: &str) -> Result<serde_json::Value> {
        use serde_json::json;
        check(std::path::Path::new(executable).is_absolute())?;
        let id = super::uuid(registered_id)?.to_ascii_lowercase();
        let key = format!("chain-db-{id}-{}", self.agent);
        let mut args = vec!["mcp", "--db", &id, "--agent", &self.agent];
        if self.no_prompt {
            args.push("--no-prompt");
        }
        let server = json!({"command": executable, "args": args});
        Ok(match self.client.as_ref().ok_or(Code::InvalidInput)? {
            Client::OpenCode => {
                args.insert(0, executable);
                json!({"mcp": {key: {"type": "local", "enabled": true, "command": args}}})
            }
            Client::Hermes => json!({"mcp_servers": {key: server}}),
            Client::VSCode => json!({"servers": {key: server}}),
            Client::ClaudeOrCursor => json!({"mcpServers": {key: server}}),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(command: &str) -> Result<FileLauncher> {
        FileLauncher::parse(command.split_whitespace().map(str::to_owned).collect())
    }

    #[test]
    fn one_file_and_one_agent_only() {
        let request = parse("mcp --agent build --no-prompt --kdbx-vault work").unwrap();
        assert_eq!(request.selector, "work");
        assert!(request.no_prompt && request.client.is_none());
        for bad in [
            "mcp --agent build",
            "mcp --db work --agent ../build",
            "mcp --db a --agent build --kdbx-vault b",
            "mcp --db a --agent build --agent other",
            "mcp --db a --agent build --no-prompt --no-prompt",
            "mcp --db a --agent build --client hermes",
            "agent config --vault a --client hermes --agent build",
            "agent config --db a --client unknown --agent build",
            "agent config --db a --client hermes --agent build --write",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[cfg(feature = "wire")]
    #[test]
    fn client_configs_replay_the_resolved_scope_without_a_shell() {
        let id = "00000000-0000-4000-8000-000000000042";
        let path = if cfg!(windows) {
            "C:/Chain Tools/chain.exe"
        } else {
            "/opt/Chain Tools/chain"
        };
        for (client, root) in [
            ("opencode", "mcp"),
            ("hermes", "mcp_servers"),
            ("vscode", "servers"),
            ("claude", "mcpServers"),
            ("cursor", "mcpServers"),
        ] {
            let request = parse(&format!(
                "agent config --client {client} --db work --agent build --no-prompt"
            ))
            .unwrap();
            assert!(request.config(path, "work").is_err());
            assert!(request.config("chain", id).is_err());
            let config = request.config(path, id).unwrap();
            let entry = &config[root][format!("chain-db-{id}-build")];
            let args = if client == "opencode" {
                assert_eq!(entry["command"][0], path);
                &entry["command"].as_array().unwrap()[1..]
            } else {
                assert_eq!(entry["command"], path);
                entry["args"].as_array().unwrap().as_slice()
            };
            let replay =
                FileLauncher::parse(serde_json::from_value(serde_json::json!(args)).unwrap())
                    .unwrap();
            assert_eq!(replay.selector, id);
            assert_eq!(replay.agent, "build");
            assert!(replay.no_prompt && replay.client.is_none());
        }
    }
}
