//! Device and registered-vault switches. No MCP request can reach this path.
use super::*;
use chain_vault::access::Access;

fn failure() -> io::Error {
    io::Error::other("Check agent access status before retrying. Use a registered vault in a terminal. See chain help agent access.")
}

pub(super) fn registered(
    store: &Store,
    vault: Uuid,
    console: &Console,
) -> io::Result<(Access, kdbx::Session)> {
    let entry = store
        .catalog
        .entries
        .iter()
        .find(|e| e.id == vault)
        .ok_or_else(failure)?;
    let Location::Kdbx {
        path,
        writable_digest,
    } = &entry.location
    else {
        return Err(failure());
    };
    let raw = path.to_str().ok_or_else(failure)?;
    // The catalog stores canonical drive paths. Strip the verbatim prefix
    // only for validation and display; open the exact registered path.
    let raw = raw.strip_prefix(r"\\?\").unwrap_or(raw);
    if !local(raw) || record::text::has_control(raw) || raw.contains(['\u{2028}', '\u{2029}']) {
        return Err(failure());
    }
    console.show(&format!(
        "Vault: {raw}\r\nRegistration: {vault}\r\nPress Esc to cancel. Input is hidden.\r\n"
    ))?;
    let session = kdbx::Session::open(path, console_factors(console)?, writable_digest.as_deref())?;
    Ok((store.access(vault, &session)?, session))
}

pub(crate) fn agent_access(args: &[OsString]) -> io::Result<()> {
    perform_access(args).map_err(|_| failure())
}

fn perform_access(args: &[OsString]) -> io::Result<()> {
    let words = words(args)?;
    let parts: Vec<_> = words.iter().map(String::as_str).collect();
    let mut store = Store::open(&catalog::default_directory()?)?;
    let (action, selector) = match parts.as_slice() {
        ["status", "--device"] => return output(json!({"paused": store.agent_pause().is_some()})),
        ["pause", "--device"] => {
            store.pause_agents()?;
            return output(json!({"paused":true}));
        }
        ["resume", "--device", "--db", selector] if store.agent_pause().is_some() => {
            ("resume", *selector)
        }
        [action @ ("enable" | "disable" | "status"), "--db", selector] => (*action, *selector),
        _ => return Err(failure()),
    };
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(failure());
    }
    let id = crate::vaults::aliases::registered_id(&store, selector)?;
    if action == "resume" && !store.can_resume_agents(id) {
        return Err(failure());
    }
    let console = Console::open()?;
    console.show(&format!("\r\nChain: agent access · {action}\r\n"))?;
    let (access, session) = registered(&store, id, &console)?;
    let previous = access.agent_access(&session)?;
    if action != "status" {
        console.show(match action {
            "resume" => "Resume agent access for all enabled vaults in this catalog? Open windows can use existing grants again.\r\n",
            "enable" => "Enable agent access for this vault? Existing grants apply in sharing windows. A device pause stays in effect.\r\n",
            _ => "Disable agent access for this vault? Saved grants stay in place.\r\n",
        })?;
        confirm(&console)?;
        let current = || Instant::now() < console.deadline && console.require_fresh_input().is_ok();
        if action == "resume" {
            let token = store.agent_pause().ok_or_else(failure)?;
            store.resume_agents(id, &session, token, current)?;
        } else {
            access.set_agent_access(&session, previous, action == "enable", current)?;
        }
    }
    let result = access.agent_access(&session)?;
    output(
        json!({"vault":id,"paused":result.paused(),"enabled":result.enabled(),"active":result.active()}),
    )
}
