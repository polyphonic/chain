//! Local, owner-facing WinCred commands. MCP only connects to an existing sharing window.
use super::{catalog, hidden_password, parse_id, prompt, records, sharing};
use crate::browser::{BIN, MOVE_TO_BIN};
use crate::workspace;
use chain_vault::credential_manager::{verify_terminal, Change, Row, Vault};
use serde_json::{json, Value};
use std::{
    ffi::OsString,
    io::{self, IsTerminal, Read},
    time::Duration,
};
use uuid::Uuid;
use zeroize::Zeroizing;

fn invalid() -> io::Error {
    io::Error::other("Invalid Windows login request. See chain help windows.")
}
fn terminal() -> io::Result<()> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(io::Error::other(
            "Open an interactive terminal for this action.",
        ));
    }
    Ok(())
}
fn row(r: Row) -> Value {
    json!({"id":r.id.to_string(), "label":r.label, "revision":r.revision, "favorite":r.favorite, "deleted":r.deleted})
}
fn input<const N: usize>(keys: [&str; N]) -> io::Result<Vec<Zeroizing<String>>> {
    use chain_engine::record::json::{parse, Json};
    if io::stdin().is_terminal() {
        return Err(invalid());
    }
    let mut bytes = Zeroizing::new(Vec::new());
    io::stdin().take(32769).read_to_end(&mut bytes)?;
    if bytes.len() > 32768 {
        return Err(invalid());
    }
    let value = parse(&bytes).map_err(|_| invalid())?;
    value.only_keys(&keys).map_err(|_| invalid())?;
    let Json::Object(mut values) = value else {
        return Err(invalid());
    };
    keys.iter()
        .map(|k| match values.iter_mut().find(|(key, _)| key == k) {
            Some((_, Json::String(s))) => Ok(Zeroizing::new(std::mem::take(s))),
            _ => Err(invalid()),
        })
        .collect()
}
fn add(vault: &Vault, stdin: bool) -> io::Result<Row> {
    if stdin {
        let v = input(["label", "username", "password"])?;
        vault.add(&v[0], &v[1], &v[2])
    } else {
        terminal()?;
        vault.add(
            &prompt("Login title")?,
            &prompt("Username")?,
            &hidden_password("Password")?,
        )
    }
}
fn edit(vault: &Vault, id: Uuid, expected: &str, stdin: bool) -> io::Result<Row> {
    let password = if stdin {
        input(["password"])?.remove(0)
    } else {
        terminal()?;
        hidden_password("New password")?
    };
    vault.change(id, expected, Change::Password(&password))
}
pub fn stdio(vault: &OsString, agent: &OsString, no_prompt: bool) -> io::Result<()> {
    sharing::serve_windows(
        parse_id(vault.to_str().ok_or_else(invalid)?)?,
        agent.to_str().ok_or_else(invalid)?,
        no_prompt,
    )
}
pub fn command(args: &[OsString]) -> io::Result<()> {
    let args = args
        .iter()
        .map(|s| s.to_str().ok_or_else(invalid))
        .collect::<io::Result<Vec<_>>>()?;
    let home = catalog::default_directory()?;
    let result = match args.as_slice() {
        ["create"] => json!({"vault":Vault::create(&home)?.id.to_string()}),
        ["vaults"] => json!(Vault::vaults(&home)?
            .iter()
            .map(Uuid::to_string)
            .collect::<Vec<_>>()),
        [verb, vault, tail @ ..] => {
            let v = Vault::open(&home, parse_id(vault)?)?;
            match (*verb, tail) {
                ("open", []) => return library(&v),
                ("list" | "recycle-bin" | "trash", []) | ("search", [_]) => Value::Array(
                    v.list(
                        matches!(*verb, "recycle-bin" | "trash"),
                        tail.first().copied(),
                    )?
                    .into_iter()
                    .map(row)
                    .collect(),
                ),
                ("add", [] | ["--stdin-json"]) => row(add(&v, !tail.is_empty())?),
                (op, [id, "--expected-revision", expected, rest @ ..]) => {
                    let id = parse_id(id)?;
                    let change = |c| v.change(id, expected, c).map(row);
                    match (op, rest) {
                        ("edit", [] | ["--stdin-json"]) => {
                            row(edit(&v, id, expected, !rest.is_empty())?)
                        }
                        ("favorite" | "unfavorite", []) => {
                            change(Change::Favorite(op == "favorite"))?
                        }
                        ("delete", ["--yes"]) => change(Change::Trash)?,
                        ("restore", []) => change(Change::Restore)?,
                        ("purge", ["--yes"]) => {
                            v.purge(id, expected)?;
                            json!({"purged":true})
                        }
                        ("share", ["--field", field, "--agent", agent]) => {
                            terminal()?;
                            return sharing::windows_window(v, id, expected, field, agent);
                        }
                        ("get", ["--field", field, "--reveal"]) | ("clip", ["--field", field]) => {
                            terminal()?;
                            v.current(id, expected)?;
                            verify_terminal("Access a Chain login")?;
                            let value = v.field(id, expected, field, None)?;
                            if op == "get" {
                                return records::show(&value);
                            }
                            let lease = chain_vault::clipboard::Lease::terminal(&value)?;
                            drop(value);
                            lease.wait(Duration::from_secs(30));
                            json!({"copied":true})
                        }
                        _ => return Err(invalid()),
                    }
                }
                _ => return Err(invalid()),
            }
        }
        _ => return Err(invalid()),
    };
    println!("{result}");
    Ok(())
}

pub fn choose() -> io::Result<()> {
    let home = catalog::default_directory()?;
    let ids = Vault::vaults(&home)?;
    let mut rows: Vec<_> = ids
        .iter()
        .map(|id| ("Windows logins".into(), id.to_string()))
        .collect();
    rows.push((
        "New Windows vault".into(),
        "Store logins in this Windows account".into(),
    ));
    let Some(index) = workspace::menu("Windows Credential Manager", &rows, 0)? else {
        return Ok(());
    };
    let vault = match ids.get(index) {
        Some(id) => Vault::open(&home, *id)?,
        None => Vault::create(&home)?,
    };
    library(&vault)
}
fn library(v: &Vault) -> io::Result<()> {
    terminal()?;
    verify_terminal("Open Windows logins in Chain")?;
    let mut trash = false;
    let mut filter = String::new();
    loop {
        let items = v.list(trash, (!filter.is_empty()).then_some(filter.as_str()))?;
        let mut rows = vec![
            ("Search".into(), "Search titles and usernames".into()),
            ("Add login".into(), "Save to Credential Manager".into()),
            (
                if trash { "All logins" } else { BIN }.into(),
                "Switch view".into(),
            ),
        ];
        for r in &items {
            let prefix = if r.favorite { "★ " } else { "" };
            rows.push((
                format!("{prefix}{}", chain_vault::display(&r.label)),
                r.id.to_string(),
            ));
        }
        let title = if trash {
            "Windows • Recycle Bin"
        } else {
            "Windows • Logins"
        };
        let Some(i) = workspace::menu(title, &rows, 0)? else {
            return Ok(());
        };
        match i {
            0 => filter = prompt("Search, or leave blank for all logins")?,
            1 => {
                add(v, false)?;
                trash = false;
                filter.clear();
            }
            2 => {
                trash = !trash;
                filter.clear();
            }
            _ => {
                let r = &items[i - 3];
                let actions: &[&str] = if trash {
                    &["Restore", "Delete permanently"]
                } else {
                    &[
                        "Copy password",
                        "Show password",
                        "Show username",
                        "Change password",
                        if r.favorite {
                            "Remove favorite"
                        } else {
                            "Add favorite"
                        },
                        MOVE_TO_BIN,
                    ]
                };
                let choices = actions
                    .iter()
                    .map(|s| (s.to_string(), r.id.to_string()))
                    .collect::<Vec<_>>();
                let Some(j) = workspace::menu(&chain_vault::display(&r.label), &choices, 0)? else {
                    continue;
                };
                let update = |change| v.change(r.id, &r.revision, change).map(drop);
                match actions[j] {
                    "Restore" => update(Change::Restore)?,
                    "Delete permanently" => {
                        if workspace::menu(
                            "Permanently delete this login?",
                            &[
                                ("Cancel".into(), String::new()),
                                ("Delete".into(), r.id.to_string()),
                            ],
                            0,
                        )? == Some(1)
                        {
                            v.purge(r.id, &r.revision)?;
                        }
                    }
                    MOVE_TO_BIN => update(Change::Trash)?,
                    "Add favorite" | "Remove favorite" => update(Change::Favorite(!r.favorite))?,
                    "Change password" => {
                        edit(v, r.id, &r.revision, false)?;
                    }
                    action => {
                        let field = if action == "Show username" {
                            "username"
                        } else {
                            "password"
                        };
                        verify_terminal("Access a Chain login")?;
                        let value = v.field(r.id, &r.revision, field, None)?;
                        if j == 0 {
                            let _lease = chain_vault::clipboard::Lease::terminal(&value)?;
                            drop(value);
                            workspace::dialog::timed_message(
                                "Copied",
                                "Chain clears this copy on close or after 30 seconds.",
                                true,
                                Duration::from_secs(30),
                            )?;
                        } else {
                            records::show(&value)?;
                        }
                    }
                }
            }
        }
    }
}
