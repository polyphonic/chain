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
            &hidden_password("Username (hidden)")?,
            &hidden_password("Password")?,
        )
    }
}
fn edit(vault: &Vault, id: Uuid, expected: &str, field: &str, stdin: bool) -> io::Result<Row> {
    let label = match field {
        "label" => "New login title",
        "username" => "New username (hidden)",
        "password" => "New password (hidden)",
        _ => return Err(invalid()),
    };
    let value = if stdin {
        input([field])?.remove(0)
    } else {
        terminal()?;
        workspace::dialog::input(label, field != "label")?
    };
    let change = match field {
        "label" => Change::Label(&value),
        "username" => Change::Username(&value),
        "password" => Change::Password(&value),
        _ => return Err(invalid()),
    };
    vault.change(id, expected, change)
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
                ("open", []) => return library(v),
                ("audit", args) => {
                    let (query, details) = chain_engine::cli::windows_audit(
                        args.iter().map(|s| s.to_string()).collect(),
                    )
                    .map_err(|_| invalid())?;
                    super::activity::json(v.query_activity(&query)?, details)?
                }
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
                        ("edit", args) => {
                            let (field, options) = match args {
                                ["--field", field, options @ ..] => (*field, options),
                                _ => ("password", args),
                            };
                            let stdin = match options {
                                [] => false,
                                ["--stdin-json"] => true,
                                _ => return Err(invalid()),
                            };
                            row(edit(&v, id, expected, field, stdin)?)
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
    library(vault)
}

#[derive(Clone, Copy, PartialEq)]
enum View {
    Logins,
    Favorites,
    Deleted,
}
impl View {
    fn title(self) -> &'static str {
        match self {
            Self::Logins => "All logins",
            Self::Favorites => "Favorites",
            Self::Deleted => BIN,
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Action {
    Copy(&'static str),
    Show(&'static str),
    Edit(&'static str),
    Share,
    Favorite,
    Delete,
    Restore,
    Purge,
}

fn actions(row: &Row) -> Vec<(&'static str, Action)> {
    use Action::*;
    if row.deleted {
        return vec![("Restore", Restore), ("Delete permanently", Purge)];
    }
    vec![
        ("Copy password", Copy("password")),
        ("Copy username", Copy("username")),
        ("Show password", Show("password")),
        ("Show username", Show("username")),
        ("Rename login", Edit("label")),
        ("Change username", Edit("username")),
        ("Change password", Edit("password")),
        (
            if row.favorite {
                "Remove favorite"
            } else {
                "Add favorite"
            },
            Favorite,
        ),
        ("Share one field with an agent", Share),
        (MOVE_TO_BIN, Delete),
    ]
}

fn library(v: Vault) -> io::Result<()> {
    terminal()?;
    verify_terminal("Open Windows logins in Chain")?;
    let mut view = View::Logins;
    let mut selected = None;
    let mut filter = Zeroizing::new(String::new());
    loop {
        let mut items = v.list(
            view == View::Deleted,
            (!filter.is_empty()).then_some(filter.as_str()),
        )?;
        if view == View::Favorites {
            items.retain(|row| row.favorite);
        }
        let mut rows = vec![
            ("Search".into(), "Search titles and usernames".into()),
            ("Add login".into(), "Save to Credential Manager".into()),
        ];
        let views = [View::Logins, View::Favorites, View::Deleted]
            .into_iter()
            .filter(|&other| other != view)
            .collect::<Vec<_>>();
        rows.extend(
            views
                .iter()
                .map(|other| (other.title().into(), "Switch view".into())),
        );
        let activity = rows.len();
        rows.push((
            "Access activity".into(),
            "Review this vault’s history on this PC".into(),
        ));
        let first = rows.len();
        for r in &items {
            let prefix = if r.favorite { "★ " } else { "" };
            rows.push((
                format!("{prefix}{}", chain_vault::display(&r.label)),
                r.id.to_string(),
            ));
        }
        let title = format!(
            "Windows • {} • {}{}",
            view.title(),
            items.len(),
            if filter.is_empty() { "" } else { " matches" }
        );
        let initial = items
            .iter()
            .position(|r| Some(r.id) == selected)
            .map_or(0, |i| first + i);
        let Some(i) = workspace::menu(&title, &rows, initial)? else {
            return Ok(());
        };
        match i {
            0 => filter = workspace::dialog::input("Search, or leave blank to clear", false)?,
            1 => {
                selected = Some(add(&v, false)?.id);
                view = View::Logins;
                filter = Zeroizing::new(String::new());
            }
            i if i == activity => super::activity::browse(|before| v.activity_page(before))?,
            i if i < first => {
                view = views[i - 2];
                filter = Zeroizing::new(String::new());
            }
            _ => {
                let r = &items[i - first];
                selected = Some(r.id);
                let actions = actions(r);
                let choices = actions
                    .iter()
                    .map(|(name, _)| (name.to_string(), r.id.to_string()))
                    .collect::<Vec<_>>();
                let Some(j) = workspace::menu(&chain_vault::display(&r.label), &choices, 0)? else {
                    continue;
                };
                let update = |change| v.change(r.id, &r.revision, change).map(drop);
                let action = actions[j].1;
                match action {
                    Action::Restore => update(Change::Restore)?,
                    Action::Purge => {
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
                    Action::Delete => update(Change::Trash)?,
                    Action::Favorite => update(Change::Favorite(!r.favorite))?,
                    Action::Edit(field) => {
                        edit(&v, r.id, &r.revision, field, false)?;
                    }
                    Action::Share => {
                        let field = match workspace::menu(
                            "Share one field for up to five minutes",
                            &[
                                ("Cancel".into(), String::new()),
                                ("Username".into(), r.id.to_string()),
                                ("Password".into(), r.id.to_string()),
                            ],
                            0,
                        )? {
                            Some(1) => "username",
                            Some(2) => "password",
                            _ => continue,
                        };
                        let agent = prompt("Exact agent launcher name")?;
                        return sharing::windows_window(v, r.id, &r.revision, field, &agent);
                    }
                    Action::Copy(field) | Action::Show(field) => {
                        verify_terminal("Access a Chain login")?;
                        let value = v.field(r.id, &r.revision, field, None)?;
                        if matches!(action, Action::Copy(_)) {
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_live_logins_offer_field_access() {
        let mut row = Row {
            id: Uuid::new_v4(),
            label: "Fixture".into(),
            revision: Uuid::new_v4().to_string(),
            favorite: false,
            deleted: false,
        };
        let active = actions(&row);
        for action in [
            Action::Share,
            Action::Edit("label"),
            Action::Edit("username"),
            Action::Copy("username"),
        ] {
            assert!(active.iter().any(|(_, offered)| *offered == action));
        }
        row.deleted = true;
        assert!(actions(&row)
            .into_iter()
            .map(|(_, action)| action)
            .eq([Action::Restore, Action::Purge]));
    }
}
