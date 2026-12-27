use chain_vault::{
    aliases::{apply, Request},
    catalog::{default_directory, Entry, Location, Store},
};
use std::{collections::BTreeMap, ffi::OsString, io};
use uuid::Uuid;

type Names = BTreeMap<String, String>;

#[cfg(target_os = "macos")]
thread_local! {
    static DISCOVERED: std::cell::RefCell<Option<Names>> = const { std::cell::RefCell::new(None) };
}

#[cfg(target_os = "macos")]
pub(super) fn remember(names: Names) {
    DISCOVERED.with(|current| current.replace(Some(names)));
}

pub(super) fn key(entry: &Entry) -> String {
    match entry.location {
        Location::Kdbx { .. } => format!("keepass:{}", entry.id),
        Location::AppleKeychain { vault, .. } => format!("keychain:{vault}"),
    }
}

fn local(store: &Store, change: Option<(String, String)>) -> io::Result<Names> {
    let vaults = store
        .catalog
        .entries
        .iter()
        .filter(|entry| matches!(entry.location, Location::Kdbx { .. }))
        .map(|entry| (key(entry), entry.name.clone()))
        .collect();
    apply(&default_directory()?, Request { vaults, change })
}

pub(super) fn display(store: &Store) -> io::Result<Names> {
    #[cfg(target_os = "macos")]
    if chain_vault::catalog::bundled_apple_helper(&std::env::current_exe()?)?.is_some() {
        return Ok(DISCOVERED
            .with(|current| current.borrow().clone())
            .unwrap_or_default());
    }
    local(store, None)
}

/// A registration has already committed. Leave an unavailable alias for the
/// next listing to backfill, without retrying the credential operation.
pub(super) fn registered(store: &Store) {
    #[cfg(target_os = "macos")]
    super::refresh_shared_files();
    let _ = display(store);
}

fn find<'a>(store: &'a Store, names: &Names, selector: &str) -> io::Result<&'a Entry> {
    let id = Uuid::parse_str(selector).ok();
    store
        .catalog
        .entries
        .iter()
        .find(|entry| {
            matches!(entry.location, Location::Kdbx { .. })
                && (id == Some(entry.id) || names.get(&key(entry)).is_some_and(|s| s == selector))
        })
        .ok_or_else(|| {
            io::Error::other(
                "Unknown KeePass vault. Run chain vault list and check the UUID or alias.",
            )
        })
}

/// The signed Mac host owns the shared aliases. Its MCP handoff always
/// contains a UUID, so it cannot recurse through alias lookup.
#[cfg(target_os = "macos")]
fn forward(args: &[OsString]) -> io::Result<()> {
    use std::os::unix::process::CommandExt;
    if let Some(host) = chain_vault::catalog::bundled_apple_helper(&std::env::current_exe()?)? {
        return Err(std::process::Command::new(host).args(args).exec());
    }
    Ok(())
}

pub(super) fn registered_id(store: &Store, selector: &str) -> io::Result<Uuid> {
    // A damaged alias index must not prevent a direct UUID selection.
    let names = if Uuid::parse_str(selector).is_ok() {
        Names::new()
    } else {
        display(store)?
    };
    Ok(find(store, &names, selector)?.id)
}

pub(super) fn resolve(selector: &str, require_registration: bool) -> io::Result<Uuid> {
    // A saved stdio launcher can start before an owner opens the catalog.
    if !require_registration {
        if let Ok(id) = Uuid::parse_str(selector) {
            return Ok(id);
        }
    }
    #[cfg(target_os = "macos")]
    forward(&std::env::args_os().skip(1).collect::<Vec<_>>())?;
    let store = Store::open(&default_directory()?)?;
    registered_id(&store, selector)
}

#[cfg(target_os = "macos")]
pub(crate) fn keychain(helper: &std::path::Path, selector: &str) -> io::Result<String> {
    let unknown = || io::Error::other("Check the Keychain UUID or alias with chain vault list.");
    if !helper.is_absolute() || !helper.is_file() || !(1..=64).contains(&selector.len()) {
        return Err(unknown());
    }
    Location::apple(Uuid::nil(), helper)?;
    let inventory = chain_owner_client::list_vaults(helper).map_err(|_| unknown())?;
    let mut matches = inventory.keychain.iter().filter(|(id, _)| {
        inventory
            .selectors
            .get(&format!("keychain:{id}"))
            .is_some_and(|name| name == selector)
    });
    let (id, _) = matches.next().ok_or_else(unknown)?;
    if matches.next().is_some() {
        return Err(unknown());
    }
    Ok(id.clone())
}

pub(crate) fn command(args: &[OsString]) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    forward(args)?;
    let invalid = || {
        io::Error::other(
            "Use chain vault list [--json] or chain vault alias --db UUID|ALIAS --name NEW.",
        )
    };
    let words = args
        .iter()
        .map(|v| v.to_str().ok_or_else(invalid))
        .collect::<io::Result<Vec<_>>>()?;
    let edit = match words.as_slice() {
        ["vault", "list"] | ["vault", "list", "--json"] => None,
        ["vault", "alias", "--db", id, "--name", name]
        | ["vault", "alias", "--name", name, "--db", id] => Some((*id, *name)),
        _ => return Err(invalid()),
    };
    let store = Store::open(&default_directory()?)?;
    let names = match local(&store, None) {
        Ok(names) => names,
        Err(_) if edit.is_none() => {
            eprintln!(
                "Local aliases unavailable. Use the listed UUIDs and check the alias directory."
            );
            Names::new()
        }
        Err(error) => return Err(error),
    };
    let row = |e: &Entry, aliases: &Names| {
        serde_json::json!({
            "backend":"keepass", "id":e.id.to_string(), "name":e.name, "alias":aliases.get(&key(e))
        })
    };
    if let Some((selector, name)) = edit {
        let entry = find(&store, &names, selector)?;
        let changed = local(&store, Some((key(entry), name.into())))?;
        println!("{}", row(entry, &changed));
    } else {
        let rows: Vec<_> = store
            .catalog
            .entries
            .iter()
            .filter(|e| matches!(e.location, Location::Kdbx { .. }))
            .map(|e| row(e, &names))
            .collect();
        println!("{}", serde_json::Value::Array(rows));
    }
    Ok(())
}
