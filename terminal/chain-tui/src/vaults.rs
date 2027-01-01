//! Vault catalog and file-owner workflows.
macro_rules! notice {
    ($($arg:tt)*) => {
        crate::workspace::dialog::message("Vault", &format!($($arg)*), false)?
    };
}
#[cfg(windows)]
mod activity;
#[cfg(windows)]
pub(crate) mod agent;
pub(crate) mod aliases;
mod breach;
pub(crate) mod command;
mod draft;
mod groups;
mod home;
mod library;
#[cfg(target_os = "macos")]
mod openpgp;
mod permissions;
mod picker;
mod records;
pub(crate) mod sharing;
mod transfer;

use chain_vault::{
    catalog::{self, Location, Store},
    kdbx,
};
use std::{
    ffi::OsString,
    io::{self, IsTerminal},
    path::{Path, PathBuf},
};
use uuid::Uuid;

pub fn run(args: &[OsString]) -> io::Result<Option<Vec<OsString>>> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "chain: terminalRequired; vault selection requires an interactive terminal",
        ));
    }
    let helper = if cfg!(target_os = "macos") && args.len() == 3 && args[1] == "--helper" {
        match PathBuf::from(&args[2]).canonicalize() {
            Ok(path) if path.is_file() => Some(path),
            _ => {
                notice!(
                    "Apple Keychain helper unavailable. Check its location to use Apple vaults."
                );
                None
            }
        }
    } else if args.len() == 1 {
        #[cfg(target_os = "macos")]
        {
            match catalog::bundled_apple_helper(&std::env::current_exe()?) {
                Ok(path) => path,
                Err(error) => {
                    notice!("{error}. Use an explicitly selected signed helper to retry.");
                    None
                }
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            None
        }
    } else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Usage: chain tui or chain FILE.kdbx",
        ));
    };
    let directory = catalog::default_directory()?;
    let mut store = Store::open(&directory)?;
    let mut native_files = Vec::<(String, String)>::new();
    #[cfg(target_os = "macos")]
    let mut mac_default = None;
    #[cfg(not(target_os = "macos"))]
    let mac_default = None;
    let mut startup = (args[0] == "--startup")
        .then_some(store.catalog.startup)
        .flatten();
    #[cfg(target_os = "macos")]
    if let Some(path) = &helper {
        let file = store
            .catalog
            .entries
            .iter()
            .any(|e| Some(e.id) == startup && matches!(e.location, Location::Kdbx { .. }));
        if !file {
            match discover_apple(&mut store, path, false, &mut native_files) {
                Ok((found, _)) if startup.is_some_and(|id| !found.contains(&id)) => {
                    startup = None;
                    notice!(
                        "Your default Keychain vault is unavailable. Choose a vault or refresh."
                    );
                }
                Ok((_, preferred)) => {
                    mac_default = preferred;
                    if args[0] == "--startup" && startup.is_none() {
                        startup = preferred;
                    }
                }
                Err(error) => {
                    startup = None;
                    notice!("{error} Choose Refresh to retry.");
                    store = Store::open(&directory)?;
                }
            }
        }
    }
    loop {
        #[cfg(target_os = "macos")]
        let previous_files = file_addresses(&store);
        let result = (|| -> io::Result<Option<Vec<OsString>>> {
            let automatic = startup.take();
            let action = match automatic
                .and_then(|id| store.catalog.entries.iter().position(|e| e.id == id))
            {
                Some(i) => (i + 1).to_string(),
                None => {
                    let Some(action) = home::preferences(
                        home::choose(&store, helper.is_some(), &native_files, mac_default)?,
                        helper.is_some(),
                    )?
                    else {
                        return Ok(None);
                    };
                    action
                }
            };
            match action.as_str() {
                name if name.starts_with("native:") => {
                    let index = name[7..]
                        .parse::<usize>()
                        .map_err(|_| io::Error::other("Choose a vault"))?;
                    let (title, path) = native_files
                        .get(index)
                        .ok_or_else(|| io::Error::other("Choose a vault"))?;
                    let path = Path::new(path).canonicalize()?;
                    let fingerprint = kdbx::check_format(&path)?;
                    let id = store.catalog.add(
                        title.clone(),
                        Location::Kdbx {
                            path,
                            writable_digest: Some(fingerprint),
                        },
                    )?;
                    store.save()?;
                    native_files.remove(index);
                    manage(&mut store, id, false)?;
                }
                "q" => return Ok(Some(vec![])),
                "appearance" => home::appearance()?,
                #[cfg(target_os = "macos")]
                "openpgp" if helper.is_some() => openpgp::run(&store, helper.as_ref().unwrap())?,
                "default" => {
                    let fallback = if helper.is_some() && std::env::var_os("CHAIN_HOME").is_none() {
                        (
                            "Use Mac default".into(),
                            "Show the vault manager if no shared default is available".into(),
                        )
                    } else {
                        ("Vault manager".into(), "Choose on each launch".into())
                    };
                    let mut rows = vec![fallback];
                    rows.extend(
                        store
                            .catalog
                            .entries
                            .iter()
                            .map(|e| (e.label(), e.location_label())),
                    );
                    let current = store
                        .catalog
                        .entries
                        .iter()
                        .position(|e| Some(e.id) == store.catalog.startup)
                        .map_or(0, |i| i + 1);
                    if let Some(i) = crate::workspace::menu("Opening vault", &rows, current)? {
                        store.catalog.startup = i
                            .checked_sub(1)
                            .map(|index| store.catalog.entries[index].id);
                        store.save()?;
                    }
                }
                _ if action.starts_with("default:") || action.starts_with("remove:") => {
                    let (verb, raw) = action.split_once(':').unwrap();
                    let id = parse_id(raw)?;
                    let entry = store
                        .catalog
                        .entries
                        .iter()
                        .find(|entry| entry.id == id)
                        .ok_or_else(|| io::Error::other("Choose a registered vault"))?;
                    if verb == "default" {
                        store.catalog.startup = (store.catalog.startup != Some(id)).then_some(id);
                        store.catalog.selected = Some(id);
                    } else {
                        let title = format!("Remove {} from this list?", entry.label());
                        let choices = [
                            ("Keep in list".into(), entry.location_label()),
                            (
                                "Remove from list".into(),
                                "Keeps the vault, its contents and all backups.".into(),
                            ),
                        ];
                        if crate::workspace::menu(&title, &choices, 0)? != Some(1) {
                            return Ok(None);
                        }
                        store.catalog.forget(id)?;
                    }
                    store.save()?;
                }
                "x" => transfer::run(&mut store, helper.as_deref())?,
                "c" | "o" | "i" => {
                    let create = action != "o";
                    let mut name = if create {
                        prompt("Vault name: ")?
                    } else {
                        String::new()
                    };
                    let path = if action == "i" {
                        #[cfg(target_os = "macos")]
                        {
                            let helper = helper.as_ref().ok_or_else(|| {
                                io::Error::other(
                                    "Select a signed helper to use the Chain iCloud Drive folder",
                                )
                            })?;
                            let directory = chain_owner_client::document_folder(helper).ok();
                            let filename = cloud_filename(&name)?;
                            let mut choices = vec![
                                (
                                    "Choose another location".into(),
                                    "Open the Mac save dialog".into(),
                                ),
                                ("Enter a path".into(), "Tab completes folder names".into()),
                            ];
                            if directory.is_some() {
                                choices.insert(
                                    0,
                                    ("Save in Chain on iCloud Drive".into(), filename.clone()),
                                );
                            }
                            let title = if directory.is_some() {
                                "Save KeePass vault"
                            } else {
                                "iCloud Drive unavailable · Save KeePass vault"
                            };
                            let Some(i) = crate::workspace::menu(title, &choices, 0)? else {
                                return Ok(None);
                            };
                            if let (Some(dir), 0) = (directory, i) {
                                dir.join(filename)
                            } else if i + 1 == choices.len() {
                                choose_path(true)?
                            } else {
                                picker::save_as(&filename)?
                            }
                        }
                        #[cfg(not(target_os = "macos"))]
                        {
                            return Err(io::Error::other("Choose Create and select a folder"));
                        }
                    } else if !create {
                        match crate::workspace::menu(
                            "Open KeePass",
                            &[
                                ("Choose a file".into(), "Open the file picker".into()),
                                ("Enter a path".into(), "Tab completes folder names".into()),
                            ],
                            0,
                        )? {
                            Some(0) => picker::choose(false)?,
                            Some(_) => choose_path(false)?,
                            None => return Ok(None),
                        }
                    } else {
                        choose_path(create)?
                    };
                    let path = if action == "o" {
                        path.canonicalize()?
                    } else {
                        absolute_destination(&path)?
                    };
                    if store
                        .catalog
                        .entries
                        .iter()
                        .any(|e| matches!(&e.location,Location::Kdbx {path:p,..} if *p==path))
                    {
                        notice!("Already registered. Choose this vault in My vaults.");
                        return Ok(None);
                    }
                    if create {
                        store.create_kdbx(name, path, factors(true)?)?;
                        notice!("Saved locally. Sync has not been confirmed.");
                    } else {
                        let fingerprint = kdbx::check_format(&path)?;
                        name = path
                            .file_stem()
                            .unwrap_or_default()
                            .to_string_lossy()
                            .into_owned();
                        store.catalog.add(
                            name,
                            Location::Kdbx {
                                path,
                                writable_digest: Some(fingerprint),
                            },
                        )?;
                        store.save()?;
                        notice!("File registered. Press Enter to unlock it.");
                    }
                }
                #[cfg(target_os = "macos")]
                "d" if helper.is_some() => {
                    (_, mac_default) = discover_apple(
                        &mut store,
                        helper.as_ref().unwrap(),
                        true,
                        &mut native_files,
                    )?;
                }
                "a" if cfg!(target_os = "macos") && helper.is_some() => {
                    let name = prompt("Vault name: ")?;
                    let vault = Uuid::new_v4();
                    let helper = helper.as_ref().unwrap().clone();
                    Location::apple(vault, &helper)?;
                    // Register on discovery after successful native creation. A
                    // cancelled prompt must not leave a phantom registration.
                    let launch = vec![
                        "--live".into(),
                        "--helper".into(),
                        helper.into_os_string(),
                        "--vault".into(),
                        vault.to_string().into(),
                        "--create-vault".into(),
                        name.into(),
                    ];
                    return Ok(Some(launch));
                }
                "r" => {
                    notice!("Choose the encrypted backup or conflict copy. Use its original unlock factors.");
                    let backup = choose_path(false)?;
                    let name = prompt("Name for restored vault: ")?;
                    notice!("Choose a new .kdbx destination. Existing files are kept.");
                    let destination = absolute_destination(&choose_path(true)?)?;
                    store.restore_kdbx(name, &backup, destination, factors(false)?)?;
                    notice!("Restored and verified locally. Press Enter to open it.");
                }
                "l" => {
                    let id = choose_vault(&store, "Locate vault")?;
                    let path = choose_path(false)?.canonicalize()?;
                    store.catalog.relocate(id, &path)?;
                    store.save()?;
                    notice!("Location updated. The new path has separate history and backups. Keep the file and its original unlock factors safe.");
                }
                _ => {
                    let id = match selection(&store, &action) {
                        Ok(id) => id,
                        Err(e) => {
                            notice!("{e}");
                            return Ok(None);
                        }
                    };
                    let entry = store
                        .catalog
                        .entries
                        .iter()
                        .find(|e| e.id == id)
                        .unwrap()
                        .clone();
                    if store.catalog.selected != Some(id) {
                        store.catalog.selected = Some(id);
                        store.save()?;
                    }
                    match entry.location {
                        Location::AppleKeychain { vault, .. } => {
                            let trusted = helper.as_ref().ok_or_else(|| {
                                io::Error::new(
                                    io::ErrorKind::InvalidInput,
                                    "Supply the trusted signed helper with --helper",
                                )
                            })?;
                            if !entry.location.same_vault(&Location::apple(vault, trusted)?) {
                                return Err(io::Error::new(
                                    io::ErrorKind::PermissionDenied,
                                    "This vault registration does not match the signed Chain CLI",
                                ));
                            }
                            let mut launch = vec![
                                "--live".into(),
                                "--helper".into(),
                                trusted.clone().into_os_string(),
                                "--vault".into(),
                                vault.to_string().into(),
                            ];
                            if automatic.is_some() {
                                launch.insert(0, "--auto-unlock".into());
                            }
                            return Ok(Some(launch));
                        }
                        Location::Kdbx { .. } => {
                            manage(&mut store, id, automatic.is_some())?;
                        }
                    }
                }
            }
            Ok(None)
        })();
        #[cfg(target_os = "macos")]
        if previous_files != file_addresses(&store) {
            refresh_shared_files();
        }
        match result {
            Ok(Some(args)) if args.is_empty() => return Ok(None),
            Ok(Some(args)) => return Ok(Some(args)),
            Ok(None) => {}
            Err(error) if crate::workspace::lifecycle::interrupted(&error) => return Err(error),
            Err(error) => {
                notice!("{error}\nNothing was automatically retried. Choose a vault, locate it, or retry.");
                // A failed save can have reached disk. Reconcile catalog state before
                // another action; never replay creation or a credential mutation.
                store = Store::open(&directory)?;
                if error.kind() == io::ErrorKind::UnexpectedEof {
                    return Ok(None);
                }
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn file_addresses(store: &Store) -> Vec<(Uuid, std::path::PathBuf)> {
    store
        .catalog
        .entries
        .iter()
        .filter_map(|e| match &e.location {
            Location::Kdbx { path, .. } => Some((e.id, path.clone())),
            _ => None,
        })
        .collect()
}

#[cfg(target_os = "macos")]
fn refresh_shared_files() {
    if let Some(helper) = std::env::current_exe()
        .ok()
        .and_then(|exe| catalog::bundled_apple_helper(&exe).ok().flatten())
    {
        if let Ok(inventory) = chain_owner_client::list_vaults(&helper) {
            aliases::remember(inventory.selectors);
        }
    }
}

#[cfg(target_os = "macos")]
fn discover_apple(
    store: &mut Store,
    helper: &Path,
    restore_hidden: bool,
    native_files: &mut Vec<(String, String)>,
) -> io::Result<(Vec<Uuid>, Option<Uuid>)> {
    let verified = Location::apple(Uuid::nil(), helper)?;
    let descriptors = chain_owner_client::list_vaults(helper).map_err(|error| {
        io::Error::other(format!(
            "Could not list Apple Keychain vaults. {}",
            error.message()
        ))
    })?;
    aliases::remember(descriptors.selectors);
    // A partial response never replaces the catalog. Keep offline or renamed
    // registrations and preserve the owner's selection, including an empty one.
    let mut candidate = store.catalog.clone();
    let mut found = vec![];
    let selected = candidate.selected;
    for (uuid, name) in descriptors.keychain {
        let mut location = verified.clone();
        if let Location::AppleKeychain { vault, .. } = &mut location {
            *vault = parse_id(&uuid)?;
        }
        if !restore_hidden
            && candidate
                .hidden_apple
                .iter()
                .any(|v| v.same_vault(&location))
        {
            continue;
        }
        if let Some(entry) = candidate
            .entries
            .iter_mut()
            .find(|entry| entry.location.same_vault(&location))
        {
            entry.location = location;
            entry.name = name;
            found.push(entry.id);
        } else {
            found.push(candidate.add(name, location)?);
        }
    }
    for (alias, path) in descriptors.aliases {
        if let Some(entry) = candidate.entries.iter_mut().find(|entry| {
            matches!(&entry.location, Location::Kdbx { path: registered, .. } if registered == Path::new(&path))
        }) {
            entry.name = alias;
        }
    }
    candidate.selected = selected;
    if candidate != store.catalog {
        store.catalog = candidate;
        store.save()?;
    }
    *native_files = descriptors.files;
    // Never promote a discovered path to a registration or reuse another
    // helper's Keychain selection. Explicit terminal preferences take priority.
    let preferred = store
        .catalog
        .entries
        .iter()
        .find(|entry| {
            descriptors.mac_default.as_ref() == Some(&aliases::key(entry))
                && (matches!(entry.location, Location::Kdbx { .. }) || found.contains(&entry.id))
        })
        .map(|entry| entry.id);
    Ok((found, preferred))
}

pub fn registered(selector: &str) -> io::Result<bool> {
    require_terminal()?;
    let mut store = Store::open(&catalog::default_directory()?)?;
    let id = aliases::registered_id(&store, selector)?;
    manage(&mut store, id, false)
}

fn require_terminal() -> io::Result<()> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "KDBX owner actions require an interactive terminal",
        ));
    }
    Ok(())
}

pub fn explicit(path: &Path) -> io::Result<bool> {
    require_terminal()?;
    let path = path.canonicalize().map_err(|error| {
        io::Error::new(error.kind(), "Vault moved, offline or inaccessible. Run --vaults to locate the original or retry; no replacement was created")
    })?;
    let mut store = Store::open(&catalog::default_directory()?)?;
    let id = if let Some(entry) = store
        .catalog
        .entries
        .iter()
        .find(|e| matches!(&e.location,Location::Kdbx {path:p,..} if *p==path))
    {
        entry.id
    } else {
        let fingerprint = kdbx::check_format(&path)?;
        store.catalog.add(
            path.file_stem()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned(),
            Location::Kdbx {
                path,
                writable_digest: Some(fingerprint),
            },
        )?
    };
    store.catalog.selected = Some(id);
    store.save()?;
    aliases::registered(&store);
    manage(&mut store, id, false)
}

fn manage(store: &mut Store, id: Uuid, automatic: bool) -> io::Result<bool> {
    if let Some(Location::Kdbx { path, .. }) = store
        .catalog
        .entries
        .iter()
        .find(|e| e.id == id)
        .map(|e| &e.location)
    {
        kdbx::check_location(path)?;
    }
    library::run(store, id, automatic)
}

#[cfg(target_os = "macos")]
fn cloud_filename(name: &str) -> io::Result<String> {
    let stem = name.trim();
    if stem.is_empty()
        || stem.starts_with('.')
        || stem.contains(['/', '\\', ':'])
        || chain_vault::display(stem) != stem
        || stem.len() > 128
    {
        return Err(io::Error::other(
            "Use a visible vault name without path separators.",
        ));
    }
    if stem.to_ascii_lowercase().ends_with(".kdbx") {
        Ok(stem.into())
    } else {
        Ok(format!("{stem}.kdbx"))
    }
}

type Quick = Option<chain_vault::quick_unlock::QuickUnlock>;

#[cfg(any(target_os = "macos", windows))]
fn clipboard_expiry(expires_at: Option<f64>) -> io::Result<(f64, std::time::Duration)> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs_f64();
    let expiry = expires_at.unwrap_or(now + 30.).min(now + 30.);
    if expiry <= now {
        return Err(io::Error::other("Code expired"));
    }
    Ok((expiry, std::time::Duration::from_secs_f64(expiry - now)))
}

fn unlock_password(id: Uuid, quick: &mut Quick) -> io::Result<zeroize::Zeroizing<String>> {
    if quick.as_ref().is_some_and(|handle| handle.password_due()) {
        *quick = None;
    }
    if let Some(handle) = quick {
        match prompt("Use device quick unlock? [Y/n] ")?
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "" | "y" => match handle.password(id) {
                Err(e) if e.kind() == io::ErrorKind::Unsupported => {}
                result => return result,
            },
            "n" => {}
            _ => return Err(crate::workspace::lifecycle::relock()),
        }
    }
    hidden_password("Master password (hidden): ")
}

fn create_record(
    store: &mut Store,
    id: Uuid,
    session: kdbx::Session,
    record: &chain_engine::record::Interchange,
) -> io::Result<Uuid> {
    let duplicate = session.has_duplicate(record)?;
    if duplicate
        && prompt("An item of this type has the same title. Type DUPLICATE to add another: ")?
            != "DUPLICATE"
    {
        return Err(crate::workspace::lifecycle::relock());
    }
    store.create_record(id, session, record, duplicate)
}

#[cfg(windows)]
fn activity(access: &chain_vault::access::Access, session: &kdbx::Session) -> io::Result<()> {
    activity::browse(|before| access.activity_page(session, before))
}

#[cfg(not(windows))]
fn activity(access: &chain_vault::access::Access, session: &kdbx::Session) -> io::Result<()> {
    let rows = access.recent_activity(session)?;
    let report = rows
        .into_iter()
        .map(|row| {
            format!(
                "{}  {}  {}  {}  {}",
                chain_engine::record::date::encode(row.time),
                chain_vault::display(&row.actor),
                match row.operation.as_str() {
                    "trash.move" | "record.delete" if cfg!(windows) => "Move to Recycle Bin",
                    "trash.restore" if cfg!(windows) => "Restore from Recycle Bin",
                    "trash.purge" if cfg!(windows) => "Delete permanently",
                    "trash.expire" if cfg!(windows) => "Remove expired items from Recycle Bin",
                    other => other,
                },
                row.outcome,
                row.item_id.as_deref().unwrap_or("")
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    crate::workspace::dialog::message("Recent access activity", &report, false)
}

fn tools(store: &mut Store, id: Uuid, quick: &mut Quick) -> io::Result<()> {
    loop {
        let entry = store
            .catalog
            .entries
            .iter()
            .find(|e| e.id == id)
            .unwrap()
            .clone();
        let Location::Kdbx {
            path,
            writable_digest,
        } = entry.location.clone()
        else {
            unreachable!()
        };
        kdbx::check_location(&path)?;
        let actions = [
            ("l", "Browse active records"),
            ("a", "Add login"),
            ("G", "Add generated login"),
            ("r", "Add typed record"),
            ("file", "Import a file (up to 16 MiB)"),
            ("key", "Import a private key backup (up to 16 MiB)"),
            ("O", "Import authenticator URI"),
            ("I", "Import CSV"),
            ("s", "Inspect field names"),
            ("v", "Reveal field"),
            ("h", "Password health"),
            ("H", "Check known breaches"),
            ("p", "Change entry password"),
            ("P", "Generate replacement"),
            ("e", "Edit field"),
            ("n", "Rename item"),
            ("/", "Search metadata"),
            ("m", "Manage groups"),
            ("#", "Edit tags"),
            ("favorites", "List favorites"),
            ("B", "Add attachment"),
            ("A", "Export attachment"),
            ("*", "Favorite"),
            ("-", "Remove favorite"),
            ("d", crate::browser::MOVE_TO_BIN),
            (
                "t",
                if cfg!(windows) {
                    "Open Recycle Bin"
                } else {
                    "List trash"
                },
            ),
            ("u", "Restore deleted item"),
            ("D", "Delete permanently"),
            ("x", "Consume recovery code"),
            ("k", "Link authenticator"),
            ("g", "Show code"),
            ("c", "Compare backup or conflict copy"),
            ("backup", "Save encrypted backup"),
            ("S", "Check cloud upload"),
            ("i", "Agent permissions"),
            ("j", "Open agent sharing window"),
            ("audit", "Recent access activity"),
            ("space", "Check history capacity"),
            (
                "b",
                if cfg!(windows) {
                    "Enable quick unlock with Windows Hello"
                } else if cfg!(target_os = "linux") {
                    "Enable biometric FIDO2 quick unlock"
                } else {
                    "Enable device quick unlock"
                },
            ),
            ("z", "Forget quick unlock"),
            ("f", "Change master password or key file"),
            ("q", "Back"),
        ];
        let rows = actions
            .iter()
            .map(|(_, name)| (name.to_string(), String::new()))
            .collect::<Vec<_>>();
        let Some(index) =
            crate::workspace::menu(&format!("{} / Vault tools", entry.label()), &rows, 0)?
        else {
            return Ok(());
        };
        let action = actions[index].0.to_owned();
        if action == "q" {
            return Ok(());
        }
        let mut login = None;
        let mut record = None;
        let mut new_key = None;
        let mut search = None;
        match action.as_str() {
            "S" => {
                notice!("{}", chain_vault::provider::status(&path).description());
                continue;
            }
            "z" => {
                *quick = None;
                notice!("Quick unlock cleared for this terminal session.");
                continue;
            }
            "/" => {
                let query = prompt("Metadata search: ")?;
                chain_engine::record::search::validate(&query).map_err(|_| {
                    io::Error::other("Enter a non-empty metadata query of at most 256 bytes")
                })?;
                search = Some(query);
            }
            "favorites" | "l" | "t" | "b" | "h" | "H" | "i" | "j" | "c" | "m" | "I" | "audit"
            | "backup" | "file" | "key" | "space" => {}
            "a" | "G" => {
                login = Some((
                    prompt("Title: ")?,
                    prompt("Username: ")?,
                    if action == "G" {
                        records::generate()?
                    } else {
                        hidden_password("Entry password (hidden): ")?
                    },
                ))
            }
            "r" => {
                record = draft::create()?;
                if record.is_none() {
                    continue;
                }
            }
            "O" => record = Some(draft::NewItem::Record(records::enroll_otp()?)),
            "f" => {
                notice!("Choose new factors. Old backups require their original factors.");
                new_key = Some(factors(true)?);
            }
            "p" | "P" | "e" | "n" | "*" | "-" | "d" | "D" | "u" | "x" | "k" | "g" | "s" | "v"
            | "#" | "A" | "B" => {}
            _ => continue,
        }
        if action == "H"
            && prompt("Send five-character password hash prefixes to Pwned Passwords? [y/N] ")?
                != "y"
        {
            continue;
        }
        let password = if matches!(action.as_str(), "b" | "f") {
            hidden_password("Master password (hidden): ")?
        } else {
            unlock_password(id, quick)?
        };
        let key = with_key_file(&password)?;
        let session = kdbx::Session::open(&path, key, writable_digest.as_deref())?;
        if action == "b" {
            drop(session);
            if password.is_empty() {
                notice!("Quick unlock requires a master password.");
                continue;
            }
            #[cfg(target_os = "linux")]
            let device = Some(PathBuf::from(prompt(
                "Biometric FIDO2 device path (/dev/hidrawN): ",
            )?));
            #[cfg(not(target_os = "linux"))]
            let device: Option<PathBuf> = None;
            match chain_vault::quick_unlock::QuickUnlock::enroll(id, &password, device.as_deref()) {
                Ok(handle) => {
                    *quick = Some(handle);
                    notice!("Quick unlock enabled until you leave this vault. Any key file is still required.");
                }
                Err(error) => notice!("{error}"),
            }
            continue;
        }
        drop(password);
        if action == "space" {
            let space = store.access(id, &session)?.history_space(&session)?;
            if let (Some(access), Some(edits)) = (space.access_remaining, space.edits_remaining) {
                notice!(
                    "Access: {access} receipt slots left in this vault\nEdits: {edits} receipt slots left in this catalog\nA read needs two receipts. Chain keeps existing history when full."
                );
            } else if let Some(used) = space.capacity_percent {
                notice!("Encrypted history on this device: {used}% used.\nAccess and edits share this limit.");
            }
            continue;
        }
        if action == "backup" {
            let destination = absolute_destination(&choose_path(true)?)?;
            store.access(id, &session)?.backup(&session, &destination)?;
            notice!("Encrypted backup saved. Keep its original master factors.");
            continue;
        }
        if action == "file" || action == "key" {
            let added = draft::NewItem::import(action == "key")?.save(store, id, session)?;
            notice!("Saved entry {added} locally. Original file retained. Locked.");
            continue;
        }
        if action == "f" {
            *quick = None;
        }
        if action == "I" {
            let Some(name) = crate::workspace::csv_format()? else {
                continue;
            };
            let format = chain_engine::record::csv::Format::parse(name)
                .ok_or_else(|| io::Error::other("Choose a listed CSV format"))?;
            let source = prompt("Path to the exported CSV: ")?;
            let preview = store
                .access(id, &session)?
                .owner_metadata(&session, None, || {
                    session.csv_review(Path::new(&source), format)
                })?;
            if preview.document_limit {
                crate::workspace::dialog::message(
                    "Import preview",
                    "The combined entries exceed KeePass document limits. Import fewer items or use another vault. Nothing was imported.",
                    false,
                )?;
                continue;
            }
            let report = preview
                .rows
                .iter()
                .map(|(row, status)| format!("Row {row}  {status}"))
                .collect::<Vec<_>>()
                .join("\n");
            crate::workspace::dialog::message("Import preview", &report, false)?;
            if preview.can_apply && prompt("Type IMPORT to save these rows: ")? == "IMPORT" {
                let count =
                    store.import_csv(id, session, Path::new(&source), format, &preview.revision)?;
                notice!("Imported {count} records locally.");
            }
            continue;
        }
        if action == "m" {
            groups::manage(store, id, session)?;
            continue;
        }
        if action == "c" {
            compare_version(&store.access(id, &session)?, &session, &path)?;
            continue;
        }
        if action == "j" {
            let access = store.access(id, &session)?;
            #[cfg(windows)]
            if !access.agent_access(&session)?.active() {
                notice!("Agent access is off or paused. Use chain help agent access to review the device and vault settings.");
                continue;
            }
            let agent = prompt("Exact agent launcher name: ")?;
            #[cfg(target_os = "macos")]
            let share = access.share(&session, &agent, sharing::agent_policy()?)?;
            #[cfg(not(target_os = "macos"))]
            let share = access.share(&session, &agent)?;
            drop(session);
            sharing::window(id, &agent, share, || match quick.as_ref() {
                Some(handle) => handle.confirm_presence(id).is_ok(),
                None => {
                    // No device enrollment can approve this request.
                    false
                }
            })?;
            continue;
        }
        if action == "audit" {
            activity(&store.access(id, &session)?, &session)?;
            continue;
        }
        if action == "i" {
            permissions::manage(&store.access(id, &session)?, &session)?;
            continue;
        }
        if action == "h" || action == "H" {
            records::health(&store.access(id, &session)?, session, &path, action == "H")?;
            continue;
        }
        if matches!(action.as_str(), "l" | "t" | "/" | "favorites") {
            let access = store.access(id, &session)?;
            records::pick(&access, &session, &action, search.as_deref(), "Records")?;
            continue;
        }
        if login.is_none() && record.is_none() && new_key.is_none() {
            let access = store.access(id, &session)?;
            let Some((id, revision)) =
                records::pick(&access, &session, &action, None, actions[index].1)?
            else {
                continue;
            };
            let item = session.record(id)?;
            if item.summary.revision_token() != revision {
                return Err(io::Error::other("Record changed since review"));
            }
            match action.as_str() {
                "v" | "g" => {
                    let field = if action == "v" {
                        Some(records::field(&item)?)
                    } else {
                        None
                    };
                    let value = access.owner_field(&session, id, &revision, field.as_deref())?;
                    drop(session);
                    records::show_field(value)?;
                    continue;
                }
                "s" => {
                    records::inspect(&item, &session.attachments(id)?)?;
                    continue;
                }
                "A" => {
                    let rows = session
                        .attachments(id)?
                        .into_iter()
                        .map(|(name, size)| (name, format!("{size} bytes")))
                        .collect::<Vec<_>>();
                    let Some(i) = crate::workspace::menu("Export attachment", &rows, 0)? else {
                        continue;
                    };
                    export_attachment(store, entry.id, &session, id, &revision, &rows[i].0)?;
                    continue;
                }
                _ => {}
            }
            let change = records::Change::prompt(&action, &access, &session, &item)?;
            if !change.confirm(id)? {
                continue;
            }
            change.save(store, entry.id, session, id, &revision)?;
        } else {
            if let Some((title, user, password)) = login {
                record = Some(draft::NewItem::Record(kdbx::Session::login_record(
                    &title, &user, &password,
                )?));
            }
            if let Some(record) = record {
                let added = record.save(store, id, session)?;
                notice!("Entry {added}");
            } else {
                store.change_factors(
                    id,
                    session,
                    new_key.ok_or_else(|| io::Error::other("Missing new factors"))?,
                )?;
            }
        }
        notice!(
            "Saved locally; encrypted predecessor retained. Sync has not been confirmed. Locked."
        );
    }
}
fn export_attachment(
    store: &Store,
    vault: Uuid,
    session: &kdbx::Session,
    id: Uuid,
    revision: &str,
    name: &str,
) -> io::Result<()> {
    let destination = absolute_destination(Path::new(&prompt("New attachment output path: ")?))?;
    let location = chain_vault::display(&destination.to_string_lossy());
    if prompt(&format!(
        "Type EXPORT to write the unencrypted attachment to {location}: "
    ))? == "EXPORT"
    {
        store.access(vault, session)?.export_attachment(
            session,
            id,
            revision,
            name,
            &destination,
        )?;
        notice!("Attachment saved to {location}.");
    }
    Ok(())
}

fn compare_version(
    access: &chain_vault::access::Access,
    session: &kdbx::Session,
    path: &Path,
) -> io::Result<()> {
    let mut copies = access.versions(session)?;
    // Older Chain versions kept their predecessors beside the document.
    copies.extend(kdbx::versions(path)?);
    let mut choices = copies
        .iter()
        .map(|path| {
            (
                path.file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned(),
                path.display().to_string(),
            )
        })
        .collect::<Vec<_>>();
    choices.push(("Choose another .kdbx file".into(), String::new()));
    let Some(index) = crate::workspace::menu("Compare encrypted copies", &choices, 0)? else {
        return Ok(());
    };
    let other = match copies.get(index) {
        Some(path) => path.clone(),
        None => choose_path(false)?,
    };
    let source = kdbx::RecoverySource::open(&other)?;
    if source.path() == path {
        return Err(io::Error::other("Choose a different file"));
    }
    notice!("Unlock the other copy with its own factors.");
    let copy = kdbx::Session::open(source.path(), factors(false)?, None)?;
    let differences = access.owner_metadata(session, None, || session.compare(&copy))?;
    let mut report = Vec::new();
    for (label, ids) in [
        ("Only in the selected vault", &differences.selected_only),
        ("Only in the other copy", &differences.other_only),
        (
            "Changed entry, history, attachment or group location",
            &differences.changed,
        ),
    ] {
        report.push(format!("{label} ({})", ids.len()));
        report.extend(ids.iter().map(|id| format!("  {id}")));
    }
    if differences.structure_changed {
        report.push("Group, deletion or other document metadata differs.".into());
    }
    if differences.binary_pool_changed {
        report.push("The database binary pool differs.".into());
    }
    if differences.settings_changed {
        report.push("Encryption or compression settings differ.".into());
    }
    crate::workspace::dialog::message("Encrypted copy comparison", &report.join("\n"), false)?;
    if prompt("Type MERGE to combine independent entry edits into a new encrypted file, or Enter to finish: ")? == "MERGE" {
        notice!("Choose the common backup from before either branch changed, then unlock it.");
        let ancestor = choose_path(false)?;
        let earlier = kdbx::RecoverySource::open(&ancestor)?;
        if earlier.path() == path || ancestor == other || earlier.path() == source.path() {return Err(io::Error::other("Choose the earlier common backup"));}
        let base = kdbx::Session::open(earlier.path(),factors(false)?,None)?;
        notice!("Choose a new .kdbx file. The result uses the selected vault’s unlock factors.");
        let destination = absolute_destination(&choose_path(true)?)?;
        access.merge_copy(session,&base,&copy,&destination)?;
        notice!("Merged file saved locally at {}. Choose Open to add it to your catalog.", chain_vault::display(&destination.to_string_lossy()));
    }
    Ok(())
}

fn factors(create: bool) -> io::Result<kdbx::DatabaseKey> {
    let password = hidden_password(if create {
        "New master password (hidden): "
    } else {
        "Master password (hidden): "
    })?;
    if create && password.len() < 12 {
        return Err(io::Error::other(
            "Use at least 12 bytes for a new master password",
        ));
    }
    if create
        && hidden_password("Confirm master password (hidden): ")?.as_str() != password.as_str()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Passwords differ; nothing saved",
        ));
    }
    with_key_file(&password)
}

fn with_key_file(password: &str) -> io::Result<kdbx::DatabaseKey> {
    let key_file = prompt(if password.is_empty() {
        "Key file path (required): "
    } else {
        "Key file path, or Enter for password only: "
    })?;
    kdbx::unlock_key(
        password,
        if key_file.is_empty() {
            None
        } else {
            Some(Path::new(&key_file))
        },
    )
}

fn prompt(label: &str) -> io::Result<String> {
    Ok(crate::workspace::dialog::input(label, false)?.to_string())
}
fn choose_vault(store: &Store, title: &str) -> io::Result<Uuid> {
    let entries = &store.catalog.entries;
    let rows = entries
        .iter()
        .map(|e| (e.label(), e.location_label()))
        .collect::<Vec<_>>();
    let index =
        crate::workspace::menu(title, &rows, 0)?.ok_or_else(crate::workspace::lifecycle::relock)?;
    Ok(entries[index].id)
}
fn parse_id(value: &str) -> io::Result<Uuid> {
    Uuid::parse_str(value)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Enter a valid UUID"))
}
fn selection(store: &Store, choice: &str) -> io::Result<Uuid> {
    let id = if choice.is_empty() {
        store.catalog.selected
    } else {
        choice
            .parse::<usize>()
            .ok()
            .and_then(|i| i.checked_sub(1))
            .and_then(|i| store.catalog.entries.get(i))
            .map(|e| e.id)
    };
    id.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Choose a listed vault, create one, or open a file",
        )
    })
}
fn absolute_destination(path: &Path) -> io::Result<PathBuf> {
    Ok(path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .canonicalize()?
        .join(
            path.file_name()
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Choose a filename"))?,
        ))
}
fn choose_path(create: bool) -> io::Result<PathBuf> {
    let path = prompt("File path, or Enter for the file picker: ")?;
    if path.is_empty() || path == "?" {
        return picker::choose(create);
    }
    Ok(PathBuf::from(path))
}

fn hidden_password(label: &str) -> io::Result<zeroize::Zeroizing<String>> {
    crate::workspace::dialog::input(label, true)
}

/// Scoped handlers restore the terminal when a reveal or sharing window is interrupted.
struct TerminalInterrupt {
    stopped: std::sync::Arc<std::sync::atomic::AtomicBool>,
    #[cfg(unix)]
    signals: Vec<signal_hook::SigId>,
}
impl TerminalInterrupt {
    fn new() -> io::Result<Self> {
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut guard = Self {
            stopped: Default::default(),
            #[cfg(unix)]
            signals: vec![],
        };
        #[cfg(unix)]
        for sig in [
            libc::SIGINT,
            libc::SIGTERM,
            libc::SIGHUP,
            libc::SIGQUIT,
            libc::SIGTSTP,
        ] {
            guard
                .signals
                .push(signal_hook::flag::register(sig, guard.stopped.clone())?);
        }
        Ok(guard)
    }
    fn interrupted(&self) -> bool {
        self.stopped.load(std::sync::atomic::Ordering::Acquire)
    }
}
#[cfg(unix)]
impl Drop for TerminalInterrupt {
    fn drop(&mut self) {
        for id in self.signals.drain(..) {
            signal_hook::low_level::unregister(id);
        }
    }
}
