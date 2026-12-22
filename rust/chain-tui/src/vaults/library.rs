use super::{prompt, records, Location, Quick, Store, Uuid};
use crate::workspace::{self, Command, Row};
use chain_engine::{
    policy::{Category, FieldType},
    record::{self, lifecycle::Action},
};
use chain_vault::kdbx;
use std::io;

struct Reviewed {
    id: Uuid,
    revision: String,
    category: Category,
    favorite: bool,
    fields: Vec<String>,
    attachments: Vec<(String, usize)>,
}

fn unlock(
    store: &Store,
    vault: Uuid,
    quick: &mut Quick,
    offer_quick: &mut bool,
    automatic: Option<&str>,
) -> io::Result<kdbx::Session> {
    let location = store
        .catalog
        .entries
        .iter()
        .find(|e| e.id == vault)
        .ok_or_else(|| io::Error::other("Reopen the vault catalog"))?;
    let Location::Kdbx {
        path,
        writable_digest,
    } = &location.location
    else {
        return Err(io::Error::other("Choose a KeePass file"));
    };
    let (password, ask_key) = match automatic {
        Some(title) => workspace::dialog::startup_password(title)?,
        None => (super::unlock_password(vault, quick)?, true),
    };
    let key = if ask_key {
        super::with_key_file(&password)?
    } else {
        kdbx::key(&password, None)?
    };
    let session = kdbx::Session::open(path, key, writable_digest.as_deref())?;
    if std::mem::take(offer_quick) && quick.is_none() {
        match prompt("Use Touch ID for later unlocks in this session? [Y/n] ")?
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "" | "y" => {
                match chain_vault::quick_unlock::QuickUnlock::enroll(vault, &password, None) {
                    Ok(handle) => *quick = Some(handle),
                    Err(e) if e.kind() == io::ErrorKind::Unsupported => notice!("{e}"),
                    Err(e) => return Err(e),
                }
            }
            "n" => {}
            _ => return Err(workspace::lifecycle::relock()),
        }
    }
    Ok(session)
}

fn snapshot(session: &kdbx::Session) -> (Vec<Row>, Vec<Option<Reviewed>>) {
    use chain_engine::wire::Collection;
    let mut linked = std::collections::HashSet::new();
    let mut rows = vec![];
    let mut reviewed = vec![];
    for (id, title) in session.entries() {
        let Ok(item) = session.record(id) else {
            rows.push(Row {
                recovery_file: false,
                inline_code: false,
                filter_label: "Other",
                search: zeroize::Zeroizing::new(vec![title.clone()]),
                title,
                kind: "KeePass entry".into(),
                key: false,
                collection: "KeePass entry".into(),
                favorite: false,
                deleted: false,
                details: "This entry cannot be edited in Chain.".into(),
            });
            reviewed.push(None);
            continue;
        };
        let category = item.summary.category;
        if category == Category::Totp {
            if let Some(login) = &item.summary.linked_login_id {
                linked.insert(login.to_ascii_lowercase());
            }
        } else if kdbx::code_field(&item).is_some() {
            linked.insert(id.to_string());
        }
        let mut collection = crate::browser::collection(category);
        let hint =
            if category == Category::SecureNote && item.metadata.get("openPGPSignerV1").is_some() {
                collection = crate::browser::Section::Keys;
                Some(Collection::SigningLink)
            } else if category == Category::SecureNote
                && item.field_type("attachment") == FieldType::Attachment
            {
                item.field("attachment")
                    .and_then(|value| record::validate::attachment(value).ok())
                    .and_then(|(name, bytes)| {
                        let name = name.to_lowercase();
                        let base = name.rsplit('/').next().unwrap_or_default();
                        if item
                            .metadata
                            .get("chain")
                            .and_then(|app| app.as_object())
                            .and_then(|app| app.get("keySourceV1"))
                            .is_some()
                            || [
                                ".p8",
                                ".mobileprovision",
                                ".provisionprofile",
                                ".pub",
                                ".ppk",
                                ".ssh",
                                ".asc",
                                ".pgp",
                                ".gpg",
                            ]
                            .iter()
                            .any(|suffix| base.ends_with(suffix))
                            || [
                                "id_ed25519",
                                "id_ed25519_sk",
                                "id_ecdsa",
                                "id_ecdsa_sk",
                                "id_rsa",
                                "id_dsa",
                            ]
                            .contains(&base)
                        {
                            collection = crate::browser::Section::Files;
                            return Some(Collection::KeyFile);
                        }
                        let text = std::str::from_utf8(&bytes).is_ok();
                        if text
                            && !name.starts_with(".env.")
                            && (name.ends_with(".md") || name.ends_with(".markdown"))
                        {
                            return None;
                        }
                        collection = crate::browser::Section::Files;
                        Some(if text {
                            Collection::File
                        } else {
                            Collection::BinaryFile
                        })
                    })
            } else if item
                .metadata
                .get("chain")
                .and_then(|app| app.as_object())
                .and_then(|app| app.get("kind"))
                .and_then(|kind| kind.as_str())
                == Some("secret")
            {
                Some(Collection::Secret)
            } else {
                None
            };
        let favorite = record::is_favorite(&item).unwrap_or(false);
        let fields: Vec<_> = item
            .fields
            .0
            .iter()
            .filter(|(name, _)| item.field_type(name) != FieldType::Attachment)
            .map(|(name, _)| name.clone())
            .collect();
        let mut details = fields
            .iter()
            .map(|name| format!("{}   ••••", crate::ui::display_safe(name)))
            .collect::<Vec<_>>()
            .join("\n");
        if !item.tags.is_empty() && category != Category::Deleted {
            details.push_str("\nTags  ");
            details.push_str(&crate::ui::display_safe(&item.tags.join(" · ")));
        }
        rows.push(Row {
            key: matches!(hint, Some(Collection::KeyFile | Collection::SigningLink)),
            recovery_file: category == Category::RecoveryCode && item.field("sourceFile").is_some(),
            inline_code: category == Category::Password && kdbx::code_field(&item).is_some(),
            filter_label: crate::browser::filter_label(category, hint, false),
            title,
            search: zeroize::Zeroizing::new(record::search::candidates(&item)),
            kind: crate::browser::category_title(category).into(),
            collection: collection.title().into(),
            favorite,
            deleted: category == Category::Deleted,
            details,
        });
        reviewed.push(Some(Reviewed {
            id,
            revision: item.summary.revision_token(),
            category,
            favorite,
            fields,
            attachments: session.attachments(id).unwrap_or_default(),
        }));
    }
    for (row, entry) in rows.iter_mut().zip(&reviewed) {
        if let Some(login) = entry
            .as_ref()
            .filter(|entry| entry.category == Category::Password)
        {
            row.filter_label = crate::browser::filter_label(
                login.category,
                None,
                linked.contains(&login.id.to_string()),
            );
        }
    }
    (rows, reviewed)
}

enum Edit {
    New,
    Replace(record::Interchange),
    WifiQr,
    Attach,
    Export(String),
    Change(records::Change),
    Reveal(Option<String>),
    #[cfg(target_os = "macos")]
    Copy(Option<String>),
}

fn item_actions(row: &Reviewed) -> Vec<(String, String, Edit)> {
    let mut actions = Vec::new();
    let mut add = |label: String, detail: &str, action| {
        actions.push((label, detail.into(), action));
    };
    if row.category == Category::Deleted {
        add(
            "Restore item".into(),
            "Return to the library",
            Edit::Change(records::Change::Lifecycle(Action::Restore, "trash.restore")),
        );
    } else {
        if row.category == Category::Wifi {
            add(
                "Show Wi-Fi QR".into(),
                "Includes the network password. Hides after 20 seconds.",
                Edit::WifiQr,
            );
        }
        if row.category == Category::Totp {
            add(
                "Show code".into(),
                "Hide after 20 seconds",
                Edit::Reveal(None),
            );
            #[cfg(target_os = "macos")]
            add(
                "Copy code".into(),
                "Clears on expiry or lock",
                Edit::Copy(None),
            );
        } else if row.category != Category::RecoveryCode {
            for field in &row.fields {
                add(
                    format!("Reveal {}", crate::ui::display_safe(field)),
                    "Hide after 20 seconds",
                    Edit::Reveal(Some(field.clone())),
                );
                #[cfg(target_os = "macos")]
                add(
                    format!("Copy {}", crate::ui::display_safe(field)),
                    "Use the signed Mac clipboard helper",
                    Edit::Copy(Some(field.clone())),
                );
            }
        }
        add(
            "Add attachment".into(),
            "Choose a file up to 16 MiB",
            Edit::Attach,
        );
        for (name, size) in &row.attachments {
            add(
                format!("Export {name}"),
                &format!("{size} bytes · save to a new file"),
                Edit::Export(name.clone()),
            );
            add(
                format!("Remove {}", crate::ui::display_safe(name)),
                "Keep the previous version in entry history",
                Edit::Change(records::Change::RemoveAttachment(name.clone())),
            );
        }
        add(
            "Move to trash".into(),
            "Recover this item from Trash",
            Edit::Change(records::Change::Lifecycle(Action::Trash, "trash.move")),
        );
    }
    actions
}

pub(super) fn run(store: &mut Store, vault: Uuid, mut automatic: bool) -> io::Result<bool> {
    let mut quick = None;
    let mut offer_quick = cfg!(target_os = "macos");
    let title = store
        .catalog
        .entries
        .iter()
        .find(|e| e.id == vault)
        .ok_or_else(|| io::Error::other("Reopen the vault catalog"))?
        .label();
    let mut message = format!(
        "{} · Enter your master factors.",
        crate::ui::display_safe(&title)
    );
    loop {
        use workspace::dialog::Entrance;
        let direct = std::mem::take(&mut automatic);
        match if direct {
            Entrance::Unlock
        } else {
            workspace::dialog::entrance(&message)?
        } {
            Entrance::Back => return Ok(false),
            Entrance::Tools => {
                offer_quick = false;
                super::tools(store, vault, &mut quick)?;
                continue;
            }
            Entrance::Unlock => {}
        }
        match browse(store, vault, &title, &mut quick, &mut offer_quick, direct) {
            Ok(Command::Quit) => return Ok(false),
            Ok(Command::Manager) => return Ok(true),
            Ok(Command::Settings) => {
                let rows = [
                    ("General".into(), "Lock after inactivity".into()),
                    (
                        "Appearance".into(),
                        "18K or 999 · System, Light or Dark".into(),
                    ),
                    ("Vaults".into(), "Return to Vault Manager".into()),
                ];
                match workspace::menu("Settings", &rows, 0)? {
                    Some(0) => {
                        super::home::preferences("general".into(), false)?;
                    }
                    Some(1) => super::home::appearance()?,
                    Some(2) => return Ok(true),
                    _ => {}
                }
                message = "Locked. Unlock to browse again.".into();
            }
            Ok(Command::Tools) => super::tools(store, vault, &mut quick)?,
            Ok(_) => message = "Locked. Unlock to browse again.".into(),
            Err(e) if workspace::lifecycle::interrupted(&e) => return Err(e),
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(false),
            Err(e) if direct => return Err(e),
            Err(e) => {
                // A failed save may have reached disk. Do not retry it.
                message = format!(
                    "{}. Reopen to review.",
                    chain_vault::display(&e.to_string())
                );
                *store = Store::open(&chain_vault::catalog::default_directory()?)?;
            }
        }
    }
}

fn browse(
    store: &mut Store,
    vault: Uuid,
    title: &str,
    quick: &mut Quick,
    offer_quick: &mut bool,
    automatic: bool,
) -> io::Result<Command> {
    let session = unlock(store, vault, quick, offer_quick, automatic.then_some(title))?;
    let fingerprint = session.fingerprint();
    let (rows, reviewed) = store
        .access(vault, &session)?
        .owner_metadata(&session, None, || Ok(snapshot(&session)))?;
    let access = store.access(vault, &session)?;
    let session = std::rc::Rc::new(session);
    let titles: Vec<_> = rows.iter().map(|r| r.title.clone()).collect();
    // Both labels and operations come from the same immutable snapshot. The
    // widget tree receives labels only until a deliberate, audited reveal.
    let reviewed = std::rc::Rc::new(reviewed);
    let choice = workspace::library(
        title,
        rows,
        {
            let reviewed = reviewed.clone();
            move |index| {
                reviewed[index]
                    .as_ref()
                    .map(item_actions)
                    .unwrap_or_default()
                    .into_iter()
                    .map(|(name, note, _)| (name, note))
                    .collect()
            }
        },
        {
            let reviewed = reviewed.clone();
            let session = session.clone();
            move |index, codes| {
                let row = reviewed[index].as_ref()?;
                let field = if codes || row.category == Category::Totp {
                    None
                } else {
                    let primary = [
                        "password",
                        "value",
                        "privateKey",
                        "number",
                        "pin",
                        "licenseKey",
                    ]
                    .into_iter()
                    .find(|name| row.fields.iter().any(|key| key == name))?;
                    Some(primary)
                };
                access
                    .owner_field(&session, row.id, &row.revision, field)
                    .ok()
            }
        },
    )?;
    let session = std::rc::Rc::try_unwrap(session)
        .map_err(|_| io::Error::other("Close the library before editing"))?;
    let mut open = Some(session);
    let row = choice.row.and_then(|i| reviewed[i].as_ref());
    let edit = match choice.command {
        Command::New => {
            drop(open.take());
            Some(Edit::New)
        }
        Command::Folders => {
            super::groups::manage(store, vault, open.take().unwrap())?;
            return Ok(Command::Lock);
        }
        Command::Review => {
            let session = open.take().unwrap();
            let entry = store
                .catalog
                .entries
                .iter()
                .find(|e| e.id == vault)
                .unwrap();
            let Location::Kdbx { path, .. } = &entry.location else {
                unreachable!()
            };
            records::health(&store.access(vault, &session)?, session, path, false)?;
            return Ok(Command::Lock);
        }
        Command::Activity | Command::Agents => {
            let session = open.take().unwrap();
            let access = store.access(vault, &session)?;
            if choice.command == Command::Activity {
                super::activity(&access, &session)?;
            } else {
                super::permissions::manage(&access, &session)?;
            }
            return Ok(Command::Lock);
        }
        Command::Tools | Command::Lock | Command::Quit | Command::Manager | Command::Settings => {
            return Ok(choice.command)
        }
        _ => {
            let row =
                row.ok_or_else(|| io::Error::other("This entry cannot be edited in Chain"))?;
            match choice.command {
                Command::Item(index) => item_actions(row)
                    .into_iter()
                    .nth(index)
                    .map(|(_, _, edit)| edit),
                Command::Edit if row.category != Category::Deleted => {
                    if !record::edit::template(row.category).is_empty()
                        && !matches!(row.category, Category::RecoveryCode | Category::Totp)
                    {
                        let session = open.as_ref().unwrap();
                        let item = store.access(vault, session)?.editable_record(
                            session,
                            row.id,
                            &row.revision,
                        )?;
                        let draft = super::draft::existing(&item)?;
                        drop(item);
                        drop(open.take());
                        super::draft::edit(draft)?.map(Edit::Replace)
                    } else {
                        // Free the unlocked database before waiting for terminal input.
                        drop(open.take());
                        let mut choices = vec![("Rename item".into(), "Keep its fields".into())];
                        choices.extend(row.fields.iter().map(|name| {
                            (
                                format!("Edit {}", crate::ui::display_safe(name)),
                                "Enter a new value".into(),
                            )
                        }));
                        match workspace::menu(&titles[choice.row.unwrap()], &choices, 0)? {
                            None => None,
                            Some(0) => {
                                Some(Edit::Change(records::Change::Title(prompt("New title: ")?)))
                            }
                            Some(i) => Some(Edit::Change(records::Change::Field(
                                row.fields[i - 1].clone(),
                                super::hidden_password("New value (hidden): ")?,
                            ))),
                        }
                    }
                }
                Command::Favorite if row.category != Category::Deleted => Some(Edit::Change(
                    records::Change::Lifecycle(Action::Favorite(!row.favorite), "favorite.set"),
                )),
                _ => None,
            }
        }
    };
    let Some(edit) = edit else {
        return Ok(Command::Lock);
    };
    let new_record = if matches!(edit, Edit::New) {
        let Some(record) = super::draft::create()? else {
            return Ok(Command::Lock);
        };
        Some(record)
    } else {
        None
    };
    let session = match open {
        Some(session) => session,
        None => unlock(store, vault, quick, offer_quick, None)?,
    };
    if session.fingerprint() != fingerprint {
        return Err(io::Error::other("Vault changed since review"));
    }
    match edit {
        Edit::Attach => {
            let row = row.unwrap();
            records::Change::Attachment(prompt("File to attach (up to 16 MiB): ")?.into()).save(
                store,
                vault,
                session,
                row.id,
                &row.revision,
            )?;
        }
        Edit::Export(name) => {
            let row = row.unwrap();
            super::export_attachment(store, vault, &session, row.id, &row.revision, &name)?;
        }
        Edit::Replace(record) => {
            let row = row.unwrap();
            store.update_record(vault, session, row.id, "record.edit", |db| {
                db.edit(
                    row.id,
                    &row.revision,
                    record::edit::Mutation::Replace(&record),
                )
                .map(drop)
            })?;
        }
        Edit::WifiQr => {
            let row = row.unwrap();
            let value = store
                .access(vault, &session)?
                .wifi_qr(&session, row.id, &row.revision)?;
            drop(session);
            workspace::wifi_qr(&value)?;
        }
        Edit::New => {
            super::create_record(store, vault, session, &new_record.unwrap())?;
        }
        Edit::Change(change) => {
            let row = row.unwrap();
            if let records::Change::RemoveAttachment(name) = &change {
                let label = format!(
                    "Remove {}? Type REMOVE to confirm: ",
                    crate::ui::display_safe(name)
                );
                if prompt(&label)? != "REMOVE" {
                    return Ok(Command::Lock);
                }
            }
            change.save(store, vault, session, row.id, &row.revision)?;
        }
        Edit::Reveal(field) => {
            let row = row.unwrap();
            let value = store.access(vault, &session)?.owner_field(
                &session,
                row.id,
                &row.revision,
                field.as_deref(),
            )?;
            drop(session);
            records::show_field(value)?;
        }
        #[cfg(target_os = "macos")]
        Edit::Copy(field) => {
            let helper = chain_vault::catalog::bundled_apple_helper(&std::env::current_exe()?)?
                .ok_or_else(|| io::Error::other("Open the signed Mac terminal to copy a field"))?;
            let config = chain_owner_client::Config {
                helper,
                vault: vault.to_string(),
                create: None,
            };
            let row = row.unwrap();
            let field = store.access(vault, &session)?.owner_field(
                &session,
                row.id,
                &row.revision,
                field.as_deref(),
            )?;
            drop(session);
            let (expiry, lifetime) = super::clipboard_expiry(field.expires_at)?;
            let _lease = chain_owner_client::Lease::start(
                &config,
                field.value.to_string(),
                expiry,
                &false.into(),
            )
            .map_err(|e| io::Error::other(e.message()))?;
            workspace::dialog::timed_message(
                "Copied locally",
                "The clipboard clears on expiry or lock.",
                true,
                lifetime,
            )?;
        }
    }
    Ok(Command::Lock)
}
