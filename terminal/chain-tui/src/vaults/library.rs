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
    grantable: bool,
    recovery_available: bool,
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
    if std::mem::take(offer_quick) && quick.is_none() && !password.is_empty() {
        match prompt("Use quick unlock for the rest of this session? [Y/n] ")?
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

fn snapshot(session: &kdbx::Session) -> io::Result<(Vec<Row>, Vec<Option<Reviewed>>)> {
    use chain_engine::record::presentation::{note_kind, NoteKind};
    use chain_engine::wire::Collection;
    let folders: std::collections::HashMap<_, _> = session
        .groups()
        .into_iter()
        .map(|folder| (folder.id, std::rc::Rc::new(folder)))
        .collect();
    let mut linked = std::collections::HashSet::new();
    let mut rows = vec![];
    let mut reviewed = vec![];
    for (id, title) in session.entries() {
        let record = session.library_record(id);
        if matches!(record, Ok(None)) {
            continue;
        }
        let folder = session
            .entry_group(id)
            .and_then(|id| folders.get(&id))
            .cloned();
        let Ok(Some(item)) = record else {
            rows.push(Row {
                folder,
                tags: Vec::new(),
                attachments: false,
                recovery_file: false,
                inline_code: false,
                filter_label: "Other",
                searchable: session.entry_searchable(id),
                search: zeroize::Zeroizing::new(vec![title.clone()]),
                title,
                kind: "KeePass entry".into(),
                key: false,
                collection: None,
                favorite: false,
                deleted: false,
                details: format!("Read-only KeePass entry. Inspect the original in KeePass.\nEntry UUID: {id}"),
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
        let hint = if category == Category::SecureNote {
            match note_kind(&item) {
                NoteKind::Note => None,
                NoteKind::File => Some(Collection::File),
                NoteKind::BinaryFile => Some(Collection::BinaryFile),
                NoteKind::Environment => Some(Collection::Environment),
                NoteKind::KeyFile => Some(Collection::KeyFile),
                NoteKind::SigningLink => Some(Collection::SigningLink),
            }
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
        let collection = match hint {
            Some(Collection::SigningLink) => crate::browser::Section::Keys,
            Some(
                Collection::KeyFile
                | Collection::File
                | Collection::BinaryFile
                | Collection::Environment,
            ) => crate::browser::Section::Files,
            _ => crate::browser::collection(category),
        };
        let favorite = record::is_favorite(&item).unwrap_or(false);
        let fields: Vec<_> = item
            .fields
            .0
            .iter()
            .filter(|_| item.summary.category != Category::Passkey)
            .filter(|(name, _)| item.field_type(name) != FieldType::Attachment)
            .map(|(name, _)| name.clone())
            .collect();
        let mut details = fields
            .iter()
            .map(|name| format!("{}   ••••", crate::ui::display_safe(name)))
            .collect::<Vec<_>>()
            .join("\n");
        let recovery_available =
            category == Category::RecoveryCode && item.field("state") != Some("used");
        if cfg!(windows) && category == Category::RecoveryCode {
            details.push_str(if recovery_available {
                "\nRecovery code  Available"
            } else {
                "\nRecovery code  Used"
            });
        }
        let mut attachments = Vec::new();
        if category != Category::Deleted {
            if let Some(group) = &folder {
                details.push_str("\nGroup  ");
                details.push_str(&crate::ui::display_safe(&group.path));
            }
            if !item.tags.is_empty() {
                details.push_str("\nTags  ");
                details.push_str(&crate::ui::display_safe(&item.tags.join(" · ")));
            }
            attachments = session.attachments(id).unwrap_or_default();
            for (name, size) in &attachments {
                details.push_str(&format!(
                    "\nFile  {} ({size} bytes)",
                    crate::ui::display_safe(name)
                ));
            }
        }
        details.push_str(&format!("\nID  {id}"));
        rows.push(Row {
            folder,
            tags: if category == Category::Deleted {
                vec![]
            } else {
                item.tags.clone()
            },
            attachments: !attachments.is_empty(),
            key: matches!(hint, Some(Collection::KeyFile | Collection::SigningLink)),
            recovery_file: category == Category::RecoveryCode && item.field("sourceFile").is_some(),
            inline_code: category == Category::Login && kdbx::code_field(&item).is_some(),
            filter_label: crate::browser::filter_label(category, hint, false),
            title,
            searchable: session.entry_searchable(id),
            search: zeroize::Zeroizing::new(record::search::candidates(&item)),
            kind: crate::browser::item_title(category, hint).into(),
            collection: Some(collection),
            favorite,
            deleted: category == Category::Deleted,
            details,
        });
        reviewed.push(Some(Reviewed {
            id,
            revision: item.summary.revision_token(),
            category,
            favorite,
            grantable: super::permissions::grantable(&item),
            recovery_available,
            fields,
            attachments,
        }));
    }
    for (row, entry) in rows.iter_mut().zip(&reviewed) {
        if let Some(login) = entry
            .as_ref()
            .filter(|entry| entry.category == Category::Login)
        {
            row.filter_label = crate::browser::filter_label(
                login.category,
                None,
                linked.contains(&login.id.to_string()),
            );
        }
    }
    for entry in session.archived_entries()? {
        let title = crate::ui::display_safe(&entry.title);
        rows.push(Row {
            folder: None,
            tags: vec![],
            attachments: false,
            recovery_file: false,
            inline_code: false,
            filter_label: "Archived",
            searchable: true,
            search: zeroize::Zeroizing::new(vec![title.clone()]),
            title,
            kind: crate::browser::category_title(entry.category).into(),
            key: false,
            collection: Some(crate::browser::Section::Archive),
            favorite: false,
            deleted: false,
            details: "Archived indefinitely. Unarchive to use this item again.".into(),
        });
        reviewed.push(Some(Reviewed {
            id: entry.id, revision: entry.revision, category: Category::Archived,
            favorite: false, grantable: false, recovery_available: false,
            fields: vec![], attachments: vec![],
        }));
    }
    Ok((rows, reviewed))
}

enum Edit {
    New(super::draft::NewItem),
    Replace(record::Interchange),
    WifiQr,
    Grant,
    Tags,
    Move,
    Attach,
    Export(String),
    Change(records::Change),
    Reveal(Option<String>),
    #[cfg(any(target_os = "macos", windows))]
    Copy(Option<String>),
}

fn item_actions(row: &Reviewed) -> Vec<(String, String, Edit)> {
    let mut actions = Vec::new();
    let mut add = |label: String, detail: &str, action| {
        actions.push((label, detail.into(), action));
    };
    if row.category == Category::Archived {
        add(
            "Unarchive".into(),
            "Return to the library. Agent permissions stay revoked.",
            Edit::Change(records::Change::Lifecycle(Action::Unarchive, "archive.restore")),
        );
    } else if row.category == Category::Deleted {
        add(
            "Restore item".into(),
            "Return to the library",
            Edit::Change(records::Change::Lifecycle(Action::Restore, "trash.restore")),
        );
        if cfg!(windows) {
            add(
                "Delete permanently".into(),
                "Remove this item and its history from this file. Backups may still contain it.",
                Edit::Change(records::Change::Purge),
            );
        }
    } else {
        if cfg!(windows) && row.recovery_available {
            add(
                "Use recovery code".into(),
                "Mark as used, then show once for up to 20 seconds",
                Edit::Change(records::Change::Consume),
            );
        }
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
            #[cfg(any(target_os = "macos", windows))]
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
                #[cfg(any(target_os = "macos", windows))]
                add(
                    format!("Copy {}", crate::ui::display_safe(field)),
                    "Clear on expiry or lock",
                    Edit::Copy(Some(field.clone())),
                );
            }
        }
        add(
            "Edit tags".into(),
            "Replace the tags on this item",
            Edit::Tags,
        );
        add(
            "Move to group".into(),
            "Choose a destination in this vault",
            Edit::Move,
        );
        if row.grantable {
            add(
                "Grant one field to an agent".into(),
                "Review the launcher, duration and approval",
                Edit::Grant,
            );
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
            "Archive".into(),
            "Keep indefinitely and revoke agent permissions",
            Edit::Change(records::Change::Lifecycle(Action::Archive, "archive.move")),
        );
        add(
            crate::browser::MOVE_TO_BIN.into(),
            "You can restore this item later",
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
                        "18k or 999 · System, Light or Dark".into(),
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
    // Project native entries in memory. Browsing must not create a new file
    // version or cause a sync conflict before the owner makes an edit.
    let session = unlock(store, vault, quick, offer_quick, automatic.then_some(title))?;
    let fingerprint = session.fingerprint();
    let (rows, reviewed) = store
        .access(vault, &session)?
        .owner_metadata(&session, None, || snapshot(&session))?;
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
                if matches!(row.category, Category::Archived | Category::Deleted) { return None; }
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
            super::draft::create()?.map(Edit::New)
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
                Command::Edit if !matches!(row.category, Category::Archived | Category::Deleted) => {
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
                Command::Favorite if !matches!(row.category, Category::Archived | Category::Deleted) => Some(Edit::Change(
                    records::Change::Lifecycle(Action::Favorite(!row.favorite), "favorite.set"),
                )),
                _ => None,
            }
        }
    };
    let Some(edit) = edit else {
        return Ok(Command::Lock);
    };
    let session = match open {
        Some(session) => session,
        None => unlock(store, vault, quick, offer_quick, None)?,
    };
    if session.fingerprint() != fingerprint {
        return Err(io::Error::other("Vault changed since review"));
    }
    match edit {
        Edit::Move => {
            let row = row.unwrap();
            super::groups::move_item(store, vault, session, row.id, row.revision.clone())?;
        }
        Edit::Tags => {
            let row = row.unwrap();
            records::Change::prompt_tags()?.save(store, vault, session, row.id, &row.revision)?;
        }
        Edit::Grant => {
            let row = row.unwrap();
            super::permissions::grant(
                &store.access(vault, &session)?,
                &session,
                row.id,
                &row.revision,
            )?;
        }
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
        Edit::New(item) => {
            let file = matches!(item, super::draft::NewItem::File(_));
            let added = item.save(store, vault, session)?;
            if file {
                notice!("Saved entry {added} locally. Original file retained. Locked.");
            }
        }
        Edit::Change(change) => {
            let row = row.unwrap();
            if !change.confirm(row.id)? {
                return Ok(Command::Lock);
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
        #[cfg(any(target_os = "macos", windows))]
        Edit::Copy(field) => {
            #[cfg(target_os = "macos")]
            let helper = chain_vault::catalog::bundled_apple_helper(&std::env::current_exe()?)?
                .ok_or_else(|| io::Error::other("Open the signed Mac terminal to copy a field"))?;
            #[cfg(target_os = "macos")]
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
            let (_expiry, lifetime) = super::clipboard_expiry(field.expires_at)?;
            #[cfg(windows)]
            let _lease = chain_vault::clipboard::Lease::terminal(&field.value)?;
            #[cfg(target_os = "macos")]
            let _lease = chain_owner_client::Lease::start(
                &config,
                field.value.to_string(),
                _expiry,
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

#[cfg(test)]
#[test]
fn files_and_grants_follow_active_records_only() {
    use crate::browser::Section;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("library.kdbx");
    let key = kdbx::key("synthetic-master-only", None).unwrap();
    let mut db = kdbx::Session::create(&path, "Fixture", key).unwrap();
    let login = db
        .add_login("Login", "fixture", "synthetic-password")
        .unwrap();
    let source = dir.path().join("fixture.txt");
    std::fs::write(&source, b"synthetic-payload").unwrap();
    db.attach(login, &db.password_revision(login).unwrap(), &source)
        .unwrap();
    let otp = record::Interchange::decode(
        br#"{"version":1,"label":"OTP","category":"totp","fields":{"value":"JBSWY3DPEHPK3PXP","account":"example:owner"}}"#,
    ).unwrap();
    db.add_record(&otp).unwrap();
    let (rows, reviewed) = snapshot(&db).unwrap();
    assert_eq!(rows.len(), 2);
    assert!(rows[0].belongs_to(Section::Files) && rows[0].belongs_to(Section::Logins));
    assert!(rows[0].details.contains("fixture.txt (17 bytes)"));
    assert!(!rows[1].belongs_to(Section::Files));
    for (row, secret) in rows.iter().zip(["synthetic-password", "JBSWY3DPEHPK3PXP"]) {
        for value in [secret, "synthetic-payload"] {
            assert!(!row.details.contains(value));
            assert!(!record::search::matches_candidates(&row.search, value).unwrap());
        }
    }
    let offers_grant = |entry: &Option<Reviewed>| {
        item_actions(entry.as_ref().unwrap())
            .iter()
            .any(|(_, _, action)| matches!(action, Edit::Grant))
    };
    assert!(offers_grant(&reviewed[0]));
    assert!(!offers_grant(&reviewed[1]));
    let token = db.transition(login, &db.password_revision(login).unwrap(), Action::Archive).unwrap();
    let (rows, reviewed) = snapshot(&db).unwrap();
    let i = rows.iter().position(|r| r.belongs_to(Section::Archive)).unwrap();
    assert!(!rows[i].belongs_to(Section::Files));
    assert!(!rows[i].belongs_to(Section::Search));
    assert!(!rows[i].belongs_to(Section::Deleted));
    assert!(!rows[i].details.contains("fixture.txt"));
    assert!(!offers_grant(&reviewed[i]));
    assert_eq!(item_actions(reviewed[i].as_ref().unwrap()).len(), 1);
    db.transition(login, &token, Action::Unarchive).unwrap();
    db.transition(login, &db.password_revision(login).unwrap(), Action::Trash)
        .unwrap();
    let (rows, reviewed) = snapshot(&db).unwrap();
    let i = reviewed
        .iter()
        .position(|r| r.as_ref().is_some_and(|r| r.id == login))
        .unwrap();
    assert!(rows[i].belongs_to(Section::Deleted));
    assert!(!rows[i].belongs_to(Section::Files));
    assert!(!rows[i].details.contains("fixture.txt"));
    assert!(!offers_grant(&reviewed[i]));
}
