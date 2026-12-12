//! One owner operation per unlock. Use the same catalog, edit receipts, permissions
//! and disclosure checks as the interactive library.
use super::{absolute_destination, catalog, factors, kdbx, Location, Store, Uuid};
use chain_engine::{
    cli::kdbx::{Operation, Request},
    policy::Category,
    record::{self, edit::Mutation, lifecycle::Action, Interchange},
};
use serde_json::{json, Value};
use std::{
    ffi::OsString,
    io::{self, IsTerminal, Read, Write},
    path::{Path, PathBuf},
};
use zeroize::{Zeroize, Zeroizing};

fn invalid() -> io::Error {
    io::Error::other("Invalid KeePass request. See chain help kdbx.")
}

fn input(request: &Request) -> io::Result<(kdbx::DatabaseKey, Option<Interchange>)> {
    let create = matches!(request.operation, Operation::Create);
    if !request.stdin {
        if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
            return Err(io::Error::other(
                "Unlock in a terminal or use --stdin-json.",
            ));
        }
        return Ok((factors(create)?, None));
    }
    if io::stdin().is_terminal() {
        return Err(io::Error::other(
            "Pipe the request to stdin. Do not type passwords into the shell.",
        ));
    }
    let mut bytes = Zeroizing::new(Vec::new());
    io::stdin().take(1_048_577).read_to_end(&mut bytes)?;
    if bytes.len() > 1_048_576 {
        return Err(invalid());
    }
    let mut value = record::json::parse(&bytes).map_err(|_| invalid())?;
    bytes.zeroize();
    value
        .only_keys(&["masterPassword", "keyFile", "record"])
        .map_err(|_| invalid())?;
    let record = value
        .get("record")
        .map(record::validate::interchange)
        .transpose()
        .map_err(|_| invalid())?;
    if record.is_some()
        != matches!(
            request.operation,
            Operation::Add { .. } | Operation::Edit(..)
        )
    {
        return Err(invalid());
    }
    let key_file = value
        .get("keyFile")
        .map(|v| v.str().map(PathBuf::from))
        .transpose()
        .map_err(|_| invalid())?;
    let record::json::Json::Object(ref mut fields) = value else {
        return Err(invalid());
    };
    let Some((_, record::json::Json::String(password))) =
        fields.iter_mut().find(|(k, _)| k == "masterPassword")
    else {
        return Err(invalid());
    };
    let password = Zeroizing::new(std::mem::take(password));
    if create && password.len() < 12 {
        return Err(io::Error::other(
            "Use at least 12 bytes for a new master password",
        ));
    }
    Ok((kdbx::key(&password, key_file.as_deref())?, record))
}

fn path(raw: &str) -> io::Result<PathBuf> {
    let path = Path::new(raw);
    if !path.is_absolute()
        || !path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("kdbx"))
    {
        return Err(io::Error::other("Use an absolute .kdbx path."));
    }
    absolute_destination(path)
}

fn name(path: &Path) -> io::Result<String> {
    path.file_stem()
        .and_then(|s| s.to_str())
        .map(str::to_owned)
        .ok_or_else(invalid)
}

fn open(
    store: &mut Store,
    file: PathBuf,
    key: kdbx::DatabaseKey,
) -> io::Result<(Uuid, kdbx::Session)> {
    for entry in &store.catalog.entries {
        if let Location::Kdbx {
            path,
            writable_digest,
        } = &entry.location
        {
            if *path == file {
                return Ok((
                    entry.id,
                    kdbx::Session::open(path, key, writable_digest.as_deref())?,
                ));
            }
        }
    }
    // Never register an unauthenticated path or change the user's selection.
    let digest = kdbx::check_format(&file)?;
    let session = kdbx::Session::open(&file, key, Some(&digest))?;
    if session.fingerprint() != digest {
        return Err(io::Error::other("Vault changed while opening."));
    }
    let selected = store.catalog.selected;
    let id = store.catalog.add(
        name(&file)?,
        Location::Kdbx {
            path: file,
            writable_digest: Some(digest),
        },
    )?;
    store.catalog.selected = selected;
    store.save()?;
    Ok((id, session))
}

fn summary(session: &kdbx::Session, id: Uuid) -> io::Result<Value> {
    let item = session.record(id)?;
    Ok(json!({"id":id.to_string(), "label":item.summary.label,
        "category":record::category_name(item.summary.category), "revision":format!("{}@{}", item.summary.revision_token(), session.fingerprint()),
        "fields":item.fields.0.iter().map(|(key,_)| key).collect::<Vec<_>>() }))
}

// Other KeePass editors can keep Chain's custom revision while changing a
// field. A one-shot review covers both that revision and the ciphertext.
fn reviewed(token: &str, session: &kdbx::Session) -> io::Result<String> {
    let (revision, image) = token.split_once('@').ok_or_else(invalid)?;
    if image != session.fingerprint() {
        return Err(io::Error::other(
            "Vault changed since review. Inspect the item again.",
        ));
    }
    Ok(revision.to_owned())
}

fn saved(store: &Store, vault: Uuid, revision: &str) -> io::Result<Value> {
    let entry = store.catalog.entries.iter().find(|entry| entry.id == vault);
    let Some(Location::Kdbx {
        writable_digest: Some(image),
        ..
    }) = entry.map(|e| &e.location)
    else {
        return Err(io::Error::other(
            "Vault saved. Reopen it to check the revision.",
        ));
    };
    Ok(json!({"revision":format!("{revision}@{image}")}))
}

fn execute(request: Request) -> io::Result<Value> {
    use Operation::*;
    let file = path(&request.file)?;
    let (key, record) = input(&request)?;
    let mut store = Store::open(&catalog::default_directory()?)?;
    match &request.operation {
        Create => {
            let vault = store.create_kdbx(name(&file)?, file, key)?;
            return Ok(json!({"vault":vault.to_string()}));
        }
        Recover(dest) => {
            let target = path(dest)?;
            let vault = store.restore_kdbx(name(&target)?, &file, target, key)?;
            return Ok(json!({"vault":vault.to_string()}));
        }
        _ => {}
    }
    let (vault, session) = open(&mut store, file.clone(), key)?;
    let uuid = |id: &str| Uuid::parse_str(id).map_err(|_| invalid());
    match request.operation {
        Create | Recover(_) => unreachable!(),
        Status => {
            let space = store.access(vault, &session)?.history_space(&session)?;
            Ok(json!({
                "upload": chain_vault::provider::status(&file).description(),
                "history": {
                    "accessSlotsRemaining": space.access_remaining,
                    "editSlotsRemaining": space.edits_remaining
                }
            }))
        }
        Audit => {
            let events = store.access(vault, &session)?.recent_activity(&session)?;
            let rows = events.iter().map(|e| serde_json::from_str(&e.encode()))
                .collect::<Result<Vec<Value>, _>>()?;
            Ok(Value::Array(rows))
        }
        ImportFile(source, label) => {
            let record = kdbx::file_record(Path::new(&source), &label)?;
            let id = store.create_record(vault, session, &record, false)?;
            Ok(json!({"id":id.to_string()}))
        }
        List { trash, search } => store.access(vault, &session)?.owner_metadata(&session, None, || {
            let mut rows = Vec::new();
            let image = session.fingerprint();
            for (id, label) in session.entries() {
                match session.record(id) {
                    Ok(item) if (item.summary.category == Category::Deleted) == trash => {
                        if search.as_ref().is_some_and(|q| !record::search::matches(&item, q).unwrap_or(false)) {
                            continue;
                        }
                        rows.push(json!({"id":id.to_string(), "label":label, "category":record::category_name(item.summary.category),
                                         "revision":format!("{}@{image}",item.summary.revision_token())}));
                    }
                    Err(_) if !trash && search.is_none() => rows.push(json!({"id":id.to_string(),"label":label,"unsupported":true})),
                    _ => {}
                }
            }
            Ok(Value::Array(rows))
        }),
        Inspect(id) => {
            let id = uuid(&id)?;
            store.access(vault, &session)?.owner_metadata(&session, Some(id), || summary(&session, id))
        }
        Attachment(id, field) => {
            let id = uuid(&id)?;
            let revision = session.password_revision(id)?;
            let item = store.access(vault, &session)?.editable_record(&session, id, &revision)?;
            if item.field_type(&field) != chain_engine::policy::FieldType::Attachment {
                return Err(invalid());
            }
            let raw = item.field(&field).ok_or_else(invalid)?;
            let (name, _) = record::validate::attachment(raw).map_err(|_| invalid())?;
            let mut attachment: Value = serde_json::from_str(raw).map_err(|_| invalid())?;
            Ok(json!({"name":name, "data":attachment["data"].take()}))
        }
        Get(id, field) => {
            let id = uuid(&id)?;
            let revision = session.password_revision(id)?;
            let value = store.access(vault, &session)?.reveal_field(&session, id, &revision, Some(&field))?;
            Ok(json!({"value":value.as_str()}))
        }
        Backup(dest) => {
            store.access(vault, &session)?.backup(&session, &path(&dest)?)?;
            Ok(json!({"verified":true}))
        }
        Add { allow_duplicate } => {
            let id = store.create_record(vault, session, &record.ok_or_else(invalid)?, allow_duplicate)?;
            Ok(json!({"id":id.to_string()}))
        }
        Edit(id, revision) => {
            let id = uuid(&id)?;
            let revision = reviewed(&revision, &session)?;
            let record = record.ok_or_else(invalid)?;
            let revision = store.update_record(vault, session, id, "record.edit", |db|
                db.edit(id, &revision, Mutation::Replace(&record)))?;
            saved(&store, vault, &revision)
        }
        Purge(id, revision) => {
            let id = uuid(&id)?;
            let revision = reviewed(&revision, &session)?;
            store.update_record(vault, session, id, "trash.purge", |db| db.purge(id, &revision))?;
            Ok(json!({"purged":true}))
        }
        op @ (Delete(..) | Restore(..)) => {
            let (id, revision, action, event) = match op {
                Delete(id, rev) => (uuid(&id)?, rev, Action::Trash, "trash.move"),
                Restore(id, rev) => (uuid(&id)?, rev, Action::Restore, "trash.restore"),
                _ => unreachable!(),
            };
            let revision = reviewed(&revision, &session)?;
            let revision = store.update_record(vault, session, id, event, |db| db.transition(id, &revision, action))?;
            saved(&store, vault, &revision)
        }
    }
}

pub fn run(args: &[OsString]) -> io::Result<()> {
    let words = args
        .iter()
        .map(|s| s.to_str().map(str::to_owned))
        .collect::<Option<Vec<_>>>()
        .ok_or_else(invalid)?;
    let mut result = execute(Request::parse(&words).map_err(|_| invalid())?)?;
    let mut stdout = io::stdout().lock();
    let written = serde_json::to_writer(&mut stdout, &result);
    for key in ["value", "data"] {
        if let Some(Value::String(value)) = result.get_mut(key) {
            value.zeroize();
        }
    }
    written?;
    writeln!(stdout)
}
