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
#[cfg(windows)]
mod key_use;
#[cfg(windows)]
pub(crate) use key_use::agent_access;
#[cfg(windows)]
pub(crate) use key_use::{aws_process, commit, git_agent, git_helper, signer, ssh_add, ssh_prompt};
#[cfg(windows)]
mod signing;
#[cfg(windows)]
pub(crate) use signing::{discover, sign};

fn invalid() -> io::Error {
    io::Error::other("Invalid database request. See chain help db.")
}

struct Input {
    key: kdbx::DatabaseKey,
    extra: Extra,
    record: Option<Interchange>,
    field_value: Option<Zeroizing<String>>,
}
enum Extra {
    None,
    Tags(Vec<String>),
    Change(kdbx::DatabaseKey),
    Merge(kdbx::DatabaseKey, kdbx::DatabaseKey),
}
fn nested_key(
    value: &mut record::json::Json,
    field: &str,
    create: bool,
) -> io::Result<kdbx::DatabaseKey> {
    use record::json::Json;
    let Json::Object(rows) = value else {
        return Err(invalid());
    };
    let nested = &mut rows
        .iter_mut()
        .find(|(k, _)| k == field)
        .ok_or_else(invalid)?
        .1;
    nested
        .only_keys(&["masterPassword", "keyFile"])
        .map_err(|_| invalid())?;
    let file = nested
        .get("keyFile")
        .map(|v| v.str().map(PathBuf::from))
        .transpose()
        .map_err(|_| invalid())?;
    let Json::Object(rows) = nested else {
        return Err(invalid());
    };
    let Some((_, Json::String(password))) = rows.iter_mut().find(|(k, _)| k == "masterPassword")
    else {
        return Err(invalid());
    };
    let password = Zeroizing::new(std::mem::take(password));
    if create && password.len() < 12 {
        return Err(io::Error::other(
            "Use at least 12 bytes for a new master password",
        ));
    }
    kdbx::unlock_key(&password, file.as_deref())
}

fn input(request: &Request) -> io::Result<Input> {
    let create = matches!(request.operation, Operation::Create);
    if !request.stdin {
        if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
            return Err(io::Error::other(
                "Unlock in a terminal or use --stdin-json.",
            ));
        }
        return Ok(Input {
            key: factors(create)?,
            extra: match request.operation {
                Operation::ChangeFactors(_) => Extra::Change(factors(true)?),
                Operation::Merge { .. } => {
                    notice!("Unlock the common backup.");
                    let base = factors(false)?;
                    notice!("Unlock the other copy.");
                    Extra::Merge(base, factors(false)?)
                }
                _ => Extra::None,
            },
            record: None,
            field_value: None,
        });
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
    let extra = match request.operation {
        Operation::ChangeFactors(_) => {
            value
                .only_keys(&["masterPassword", "keyFile", "newFactors"])
                .map_err(|_| invalid())?;
            Extra::Change(nested_key(&mut value, "newFactors", true)?)
        }
        Operation::Merge { .. } => {
            value
                .only_keys(&["masterPassword", "keyFile", "baseFactors", "otherFactors"])
                .map_err(|_| invalid())?;
            Extra::Merge(
                nested_key(&mut value, "baseFactors", false)?,
                nested_key(&mut value, "otherFactors", false)?,
            )
        }
        Operation::EditTags(..) => {
            value
                .only_keys(&["masterPassword", "keyFile", "tags"])
                .map_err(|_| invalid())?;
            let tags = value
                .get("tags")
                .ok_or_else(invalid)?
                .array()
                .map_err(|_| invalid())?
                .iter()
                .map(|tag| tag.str().map(str::to_owned))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| invalid())?;
            record::edit::validate_tags(&tags).map_err(|_| invalid())?;
            Extra::Tags(tags)
        }
        _ => {
            value
                .only_keys(&["masterPassword", "keyFile", "record", "value"])
                .map_err(|_| invalid())?;
            Extra::None
        }
    };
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
    let field_value = match fields.iter_mut().find(|(k, _)| k == "value") {
        Some((_, record::json::Json::String(text))) => Some(Zeroizing::new(std::mem::take(text))),
        Some(_) => return Err(invalid()),
        None => None,
    };
    if field_value.is_some() != matches!(request.operation, Operation::EditField(..)) {
        return Err(invalid());
    }
    if create && password.len() < 12 {
        return Err(io::Error::other(
            "Use at least 12 bytes for a new master password",
        ));
    }
    Ok(Input {
        key: kdbx::unlock_key(&password, key_file.as_deref())?,
        extra,
        record,
        field_value,
    })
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
    super::aliases::registered(store);
    Ok((id, session))
}

fn summary(session: &kdbx::Session, id: Uuid, tags: bool) -> io::Result<Value> {
    let item = session.record(id)?;
    let attachments = session
        .attachments(id)?
        .into_iter()
        .map(|(name, size)| json!({"name": name, "bytes": size}))
        .collect::<Vec<_>>();
    let mut summary = json!({"id":id.to_string(), "label":item.summary.label,
        "category":record::category_name(item.summary.category), "revision":format!("{}@{}", item.summary.revision_token(), session.fingerprint()),
        "groupID":session.entry_group(id), "attachments": attachments,
        "fields":item.fields.0.iter().map(|(key,_)| key).collect::<Vec<_>>() });
    if tags && item.summary.category != Category::Deleted {
        summary["tags"] = json!(item.tags);
    }
    Ok(summary)
}

fn info(session: &kdbx::Session) -> Value {
    let mut categories = std::collections::BTreeMap::new();
    let mut trash = 0;
    let mut unsupported = 0;
    for (id, _) in session.entries() {
        match session.library_record(id) {
            Ok(None) => continue,
            Ok(Some(item)) if item.summary.category == Category::Deleted => trash += 1,
            Ok(Some(item)) => {
                let name = record::category_name(item.summary.category);
                *categories.entry(name).or_insert(0) += 1;
            }
            Err(_) => unsupported += 1,
        }
    }
    json!({"revision":session.fingerprint(),"groups":session.groups().len(), "categories":categories, "trash":trash, "unsupported":unsupported})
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
    #[cfg(not(any(target_os = "macos", windows)))]
    if matches!(request.operation, Clip(..)) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Clipboard leases require the signed Mac CLI.",
        ));
    }
    let file = if matches!(request.operation, Recover(_)) {
        let source = Path::new(&request.file);
        if !source.is_absolute()
            || !source
                .extension()
                .is_some_and(|s| s.eq_ignore_ascii_case("kdbx"))
        {
            return Err(invalid());
        }
        source.to_owned()
    } else {
        path(&request.file)?
    };
    let Input {
        key,
        extra,
        record,
        field_value,
    } = input(&request)?;
    let mut store = Store::open(&catalog::default_directory()?)?;
    match &request.operation {
        Create => {
            let vault = store.create_kdbx(name(&file)?, file, key)?;
            super::aliases::registered(&store);
            return Ok(json!({"vault":vault.to_string()}));
        }
        Recover(dest) => {
            let target = path(dest)?;
            let vault = store.restore_kdbx(name(&target)?, &file, target, key)?;
            super::aliases::registered(&store);
            return Ok(json!({"vault":vault.to_string()}));
        }
        _ => {}
    }
    let (vault, session) = open(&mut store, file.clone(), key)?;
    let uuid = |id: &str| Uuid::parse_str(id).map_err(|_| invalid());
    match request.operation {
        Create | Recover(_) => unreachable!(),
        ChangeFactors(expected) => {
            let Extra::Change(new_key) = extra else { return Err(invalid()) };
            if expected != session.fingerprint() {
                return Err(io::Error::other("Vault changed. Review db info again."));
            }
            store.change_factors(vault, session, new_key)?;
            Ok(json!({"changed":true}))
        }
        Import { source, format, review } => {
            let source = Path::new(&source);
            if !source.is_absolute() { return Err(invalid()); }
            if let Some(token) = review {
                let count = store.import_csv(vault, session, source, format, &token)?;
                return Ok(json!({"imported":count}));
            }
            let plan = store.access(vault, &session)?.owner_metadata(&session, None, || {
                session.csv_review(source, format)
            })?;
            let rows = plan.rows.into_iter().map(|(row, status)| json!({"row":row,"status":status})).collect::<Vec<_>>();
            let mut response = json!({"revision":plan.revision,"rows":rows,"canApply":plan.can_apply});
            if plan.document_limit {
                response["documentLimit"] = json!(true);
            }
            Ok(response)
        }
        Merge { base, other, output, review } => {
            let Extra::Merge(base_key, other_key) = extra else { return Err(invalid()) };
            let (base, other, output) = (path(&base)?, path(&other)?, path(&output)?);
            if base == other || base == file || file == other {
                return Err(io::Error::other("Choose three distinct versions."));
            }
            let base = kdbx::Session::open(&base, base_key, None)?;
            let other = kdbx::Session::open(&other, other_key, None)?;
            let access = store.access(vault, &session)?;
            let (token, diff) = access.owner_metadata(&session, None, || {
                Ok((session.preview_merge(&base, &other, &output)?, session.compare(&other)?))
            })?;
            if let Some(expected) = review {
                if expected != token {
                    return Err(io::Error::other("Merge inputs changed. Preview again."));
                }
                let revision = access.merge_copy(&session, &base, &other, &output)?;
                return Ok(json!({"merged":true,"revision":revision}));
            }
            Ok(json!({"revision":token,"selectedOnly":diff.selected_only,"otherOnly":diff.other_only,"changed":diff.changed,"canApply":true}))
        }
        #[cfg(target_os = "macos")]
        Clip(id, field) => {
            let helper = catalog::bundled_apple_helper(&std::env::current_exe()?)?
                .ok_or_else(|| io::Error::other("Use the signed Mac CLI for clipboard access."))?;
            let id = uuid(&id)?;
            let revision = session.password_revision(id)?;
            let value = store.access(vault, &session)?.owner_field(&session, id, &revision, field.as_deref())?;
            drop(session);
            let config = chain_owner_client::Config { helper, vault: vault.to_string(), create: None };
            let (expiry, _) = super::clipboard_expiry(value.expires_at)?;
            chain_owner_client::Lease::copy_once(&config, value.value.to_string(), expiry)
                .map_err(|e| io::Error::other(e.message()))?;
            Ok(json!({"copied":true}))
        }
        #[cfg(windows)]
        Clip(id, field) => {
            let id = uuid(&id)?;
            let revision = session.password_revision(id)?;
            let value = store.access(vault, &session)?.owner_field(&session, id, &revision, field.as_deref())?;
            drop(session);
            let (_, lifetime) = super::clipboard_expiry(value.expires_at)?;
            let lease = chain_vault::clipboard::Lease::terminal(&value.value)?;
            drop(value);
            lease.wait(lifetime);
            Ok(json!({"copied":true}))
        }
        #[cfg(not(any(target_os = "macos", windows)))]
        Clip(..) => unreachable!("unsupported clipboard request rejected before unlock"),
        RemoveAttachment(id, token, name) => {
            let revision = reviewed(&token, &session)?;
            super::records::Change::RemoveAttachment(name).save(&mut store, vault, session, uuid(&id)?, &revision)?;
            Ok(json!({"removed":true}))
        }
        Groups => store.access(vault, &session)?.owner_metadata(&session, None, || {
            let image = session.fingerprint();
            Ok(Value::Array(session.groups().into_iter().map(|group| {
                json!({"id": group.id, "path": group.path, "root": group.id == session.root_id(),
                    "revision":format!("{}@{image}", group.id)})
            }).collect()))
        }),
        CreateGroup(parent, token, name) => {
            reviewed(&token, &session)?;
            let change = kdbx::GroupChange::Create { parent: uuid(&parent)?, id: Uuid::new_v4(), name };
            Ok(json!({"id":store.update_group(vault, session, change)?}))
        }
        RenameGroup(id, token, name) => {
            reviewed(&token, &session)?;
            let change = kdbx::GroupChange::Rename { id: uuid(&id)?, name };
            store.update_group(vault, session, change)?;
            Ok(json!({"renamed":true}))
        }
        RemoveGroup(id, token) => {
            reviewed(&token, &session)?;
            let change = kdbx::GroupChange::RemoveEmpty { id: uuid(&id)? };
            store.update_group(vault, session, change)?;
            Ok(json!({"removed":true}))
        }
        Move(id, token, to) => {
            let expected = reviewed(&token, &session)?;
            let change = kdbx::GroupChange::Assign { entry:uuid(&id)?, expected, to:uuid(&to)? };
            store.update_group(vault, session, change)?;
            Ok(json!({"moved":true}))
        }
        Info => store.access(vault, &session)?.owner_metadata(&session, None, || Ok(info(&session))),
        Analyze => {
            let (mut report, _) = store.access(vault, &session)?.password_health(&session, false)?;
            // Match the UUID spelling returned by list, even for direct JSON joins.
            for id in report.reuse_groups.iter_mut().flatten() {
                id.make_ascii_lowercase();
            }
            let findings = report.findings.into_iter()
                .map(|(id, concerns)| json!({"itemID":id.to_ascii_lowercase(),"concerns":concerns}))
                .collect::<Vec<_>>();
            Ok(json!({"checked":report.checked, "findings":findings,
                "reuseGroups":report.reuse_groups, "breachChecked":false}))
        }
        Status => {
            let access = store.access(vault, &session)?;
            let space = access.history_space(&session)?;
            let versions = access.versions(&session)?;
            Ok(json!({
                "upload": chain_vault::provider::status(&file).description(),
                "localBackups": versions,
                "history": {
                    "accessSlotsRemaining": space.access_remaining,
                    "editSlotsRemaining": space.edits_remaining,
                    "capacityPercent": space.capacity_percent
                }
            }))
        }
        #[cfg(windows)]
        FilteredAudit(query, details) => {
            super::activity::json(store.access(vault, &session)?.query_activity(&session, &query)?, details)
        }
        Audit => {
            let events = store.access(vault, &session)?.recent_activity(&session)?;
            let rows = events.iter().map(|e| serde_json::from_str(&e.encode()))
                .collect::<Result<Vec<Value>, _>>()?;
            Ok(Value::Array(rows))
        }
        ImportFile(source, label) => {
            let record = kdbx::file_record(Path::new(&source), &label)?;
            let id = store.create_file(vault, session, record)?;
            Ok(json!({"id":id.to_string()}))
        }
        ImportKey(source, label) => {
            let record = kdbx::key_record(&source, &label)?;
            let id = store.create_file(vault, session, record)?;
            Ok(json!({"id":id.to_string()}))
        }
        ListKeys => store.access(vault, &session)?.owner_metadata(&session, None, || {
            let rows = session
                .key_backups()?
                .into_iter()
                .map(|(id, label, revision)| json!({"id":id.to_string(), "label":label, "revision":revision}))
                .collect();
            Ok(Value::Array(rows))
        }),
        ExportKey(id, token, output) => {
            let revision = reviewed(&token, &session)?;
            let destination = absolute_destination(Path::new(&output))?;
            store.access(vault, &session)?.export_key(&session, uuid(&id)?, &revision, &destination)?;
            Ok(json!({"exported":true}))
        }
        Favorites(target) => {
            let target = target.as_deref().map(uuid).transpose()?;
            store.access(vault, &session)?.owner_metadata(&session, target, || {
                let mut favorites = Vec::new();
                let image = session.fingerprint();
                for (id, label) in session.entries() {
                    if target.is_some_and(|t| t != id) { continue; }
                    let item = match session.library_record(id) {
                        Ok(Some(item)) => item,
                        Ok(None) => continue,
                        // `list` and `info` still flag unsupported entries. An
                        // explicit `favorite get` must return the actual error.
                        Err(e) if target.is_none() && e.kind() == io::ErrorKind::InvalidData => continue,
                        Err(e) => return Err(e),
                    };
                    if item.summary.category == Category::Deleted { continue; }
                    let favorite = record::is_favorite(&item).map_err(|_| invalid())?;
                    if favorite || target.is_some() {
                        let receipt = json!({"item":{"id":id, "label":label, "category":record::category_name(item.summary.category)},
                            "revision":format!("{}@{image}",item.summary.revision_token()),"favorite":favorite});
                        if target.is_some() { return Ok(receipt); }
                        favorites.push(receipt);
                    }
                }
                if target.is_some() { return Err(invalid()); }
                Ok(Value::Array(favorites))
            })
        }
        ArchiveList => store.access(vault, &session)?.owner_metadata(&session, None, || {
            let image = session.fingerprint();
            Ok(Value::Array(session.archived_entries()?.into_iter().map(|row| json!({
                "id": row.id, "label": row.title, "category": "archived",
                "originalCategory": record::category_name(row.category),
                "revision": format!("{}@{image}", row.revision)
            })).collect()))
        }),
        List { trash, search, tag, group, category, codes } => store.access(vault, &session)?.owner_metadata(&session, None, || {
            let mut rows = Vec::new();
            let image = session.fingerprint();
            let group = group.as_deref().map(uuid).transpose()?;
            if group.is_some_and(|id| !session.groups().iter().any(|g| g.id == id)) {
                return Err(io::Error::other("Choose a listed group"));
            }
            for (id, label) in session.entries() {
                let parent = session.entry_group(id);
                if search.as_ref().is_some_and(|q| !q.trim().is_empty()) && !session.entry_searchable(id) {
                    continue;
                }
                if group.is_some() && group != parent {
                    continue;
                }
                match session.library_record(id) {
                    Ok(Some(item)) if (item.summary.category == Category::Deleted) == trash => {
                        if category.is_some_and(|c| c != item.summary.category) { continue; }
                        if tag.as_ref().is_some_and(|t| !item.tags.contains(t)) { continue; }
                        if codes && kdbx::code_field(&item).is_none() { continue; }
                        if search.as_ref().is_some_and(|q| !record::search::matches(&item, q).unwrap_or(false)) {
                            continue;
                        }
                        rows.push(json!({"id":id.to_string(), "label":label, "category":record::category_name(item.summary.category),
                                          "groupID":parent, "revision":format!("{}@{image}",item.summary.revision_token())}));
                    }
                    Err(_) if !trash && !codes && category.is_none() && tag.is_none()
                        && search.as_ref().is_none_or(|q| label.to_lowercase().contains(&q.to_lowercase())) =>
                        rows.push(json!({"id":id.to_string(),"label":label,"groupID":parent,"unsupported":true})),
                    _ => {}
                }
            }
            Ok(Value::Array(rows))
        }),
        Inspect { id, tags } => {
            let id = uuid(&id)?;
            store.access(vault, &session)?.owner_metadata(&session, Some(id), || summary(&session, id, tags))
        }
        Attachment(id, field) => {
            let id = uuid(&id)?;
            let revision = session.password_revision(id)?;
            store.access(vault, &session)?.read_attachment(&session, id, &revision, &field)
        }
        Get(id, field) => {
            let id = uuid(&id)?;
            let revision = session.password_revision(id)?;
            let value = store.access(vault, &session)?.owner_field(&session, id, &revision, field.as_deref())?;
            if field.is_none() {
                let expiry = value.expires_at.ok_or_else(invalid)?;
                return Ok(json!({"value":value.value.as_str(), "expiresAt":expiry}));
            }
            Ok(json!({"value":value.value.as_str()}))
        }
        Attach(id, token, source) => {
            let id = uuid(&id)?;
            let revision = reviewed(&token, &session)?;
            let source = PathBuf::from(source);
            if !source.is_absolute() {
                return Err(invalid());
            }
            super::records::Change::Attachment(source).save(&mut store, vault, session, id, &revision)?;
            Ok(json!({"attached":true}))
        }
        ExportAttachment(id, token, name, output) => {
            let id = uuid(&id)?;
            let revision = reviewed(&token, &session)?;
            let output = Path::new(&output);
            if !output.is_absolute() {
                return Err(invalid());
            }
            store.access(vault, &session)?.export_attachment(
                &session, id, &revision, &name, &absolute_destination(output)?
            )?;
            Ok(json!({"exported":true}))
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
        EditTags(id, token) => {
            let Extra::Tags(tags) = extra else { return Err(invalid()) };
            let id = uuid(&id)?;
            let revision = reviewed(&token, &session)?;
            let revision = store.update_record(vault, session, id, "record.tags", |db|
                db.edit(id, &revision, Mutation::Tags(&tags)))?;
            saved(&store, vault, &revision)
        }
        EditField(id, token, field) => {
            let revision = reviewed(&token, &session)?;
            let value = field_value.ok_or_else(invalid)?;
            let revision = store.edit_field(vault, session, uuid(&id)?, &revision, &field, &value)?;
            saved(&store, vault, &revision)
        }
        #[cfg(windows)]
        RecoveryCodes => store.access(vault, &session)?.owner_metadata(&session, None, || {
            let image = session.fingerprint();
            let mut rows = Vec::new();
            for (id, label) in session.entries() {
                let Ok(Some(item)) = session.library_record(id) else { continue };
                if item.summary.category == Category::RecoveryCode {
                    let used = item.field("state") == Some("used");
                    rows.push(json!({"id":id, "label":label, "used":used,
                        "revision":format!("{}@{image}", item.summary.revision_token())}));
                }
            }
            Ok(Value::Array(rows))
        }),
        #[cfg(windows)]
        Consume(id, token) => {
            let revision = reviewed(&token, &session)?;
            let value = super::records::consume(&mut store, vault, session, uuid(&id)?, &revision)?;
            Ok(json!({"value":value.as_str()}))
        }
        Purge(id, revision) => {
            let id = uuid(&id)?;
            let revision = reviewed(&revision, &session)?;
            store.update_record(vault, session, id, "trash.purge", |db| db.purge(id, &revision))?;
            Ok(json!({"purged":true}))
        }
        op @ (Delete(..) | Restore(..) | Archive(..) | Unarchive(..) | SetFavorite(..)) => {
            let (id, revision, action, event) = match op {
                Archive(id, rev) => (uuid(&id)?, rev, Action::Archive, "archive.move"),
                Unarchive(id, rev) => (uuid(&id)?, rev, Action::Unarchive, "archive.restore"),
                Delete(id, rev) => (uuid(&id)?, rev, Action::Trash, "trash.move"),
                Restore(id, rev) => (uuid(&id)?, rev, Action::Restore, "trash.restore"),
                SetFavorite(id, rev, value) => (uuid(&id)?, rev, Action::Favorite(value), "favorite.set"),
                _ => unreachable!(),
            };
            let revision = reviewed(&revision, &session)?;
            let revision = store.update_record(vault, session, id, event, |db| db.transition(id, &revision, action))?;
            saved(&store, vault, &revision)
        }
    }
}

fn words(args: &[OsString]) -> io::Result<Vec<String>> {
    args.iter()
        .map(|s| s.to_str().map(str::to_owned))
        .collect::<Option<Vec<_>>>()
        .ok_or_else(invalid)
}
pub fn generate(args: &[OsString]) -> io::Result<()> {
    let value = Zeroizing::new(
        chain_engine::cli::generate_credential(&words(args)?).map_err(|_| {
            io::Error::other("Invalid credential request. See chain help generate.")
        })?,
    );
    output(json!({"value":value.as_str()}))
}
pub fn run(args: &[OsString]) -> io::Result<()> {
    output(execute(
        Request::parse(&words(args)?).map_err(|_| invalid())?,
    )?)
}
fn output(mut result: Value) -> io::Result<()> {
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
