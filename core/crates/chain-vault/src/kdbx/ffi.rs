//! Owner-only ABI. Only the context-free hardware transport is retained.
use super::{edit_error, key, Session};
use crate::invalid;
use chain_engine::policy::{Category, FieldType};
use chain_engine::record::{
    self, edit::Mutation, lifecycle::Action, Interchange, Map, StoragePolicy,
};
use std::{
    ffi::{c_char, c_void, CStr},
    io,
    panic::{catch_unwind, AssertUnwindSafe},
    path::Path,
    ptr,
};
use uuid::Uuid;
mod access;
#[cfg(feature = "external-challenge")]
mod challenge;
mod codes;
mod properties;

// Use the same upstream Argon2 implementation as KeePass. Bitwarden hashes
// the UTF-8 base64 salt and specifies memory in MiB. Bound work before allocation.
#[cfg(target_vendor = "apple")]
#[no_mangle]
unsafe extern "C" fn chain_document_import_argon2id(
    password: *const u8, length: usize, salt: *const c_char, iterations: u32,
    memory_mib: u32, lanes: u32, output: *mut u8,
) -> bool {
    use sha2::{Digest, Sha256};
    call(|| {
        let salt = unsafe { text(salt)? };
        if !(16..=128).contains(&salt.len()) || !(1..=10).contains(&iterations)
            || !(16..=128).contains(&memory_mib) || !(1..=8).contains(&lanes) || output.is_null() {
            return Err(invalid("Unsupported export parameters"));
        }
        let config = argon2::Config {
            variant: argon2::Variant::Argon2id,
            version: argon2::Version::Version13,
            mem_cost: memory_mib * 1024,
            time_cost: iterations,
            lanes,
            hash_length: 32,
            ..Default::default()
        };
        let key = zeroize::Zeroizing::new(argon2::hash_raw(
            unsafe { secret(password, length)? }.as_bytes(), &Sha256::digest(salt), &config,
        ).map_err(|_| invalid("Invalid export"))?);
        unsafe { ptr::copy_nonoverlapping(key.as_ptr(), output, 32) };
        Ok(())
    }).is_some()
}

// All borrowed pointers are supplied by the owner under the header's lifetime contract.
unsafe fn text<'a>(value: *const c_char) -> io::Result<&'a str> {
    if value.is_null() {
        return Err(invalid("Missing string"));
    }
    unsafe { CStr::from_ptr(value) }
        .to_str()
        .map_err(|_| invalid("Invalid UTF-8"))
}

unsafe fn secret<'a>(ptr: *const u8, length: usize) -> io::Result<&'a str> {
    if ptr.is_null() || length == 0 || length > 4096 {
        return Err(invalid("Invalid password length"));
    }
    std::str::from_utf8(unsafe { std::slice::from_raw_parts(ptr, length) })
        .map_err(|_| invalid("Invalid password encoding"))
}

fn call<T>(operation: impl FnOnce() -> io::Result<T>) -> Option<T> {
    catch_unwind(AssertUnwindSafe(operation)).ok()?.ok()
}

fn handle(session: Option<Session>) -> *mut Session {
    session.map_or(ptr::null_mut(), |s| Box::into_raw(Box::new(s)))
}

struct Enrollment {
    root: Uuid,
    unlock: crate::quick_unlock::QuickUnlock,
}

#[no_mangle]
unsafe extern "C" fn chain_document_enroll(
    session: &Session,
    password: *const u8,
    length: usize,
) -> *mut Enrollment {
    call(|| {
        let root = session.root_id();
        let unlock = crate::quick_unlock::QuickUnlock::enroll(
            root,
            unsafe { secret(password, length)? },
            None,
        )?;
        Ok(Box::into_raw(Box::new(Enrollment { root, unlock })))
    })
    .unwrap_or(ptr::null_mut())
}

#[no_mangle]
unsafe extern "C" fn chain_document_quick_open(
    enrollment: &Enrollment,
    path: *const c_char,
    file: *const c_char,
) -> *mut Session {
    handle(call(|| {
        let password = enrollment.unlock.password(enrollment.root)?;
        let file = if file.is_null() {
            None
        } else {
            Some(Path::new(unsafe { text(file)? }))
        };
        let session = Session::open(
            Path::new(unsafe { text(path)? }),
            key(&password, file)?,
            None,
        )?;
        if session.root_id() != enrollment.root {
            return Err(invalid("Vault identity changed"));
        }
        Ok(session)
    }))
}

#[no_mangle]
unsafe extern "C" fn chain_document_forget(enrollment: *mut Enrollment) {
    if !enrollment.is_null() {
        drop(unsafe { Box::from_raw(enrollment) });
    }
}

#[no_mangle]
unsafe extern "C" fn chain_document_open(
    path: *const c_char,
    create: bool,
    password: *const u8,
    length: usize,
    file: *const c_char,
) -> *mut Session {
    unsafe {
        chain_document_open_named(
            path,
            create,
            password,
            length,
            file,
            c"Personal".as_ptr(),
            0,
        )
    }
}

fn with_slot(key: keepass::DatabaseKey, slot: u8) -> io::Result<keepass::DatabaseKey> {
    match slot {
        0 => Ok(key),
        #[cfg(all(target_os = "macos", feature = "mac-yubikey"))]
        1 | 2 => {
            use keepass::ChallengeResponseKey;
            let device = ChallengeResponseKey::get_yubikey(None)
                .map_err(|_| invalid("Connect exactly one configured YubiKey"))?;
            Ok(
                key.with_challenge_response_key(ChallengeResponseKey::YubikeyChallenge(
                    device,
                    slot.to_string(),
                )),
            )
        }
        _ => Err(invalid("Unsupported hardware slot")),
    }
}

#[no_mangle]
unsafe extern "C" fn chain_document_open_named(
    path: *const c_char,
    create: bool,
    password: *const u8,
    length: usize,
    file: *const c_char,
    name: *const c_char,
    slot: u8,
) -> *mut Session {
    handle(call(|| {
        let path = Path::new(unsafe { text(path)? });
        let file = if file.is_null() {
            None
        } else {
            Some(Path::new(unsafe { text(file)? }))
        };
        let key = with_slot(key(unsafe { secret(password, length)? }, file)?, slot)?;
        if create {
            Session::create(path, unsafe { text(name)? }, key)
        } else {
            Session::open(path, key, None)
        }
    }))
}

#[no_mangle]
extern "C" fn chain_document_backup_eligible(session: &Session) -> bool {
    call(|| {
        for entry in session.database.iter_all_entries() {
            if super::records::is_managed(&entry) {
                super::records::read(&entry)?;
            }
            if let Some(history) = &entry.history {
                for index in 0..history.get_entries().len() {
                    let old = entry
                        .historical(index)
                        .ok_or_else(|| invalid("Unreadable entry history"))?;
                    if super::records::is_managed(&old) {
                        super::records::read(&old)?;
                    }
                }
            }
        }
        Ok(())
    })
    .is_some()
}

#[no_mangle]
unsafe extern "C" fn chain_document_list(
    session: &Session,
    context: *mut c_void,
    receive: extern "C" fn(*mut c_void, *const u8, usize),
) -> bool {
    call(|| {
        let mut rows: Vec<_> = session
            .entries()
            .into_iter()
            .filter_map(|(id, title)| {
                let item = match session.library_record(id) {
                    Ok(None) => return None,
                    Ok(item) => item,
                    Err(_) => None,
                };
                let category = item.as_ref().map(|r| r.summary.category);
                let trash = item.as_ref().and_then(|r| record::trash_marker(r).ok());
                let group = session.entry_group(id).filter(|id| *id != session.root_id());
                let revision = item.as_ref().filter(|r| {
                    r.summary.category == Category::Deleted || record::require_user_record(r).is_ok()
                }).map(|r| r.summary.revision_token());
                let extras = item.as_ref().filter(|r| revision.is_some() && allows_extras(r))
                    .and_then(|_| session.database.entry(keepass::db::EntryId::from_uuid(id)))
                    .and_then(|entry| super::records::extra_names(&entry).ok())
                    .filter(|names| !names.is_empty());
                let attachments = item.as_ref().filter(|r| revision.is_some()
                    && wallet_category(r.summary.category) && r.storage_policy() != StoragePolicy::LocalOnly)
                    .and_then(|r| {
                        let primary = record::presentation::native_file(r);
                        // File previews and multipart key exports have a separate,
                        // reviewed path. Only list additional binaries here.
                        let bound: Vec<_> = r.fields.0.iter()
                            .filter(|(key, _)| r.summary.category != Category::Login && r.field_type(key) == FieldType::Attachment)
                            .filter_map(|(_, value)| record::validate::attachment(value).ok().map(|a| a.0))
                            .collect();
                        Some(session.attachments(id).ok()?.into_iter()
                            .filter(|(name, _)| primary != Some(name.as_str()) && !bound.contains(name))
                            .map(|(name, _)| name).collect::<Vec<_>>())
                    });
                // Only public matching hints. The full record stays unavailable until consumption.
                let recovery = item.as_ref().filter(|r| revision.is_some()
                    && r.summary.category == Category::RecoveryCode && r.storage_policy() != StoragePolicy::LocalOnly);
                let hint = |name: &str| recovery.filter(|r| r.field_type(name) == FieldType::Plaintext)
                    .and_then(|r| r.field(name));
                Some(serde_json::json!({
                    "id": id, "title": title, "groupID": group,
                    "excludedFromSearch": !session.entry_searchable(id),
                    "nativeCodePeriod": if item.is_none() { codes::native_period(session, id) } else { None },
                    "extraNames": extras,
                    "loginAttachments": attachments,
                    // Older clients use this value to enable password editing.
                    "revision": revision.as_ref().filter(|_| category == Some(Category::Login)),
                    "recordRevision": revision, "category": category.map(record::category_name),
                    "originalCategory": trash.as_ref().map(|t| record::category_name(t.category)),
                    "deletedSeconds": trash.as_ref().map(|t| t.deleted_at),
                    "expirySeconds": trash.as_ref().map(|t| t.expires_at),
                    "recoveryUsed": recovery.map(|r| r.field("state") == Some("used")),
                    "recoveryFile": recovery.map(|r| r.field("sourceFile").is_some()),
                    "recoveryService": hint("service"),
                    "recoveryAccount": hint("account"),
                    "tags": item.as_ref().filter(|r| revision.is_some()
                        && r.summary.category != Category::Deleted
                        && r.storage_policy() != StoragePolicy::LocalOnly).map(|r| &r.tags),
                    "linkedLoginID": item.as_ref().and_then(|r| r.summary.linked_login_id.as_ref()),
                    "favorite": item.as_ref().and_then(|r| record::is_favorite(r).ok()).unwrap_or(false)
                }))
            })
            .collect();
        rows.extend(session.archived_entries()?.into_iter().map(|row| serde_json::json!({
            "id": row.id, "title": row.title, "category": "archived", "favorite": false,
            "tags": row.tags, "groupID": row.destination,
            "recordRevision": row.revision, "originalCategory": record::category_name(row.category)
        })));
        let bytes = serde_json::to_vec(&rows)?;
        receive(context, bytes.as_ptr(), bytes.len());
        Ok(())
    })
    .is_some()
}

#[no_mangle]
unsafe extern "C" fn chain_document_wallet_read(
    session: &Session,
    id: *const c_char,
    revision: *const c_char,
    context: *mut c_void,
    receive: extern "C" fn(*mut c_void, *const u8, usize),
) -> bool {
    call(|| {
        let item = session.record(unsafe { identifier(id)? })?;
        record::require_user_record(&item).map_err(edit_error)?;
        let readable = wallet_category(item.summary.category)
            || (item.summary.category == Category::RecoveryCode
                && item.field("state") == Some("used"));
        if !readable
            || item.summary.revision_token() != unsafe { text(revision)? }
            || item.storage_policy() == StoragePolicy::LocalOnly
        {
            return Err(invalid("Unavailable wallet record"));
        }
        let encoded = zeroize::Zeroizing::new(item.encode());
        receive(context, encoded.as_ptr(), encoded.len());
        Ok(())
    })
    .is_some()
}

fn allows_extras(item: &record::Item) -> bool {
    wallet_category(item.summary.category)
        && !matches!(item.summary.category, Category::Totp | Category::Passkey)
        && item.storage_policy() != StoragePolicy::LocalOnly
        && !matches!(record::presentation::note_kind(item),
            record::presentation::NoteKind::KeyFile | record::presentation::NoteKind::SigningLink)
}

#[no_mangle]
unsafe extern "C" fn chain_document_extra_value(
    session: &Session,
    id: *const c_char,
    revision: *const c_char,
    name: *const c_char,
    context: *mut c_void,
    receive: extern "C" fn(*mut c_void, *const u8, usize),
) -> bool {
    call(|| {
        let id = unsafe { identifier(id)? };
        let name = unsafe { text(name)? };
        let item = session.record(id)?;
        record::require_user_record(&item).map_err(edit_error)?;
        if !allows_extras(&item) || item.summary.revision_token() != unsafe { text(revision)? } {
            return Err(invalid("Unavailable entry"));
        }
        let entry = session.database.entry(keepass::db::EntryId::from_uuid(id))
            .ok_or_else(|| invalid("Missing entry"))?;
        if !super::records::extra_names(&entry)?.iter().any(|s| s == name) {
            return Err(invalid("Choose an additional KeePass attribute"));
        }
        let value = entry.get(name).ok_or_else(|| invalid("Missing attribute"))?;
        receive(context, value.as_ptr(), value.len());
        Ok(())
    }).is_some()
}

#[no_mangle]
unsafe extern "C" fn chain_document_login_attachment(
    session: &Session,
    id: *const c_char,
    revision: *const c_char,
    name: *const c_char,
    context: *mut c_void,
    receive: extern "C" fn(*mut c_void, *const u8, usize),
) -> bool {
    call(|| {
        let id = unsafe { identifier(id)? };
        let item = session.record(id)?;
        if !wallet_category(item.summary.category)
            || item.storage_policy() == StoragePolicy::LocalOnly
        {
            return Err(invalid("Choose an active entry"));
        }
        let name = unsafe { text(name)? };
        if session
            .attachments(id)?
            .iter()
            .filter(|(n, _)| n == name)
            .count()
            != 1
        {
            return Err(invalid("Choose a distinct attachment"));
        }
        let bytes = session.attachment_bytes(id, unsafe { text(revision)? }, name)?;
        receive(context, bytes.as_ptr(), bytes.len());
        Ok(())
    })
    .is_some()
}

fn wallet_category(category: Category) -> bool {
    matches!(
        category,
        Category::Login
            | Category::Secret
            | Category::ApiKey
            | Category::SecureNote
            | Category::Totp
            | Category::Passkey
            | Category::Card
            | Category::WalletRecovery
            | Category::BankAccount
            | Category::LoyaltyCard
            | Category::DriversLicense
            | Category::Passport
            | Category::IdentityDocument
            | Category::SoftwareLicense
            | Category::Wifi
            | Category::ServerConnection
            | Category::DatabaseConnection
    )
}

#[no_mangle]
extern "C" fn chain_document_identity(
    session: &Session,
    context: *mut c_void,
    receive: extern "C" fn(*mut c_void, *const u8, usize),
) -> bool {
    call(|| {
        let id = session.root_id().to_string();
        receive(context, id.as_ptr(), id.len());
        Ok(())
    })
    .is_some()
}

unsafe fn identifier(value: *const c_char) -> io::Result<Uuid> {
    Uuid::parse_str(unsafe { text(value)? }).map_err(|_| invalid("Invalid identifier"))
}

#[no_mangle]
unsafe extern "C" fn chain_document_change_attachment(
    session: &mut Session, id: *const c_char, revision: *const c_char, name: *const c_char,
    data: *const u8, length: usize, remove: bool,
) -> bool {
    call(|| {
        let id = unsafe { identifier(id)? };
        if !wallet_category(session.record(id)?.summary.category) || length as u64 > super::MAX_ATTACHMENT {
            return Err(invalid("Invalid attachment"));
        }
        let bytes = if remove && length == 0 && data.is_null() {
            None
        } else if !remove && length == 0 {
            Some(Vec::new())
        } else if !remove && !data.is_null() {
            Some(unsafe { std::slice::from_raw_parts(data, length) }.to_vec())
        } else { return Err(invalid("Missing attachment")); };
        session.edit_attachment(id, unsafe { text(revision)? }, unsafe { text(name)? }, bytes)
    }).is_some()
}

#[no_mangle]
unsafe extern "C" fn chain_document_write_file(
    session: &mut Session, id: *const c_char, revision: *const c_char,
    bytes: *const u8, length: usize, binary: *const u8, size: usize,
) -> bool {
    call(|| {
        if bytes.is_null() || length == 0 || length > 1_048_576 || size as u64 > super::MAX_ATTACHMENT
            || (size != 0 && binary.is_null()) {
            return Err(invalid("Invalid file record"));
        }
        let draft = Interchange::decode(unsafe { std::slice::from_raw_parts(bytes, length) }).map_err(edit_error)?;
        if draft.category != Category::SecureNote || draft.storage_policy == StoragePolicy::LocalOnly {
            return Err(invalid("Unavailable file record"));
        }
        let expected = if revision.is_null() { None } else { Some(unsafe { text(revision)? }) };
        let file = if size == 0 { &[][..] } else { unsafe { std::slice::from_raw_parts(binary, size) } };
        session.write_wallet_file(unsafe { identifier(id)? }, expected, &draft, Some(file))
    }).is_some()
}

#[no_mangle]
unsafe extern "C" fn chain_document_wallet_write(
    session: &mut Session,
    id: *const c_char,
    revision: *const c_char,
    bytes: *const u8,
    length: usize,
) -> bool {
    call(|| {
        if bytes.is_null() || length == 0 || length > 1_048_576 {
            return Err(invalid("Invalid wallet record"));
        }
        let draft = Interchange::decode(unsafe { std::slice::from_raw_parts(bytes, length) })
            .map_err(edit_error)?;
        if !wallet_category(draft.category) || draft.storage_policy == StoragePolicy::LocalOnly {
            return Err(invalid("Unavailable wallet record"));
        }
        let id = unsafe { identifier(id)? };
        if revision.is_null() {
            session.insert_record(id, &draft)?;
        } else {
            let original = session.record(id)?;
            record::require_user_record(&original).map_err(edit_error)?;
            if original.storage_policy() == StoragePolicy::LocalOnly
                || original.summary.category != draft.category
            {
                return Err(invalid("Unavailable wallet replacement"));
            }
            session.edit(id, unsafe { text(revision)? }, Mutation::Replace(&draft))?;
        }
        Ok(())
    })
    .is_some()
}

#[test]
fn full_owner_records_exclude_recovery_codes_and_system_categories() {
    for category in [
        Category::RecoveryCode,
        Category::Deleted,
        Category::EnvironmentKey,
        Category::VaultPassword,
    ] {
        assert!(!wallet_category(category));
    }
    for category in [
        Category::Card,
        Category::SoftwareLicense,
        Category::Wifi,
        Category::DatabaseConnection,
        Category::ServerConnection,
    ] {
        assert!(wallet_category(category));
    }
}

#[no_mangle]
extern "C" fn chain_document_groups(
    session: &Session,
    context: *mut c_void,
    receive: extern "C" fn(*mut c_void, *const u8, usize),
) -> bool {
    call(|| {
        let layout: std::collections::HashMap<_, _> = session
            .group_layout()?
            .into_iter()
            .enumerate()
            .map(|(order, style)| (style.id, (order, style)))
            .collect();
        let mut groups: Vec<_> = session
            .groups()
            .into_iter()
            .filter(|g| g.id != session.root_id())
            .filter_map(|g| {
                session
                    .database
                    .group(keepass::db::GroupId::from_uuid(g.id))
                    .map(|group| {
                        let style = layout.get(&g.id);
                        let order = style.map_or(usize::MAX, |(index, _)| *index);
                        (
                            order,
                            serde_json::json!({"id":g.id, "name":group.name,
                            "parentID":group.parent().map(|p| p.id().uuid()).filter(|id| *id != session.root_id()),
                            "symbol":style.map_or("folder.fill", |(_, s)| s.symbol.as_str()),
                            "color":style.map_or("graphite", |(_, s)| s.color.as_str())}),
                        )
                    })
            })
            .collect();
        groups.sort_by_key(|(order, _)| *order);
        let bytes =
            serde_json::to_vec(&groups.into_iter().map(|(_, row)| row).collect::<Vec<_>>())?;
        receive(context, bytes.as_ptr(), bytes.len());
        Ok(())
    })
    .is_some()
}

#[no_mangle]
unsafe extern "C" fn chain_document_set_group_layout(
    session: &mut Session,
    bytes: *const u8,
    length: usize,
) -> bool {
    call(|| {
        if bytes.is_null() || length == 0 || length > 1_048_576 {
            return Err(invalid("Invalid group layout"));
        }
        let styles: Vec<super::groups::GroupStyle> =
            serde_json::from_slice(unsafe { std::slice::from_raw_parts(bytes, length) })?;
        session.set_group_layout(&styles)
    })
    .is_some()
}

#[no_mangle]
unsafe extern "C" fn chain_document_create_subgroup(
    session: &mut Session,
    parent: *const c_char,
    id: *const c_char,
    name: *const c_char,
) -> bool {
    call(|| session.change_group(super::GroupChange::Create {
        parent: unsafe { identifier(parent)? },
        id: unsafe { identifier(id)? },
        name: unsafe { text(name)? }.into(),
    })).is_some()
}

#[no_mangle]
unsafe extern "C" fn chain_document_group_change(
    session: &mut Session,
    action: *const c_char,
    id: *const c_char,
    name: *const c_char,
) -> bool {
    call(|| {
        let id = unsafe { identifier(id)? };
        if id == session.root_id() {
            return Err(invalid("Choose a non-root group"));
        }
        session.change_group(match unsafe { text(action)? } {
            "create" => super::GroupChange::Create {
                parent: session.root_id(),
                id,
                name: unsafe { text(name)? }.into(),
            },
            "rename" => super::GroupChange::Rename {
                id,
                name: unsafe { text(name)? }.into(),
            },
            "remove" => super::GroupChange::RemoveEmpty { id },
            _ => return Err(invalid("Invalid group action")),
        })
    })
    .is_some()
}

#[no_mangle]
unsafe extern "C" fn chain_document_assign_group(
    session: &mut Session,
    id: *const c_char,
    revision: *const c_char,
    destination: *const c_char,
) -> bool {
    call(|| {
        session.change_group(super::GroupChange::Assign {
            entry: unsafe { identifier(id)? },
            expected: unsafe { text(revision)? }.into(),
            to: if destination.is_null() {
                session.root_id()
            } else {
                unsafe { identifier(destination)? }
            },
        })
    })
    .is_some()
}

#[no_mangle]
unsafe extern "C" fn chain_document_add(
    session: &mut Session,
    title: *const c_char,
    user: *const c_char,
    password: *const u8,
    length: usize,
) -> bool {
    call(|| {
        session.add_login(unsafe { text(title)? }, unsafe { text(user)? }, unsafe {
            secret(password, length)?
        })
    })
    .is_some()
}

#[no_mangle]
unsafe extern "C" fn chain_document_edit(
    session: &mut Session,
    id: *const c_char,
    revision: *const c_char,
    password: *const u8,
    length: usize,
) -> bool {
    call(|| {
        let id =
            Uuid::parse_str(unsafe { text(id)? }).map_err(|_| invalid("Invalid identifier"))?;
        session.set_password(id, unsafe { text(revision)? }, unsafe {
            secret(password, length)?
        })
    })
    .is_some()
}

#[no_mangle]
unsafe extern "C" fn chain_document_rename(
    session: &mut Session,
    id: *const c_char,
    revision: *const c_char,
    title: *const c_char,
) -> bool {
    call(|| {
        let id =
            Uuid::parse_str(unsafe { text(id)? }).map_err(|_| invalid("Invalid identifier"))?;
        session.edit(
            id,
            unsafe { text(revision)? },
            Mutation::Fields {
                values: Map::default(),
                label: Some(unsafe { text(title)? }),
            },
        )
    })
    .is_some()
}

#[no_mangle]
unsafe extern "C" fn chain_document_link_otp(
    session: &mut Session,
    id: *const c_char,
    revision: *const c_char,
    login: *const c_char,
) -> bool {
    call(|| {
        let login = if login.is_null() {
            None
        } else {
            Some(unsafe { identifier(login)? }.to_string())
        };
        session.transition(
            unsafe { identifier(id)? },
            unsafe { text(revision)? },
            Action::LinkOtp(login),
        )
    })
    .is_some()
}

#[no_mangle]
unsafe extern "C" fn chain_document_transition(
    session: &mut Session,
    id: *const c_char,
    revision: *const c_char,
    action: *const c_char,
) -> bool {
    call(|| {
        let id =
            Uuid::parse_str(unsafe { text(id)? }).map_err(|_| invalid("Invalid identifier"))?;
        let action = match unsafe { text(action)? } {
            "trash.expire" => {
                let marker = record::trash_marker(&session.record(id)?).map_err(edit_error)?;
                let now = keepass::db::Times::now().and_utc().timestamp() as f64;
                if marker.expires_at == record::TRASH_NEVER || now < marker.expires_at {
                    return Err(invalid("Record still recoverable"));
                }
                session.purge(id, unsafe { text(revision)? })?;
                return Ok(String::new());
            }
            "trash.purge" => {
                session.purge(id, unsafe { text(revision)? })?;
                return Ok(String::new());
            }
            "favorite.add" => Action::Favorite(true),
            "favorite.remove" => Action::Favorite(false),
            "archive.move" => Action::Archive,
            "archive.restore" => Action::Unarchive,
            "trash.move" => Action::Trash,
            "trash.move60" => Action::TrashFor(60),
            "trash.move90" => Action::TrashFor(90),
            "trash.move365" => Action::TrashFor(365),
            "trash.moveNever" => Action::TrashFor(0),
            raw if raw.starts_with("tags.replace:") => {
                let tags: Vec<String> = serde_json::from_str(&raw["tags.replace:".len()..])?;
                return session.edit(id, unsafe { text(revision)? }, Mutation::Tags(&tags));
            }
            "trash.restore" => Action::Restore,
            "recovery.consume" => Action::ConsumeRecoveryCode,
            _ => return Err(invalid("Unsupported record operation")),
        };
        session.transition(id, unsafe { text(revision)? }, action)
    })
    .is_some()
}

#[no_mangle]
unsafe extern "C" fn chain_document_fields(
    category: *const c_char,
    context: *mut c_void,
    receive: extern "C" fn(*mut c_void, *const u8, usize),
) -> bool {
    call(|| {
        let category = record::parse_category(unsafe { text(category)? }).map_err(edit_error)?;
        let fields: Vec<_> = record::edit::template(category).into_iter().map(|(name, required, initial)| {
            serde_json::json!({ "name": name, "required": required, "initial": initial })
        }).collect();
        let bytes = serde_json::to_vec(&fields)?;
        receive(context, bytes.as_ptr(), bytes.len());
        Ok(())
    }).is_some()
}

#[no_mangle]
unsafe extern "C" fn chain_document_write_fields(
    session: &mut Session,
    id: *const c_char,
    revision: *const c_char,
    category: *const c_char,
    title: *const c_char,
    fields: *const u8,
    length: usize,
) -> bool {
    call(|| {
        if fields.is_null()
            || length == 0
            || length > 1_048_576
            || id.is_null() != revision.is_null()
        {
            return Err(invalid("Invalid record form"));
        }
        let category = record::parse_category(unsafe { text(category)? }).map_err(edit_error)?;
        let template = record::edit::template(category);
        if template.is_empty() {
            return Err(invalid("Unsupported record form"));
        }
        let input = record::json::parse(unsafe { std::slice::from_raw_parts(fields, length) })
            .map_err(edit_error)?;
        let mut values = Map::default();
        let mut types = Map::default();
        let mut metadata = Map::default();
        let mut tags = vec![];
        let edit = if id.is_null() {
            None
        } else {
            let id =
                Uuid::parse_str(unsafe { text(id)? }).map_err(|_| invalid("Invalid identifier"))?;
            let expected = unsafe { text(revision)? };
            let item = session.record(id)?;
            if item.summary.category != category
                || item.summary.revision_token() != expected
                || item.storage_policy() == StoragePolicy::LocalOnly
            {
                return Err(invalid("Review the current record again"));
            }
            record::require_user_record(&item).map_err(edit_error)?;
            values = item.fields;
            types = item.field_types;
            metadata = item.metadata;
            tags = item.tags;
            Some((id, expected))
        };
        for (name, value) in input.object().map_err(edit_error)? {
            if !template.iter().any(|(key, _, _)| key == name) {
                return Err(invalid("Unknown form field"));
            }
            values.insert(name, value.str().map_err(edit_error)?.to_owned());
        }
        let draft = Interchange::new(
            unsafe { text(title)? },
            category,
            values,
            tags,
            types,
            metadata,
            StoragePolicy::ICloud,
        )
        .map_err(edit_error)?;
        if let Some((id, expected)) = edit {
            session.edit(id, expected, Mutation::Replace(&draft))?;
        } else {
            session.add_record(&draft)?;
        }
        Ok(())
    })
    .is_some()
}

#[no_mangle]
extern "C" fn chain_document_prepare_library(session: &mut Session, changed: &mut bool) -> bool {
    *changed = false;
    call(|| {
        *changed = session.prepare_library()?;
        Ok(())
    }).is_some()
}

#[no_mangle]
extern "C" fn chain_document_save(session: &mut Session) -> bool {
    // This handle edits a private working copy. The native document owner
    // preserves the actual source before installing the proposal.
    call(|| session.save_with_backup(None, |_| Ok(()))).is_some()
}

#[no_mangle]
unsafe extern "C" fn chain_document_merge(
    session: &Session,
    base: *const c_char,
    other: *const c_char,
    dest: *const c_char,
) -> *mut Session {
    handle(call(|| {
        let open = |path: &Path| Session::open(path, session.key.clone(), None);
        let base = open(Path::new(unsafe { text(base)? }))?;
        let other = open(Path::new(unsafe { text(other)? }))?;
        let dest = Path::new(unsafe { text(dest)? });
        session.merge_copy(&base, &other, dest)?;
        open(dest)
    }))
}

#[no_mangle]
unsafe extern "C" fn chain_document_close(session: *mut Session) {
    if !session.is_null() {
        drop(unsafe { Box::from_raw(session) });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn additional_strings_stay_out_of_records_and_require_an_active_review() {
        use std::ffi::CString;
        extern "C" fn collect(out: *mut c_void, bytes: *const u8, len: usize) {
            unsafe { (*out.cast::<Vec<u8>>()).extend_from_slice(std::slice::from_raw_parts(bytes, len)) }
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("extras.kdbx");
        let password = Uuid::new_v4().to_string();
        let factors = || key(&password, None).unwrap();
        let mut original = Session::create(&path, "Synthetic", factors()).unwrap();
        let id = original.add_login("Fixture", "tester", &password).unwrap();
        original.save_in(dir.path(), None).unwrap();
        let mut db = original.database;
        {
            let mut entry = db.entry_mut(keepass::db::EntryId::from_uuid(id)).unwrap();
            entry.set_protected("Reference", "synthetic reference");
            entry.set_protected("TimeOtp-Secret-Base32", "fixture seed");
            entry.set_protected("KPEX_PASSKEY_PRIVATE_KEY", "fixture key");
            entry.set_unprotected("password", "collision");
        }
        db.save(&mut std::fs::File::create(&path).unwrap(), factors()).unwrap();
        let mut session = Session::open(&path, factors(), None).unwrap();
        let item = session.record(id).unwrap();
        assert!(item.field("Reference").is_none());
        assert!(session.export_password(id).unwrap_err().to_string().contains("collides"));
        let mut rows = Vec::<u8>::new();
        assert!(unsafe { chain_document_list(&session, ptr::from_mut(&mut rows).cast(), collect) });
        let list: serde_json::Value = serde_json::from_slice(&rows).unwrap();
        assert_eq!(list[0]["extraNames"], serde_json::json!(["Reference"]));
        assert!(!list.to_string().contains("synthetic reference"));
        let uuid = CString::new(id.to_string()).unwrap();
        let read = |db: &Session, revision: &str, name: &str| {
            let revision = CString::new(revision).unwrap();
            let name = CString::new(name).unwrap();
            let mut out = Vec::<u8>::new();
            let ok = unsafe {
                chain_document_extra_value(db, uuid.as_ptr(), revision.as_ptr(), name.as_ptr(),
                                           ptr::from_mut(&mut out).cast(), collect)
            };
            assert_eq!(ok, !out.is_empty());
            out
        };
        let token = item.summary.revision_token();
        assert_eq!(read(&session, &token, "Reference"), b"synthetic reference");
        for reserved in ["Password", "password", "otp", "TimeOtp-Secret-Base32",
                         "KPEX_PASSKEY_PRIVATE_KEY", "chain.v1.keepass.record"] {
            assert!(read(&session, &token, reserved).is_empty());
        }
        assert!(read(&session, "stale", "Reference").is_empty());
        let archived = session.transition(id, &token, Action::Archive).unwrap();
        assert!(read(&session, &archived, "Reference").is_empty());
    }

    #[test]
    fn named_creation_persists_the_name_and_rejects_unknown_slots() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("working-copy.kdbx");
        let path = std::ffi::CString::new(file.to_str().unwrap()).unwrap();
        let password = uuid::Uuid::new_v4().to_string();
        let create = |slot| unsafe {
            chain_document_open_named(
                path.as_ptr(),
                true,
                password.as_ptr(),
                password.len(),
                ptr::null(),
                c"Test Vault".as_ptr(),
                slot,
            )
        };
        assert!(create(3).is_null());
        assert!(!file.exists());
        #[cfg(not(all(target_os = "macos", feature = "mac-yubikey")))]
        for slot in [1, 2] {
            assert!(create(slot).is_null());
            assert!(!file.exists());
        }
        let handle = create(0);
        assert!(!handle.is_null());
        unsafe { chain_document_close(handle) };
        let reopened = Session::open(&file, key(&password, None).unwrap(), None).unwrap();
        assert_eq!(
            reopened.database.meta.database_name.as_deref(),
            Some("Test Vault")
        );
    }
}
