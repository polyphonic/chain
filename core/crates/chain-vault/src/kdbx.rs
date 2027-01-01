//! Writable KeePass databases with native document preservation for externally saved images.
mod document;
mod archive;
mod ffi;
#[cfg(windows)]
pub use ffi::CodeReader;
#[cfg(all(windows, feature = "external-challenge"))]
pub use ffi::HardwareSlot;
mod groups;
mod import;
#[cfg(windows)]
mod key_input;
#[cfg(windows)]
pub use key_input::{KeyFormat, KeyRevision, KeySearch, KeySelection};
mod maintenance;
pub use groups::{GroupChange, GroupInfo, GroupSettings, GroupStyle};
pub use archive::ArchivedEntry;
pub use import::ImportPlan;
mod records;
mod versions;
use crate::{files, invalid};
use chain_engine::{
    policy::Category,
    record::{self, edit::Mutation, lifecycle::Action, Interchange, Item, Map, StoragePolicy},
};
pub use keepass::DatabaseKey;
use keepass::{
    config::{CompressionConfig, KdfConfig},
    db::{CustomDataItem, CustomDataValue, Entry, EntryId, Times},
    Database,
};
use std::{
    io,
    path::{Path, PathBuf},
};
use uuid::Uuid;
pub use versions::{versions, Comparison, RecoverySource};

const REVISION_KEY: &str = "chain.v1.revision";
pub(crate) const MAX_FILE: u64 = 128 * 1024 * 1024;
pub(crate) const MAX_ATTACHMENT: u64 = 16 * 1024 * 1024;
// Deliberately no Debug implementation: neither keys nor decrypted records log.
pub struct Session {
    path: PathBuf,
    original: Vec<u8>,
    pub(crate) invalidate_grants: std::collections::HashSet<Uuid>,
    database: Database,
    portable: document::Portable,
    catalog_receipt: Option<String>,
    key: DatabaseKey,
}

/// List and copy must agree. A custom field named `otp` alone isn't a code.
pub fn code_field(item: &Item) -> Option<&'static str> {
    let name = match item.summary.category {
        Category::Totp => "value",
        Category::Login => "otp",
        _ => return None,
    };
    (item.field(name).is_some() && item.field_type(name) == chain_engine::policy::FieldType::Mfa)
        .then_some(name)
}

/// Read a user-selected inline attachment under the same bound as the shared record type.
pub fn read_attachment(path: &Path) -> io::Result<String> {
    encode_attachment(path, files::read(path, record::validate::INLINE_BYTES as u64)?)
}

fn encode_attachment(path: &Path, bytes: Vec<u8>) -> io::Result<String> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let bytes = zeroize::Zeroizing::new(bytes);
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| invalid("Choose a file with a Unicode name"))?;
    let value = serde_json::to_string(
        &serde_json::json!({"name":name,"data":STANDARD.encode(bytes.as_slice())}),
    )?;
    record::validate::attachment(&value).map_err(edit_error)?;
    Ok(value)
}

pub struct FileImport {
    pub draft: Interchange,
    binary: Option<zeroize::Zeroizing<Vec<u8>>>,
}

impl FileImport {
    pub fn insert(self, session: &mut Session, id: Uuid) -> io::Result<Uuid> {
        session.insert_with_file(id, &self.draft, self.binary.as_deref().map(Vec::as_slice))
    }
}

pub fn key_record(source: &str, label: &str) -> io::Result<FileImport> {
    file_import(Path::new(source), label, true)
}

/// Only for an explicit owner request to include the adjacent .pub file.
/// Never follow a source path from a stored record.
#[cfg(windows)]
pub fn ssh_pair_record(path: &Path, label: &str) -> io::Result<FileImport> {
    KeySelection::inspect(path)?.draft(label, KeyFormat::OpenSshPair).map(|(file, _)| file)
}

#[cfg(windows)]
fn add_companion(mut file: FileImport, public_path: &Path, public: Vec<u8>) -> io::Result<FileImport> {
    use record::Value;
    file.draft.fields.insert("chainPublicKey", encode_attachment(public_path, public)?);
    file.draft.field_types.insert("chainPublicKey", chain_engine::policy::FieldType::Attachment);
    if file.binary.is_none() {
        let mut app = file.draft.metadata.get("chain").and_then(Value::as_object)
            .ok_or_else(|| invalid("Missing key metadata"))?.clone();
        app.insert("keyFilesV1", Value::Array(vec![
            Value::String("attachment".into()), Value::String("chainPublicKey".into()),
        ]));
        file.draft.metadata.insert("chain", Value::Object(app));
    }
    file.draft = file.draft.normalized().map_err(edit_error)?;
    Ok(file)
}

pub fn file_record(path: &Path, label: &str) -> io::Result<FileImport> {
    file_import(path, label, false)
}

fn file_import(path: &Path, label: &str, key: bool) -> io::Result<FileImport> {
    let bytes = zeroize::Zeroizing::new(if key {
        files::read_private(path, MAX_ATTACHMENT)?
    } else {
        files::read(path, MAX_ATTACHMENT)?
    });
    file_draft(path, label, bytes, key)
}

/// Create a UTF-8 file in the vault without staging plaintext on disk.
pub fn text_file_record(name: &str, label: &str, text: &str) -> io::Result<FileImport> {
    if !portable_name(name) || name.contains(':') || text.is_empty() || text.len() as u64 > MAX_ATTACHMENT {
        return Err(invalid("Choose a filename and enter up to 16 MiB of text"));
    }
    file_draft(Path::new(name), label, zeroize::Zeroizing::new(text.as_bytes().to_vec()), false)
}

#[test]
fn text_drafts_use_an_attachment_without_a_source_path() {
    let draft = text_file_record(".env.test", "Testing", "EXAMPLE=1").unwrap().draft;
    let (name, bytes) = record::validate::attachment(draft.fields.get("attachment").unwrap()).unwrap();
    assert_eq!(name, ".env.test");
    assert_eq!(bytes, b"EXAMPLE=1");
    for name in ["../.env", r"..\.env", "C:.env", ""] {
        assert!(text_file_record(name, "Testing", "EXAMPLE=1").is_err());
    }
}

fn file_draft(path: &Path, label: &str, mut bytes: zeroize::Zeroizing<Vec<u8>>, key: bool) -> io::Result<FileImport> {
    use record::Value;
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| portable_name(s))
        .ok_or_else(|| invalid("Missing filename"))?;
    let mut app = Map(vec![
        ("kind".into(), Value::String("file".into())),
        ("fileType".into(), Value::String("public.data".into())),
    ]);
    if key {
        let source = path.to_str().ok_or_else(|| invalid("Choose a Unicode path"))?;
        app.insert("keySourceV1", record::key_backup::source(label, source, name, &bytes)
            .map_err(|_| invalid("Choose an OpenPGP key export or an OpenSSH private key"))?);
    }
    let mut fields = Map(vec![("value".into(), name.into())]);
    let mut types = Map::default();
    // Both paths write a KeePass Binary. Keep old descriptors where possible.
    let binary = if bytes.len() <= record::validate::INLINE_BYTES && name.len() <= 128 {
        fields.insert("attachment", encode_attachment(path, std::mem::take(&mut *bytes))?);
        types.insert("attachment", chain_engine::policy::FieldType::Attachment);
        None
    } else {
        app.insert("nativeFileV1", Value::String(name.into()));
        Some(bytes)
    };
    let draft = Interchange::new(label, Category::SecureNote, fields, vec![], types,
        Map(vec![("chain".into(), Value::Object(app))]), StoragePolicy::ICloud).map_err(edit_error)?;
    Ok(FileImport { draft, binary })
}

fn portable_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 255 && !record::text::has_control(s)
        && !s.contains(['/', '\\']) && !matches!(s, "." | "..")
}

pub fn key(password: &str, key_file: Option<&Path>) -> io::Result<DatabaseKey> {
    if password.is_empty() {
        return Err(invalid("Enter a nonempty master password"));
    }
    unlock_key(password, key_file)
}

/// Existing KeePass files can use only a key file. An absent password is
/// distinct from a password factor containing the empty string.
pub fn unlock_key(password: &str, key_file: Option<&Path>) -> io::Result<DatabaseKey> {
    if (password.is_empty() && key_file.is_none()) || password.len() > 4096 {
        return Err(invalid(
            "Enter a master password of up to 4096 bytes or select a key file",
        ));
    }
    let mut key = DatabaseKey::new();
    if !password.is_empty() {
        key = key.with_password(password);
    }
    if let Some(path) = key_file {
        let bytes = zeroize::Zeroizing::new(files::read(path, 1024 * 1024)?);
        if bytes.is_empty() {
            return Err(invalid("Choose a nonempty KeePass key file"));
        }
        key = key
            .with_keyfile(&mut bytes.as_slice())
            .map_err(|_| invalid("Cannot use key file; choose the original KeePass key file"))?;
    }
    Ok(key)
}

fn encode_new(db: &Database, key: &DatabaseKey) -> io::Result<(Vec<u8>, document::Portable)> {
    let mut bytes = Vec::new();
    db.save(&mut bytes, key.clone())
        .map_err(|_| invalid("KDBX encryption failed; original retained"))?;
    if bytes.len() as u64 > MAX_FILE {
        return Err(invalid("Vault exceeds 128 MiB"));
    }
    let document = document::Portable::open(&bytes, key)?;
    let restored = document.model()?;
    if !same_content(&restored, db) {
        return Err(invalid(
            "Upstream writer did not preserve the complete database; original retained",
        ));
    }
    Ok((bytes, document))
}

/// Compare every persisted modeled value, including entry history and attachment
/// references. Attachment back-reference caches are rebuilt by the reader and
/// are not persisted; comparing Database::eq rejects otherwise intact histories.
/// Existing documents are edited using their original XML and binary pool.
fn same_content(a: &Database, b: &Database) -> bool {
    a.config == b.config
        && a.meta == b.meta
        && a.deleted_objects == b.deleted_objects
        && a.root().id() == b.root().id()
        && a.num_groups() == b.num_groups()
        && a.num_entries() == b.num_entries()
        && a.num_attachments() == b.num_attachments()
        && a.num_custom_icons() == b.num_custom_icons()
        && a.iter_all_groups()
            .all(|row| b.group(row.id()).is_some_and(|other| *row == *other))
        && a.iter_all_entries()
            .all(|row| b.entry(row.id()).is_some_and(|other| *row == *other))
        && a.iter_all_attachments().all(|row| {
            b.attachment(row.id())
                .is_some_and(|other| row.data == other.data)
        })
        && a.iter_all_custom_icons()
            .all(|row| b.custom_icon(row.id()).is_some_and(|other| *row == *other))
}

/// Check the selected ciphertext before asking for any unlock factors.
/// Open repeats this check on the exact bytes it decrypts.
pub fn check_location(path: &Path) -> io::Result<()> {
    read_document(path).map(drop)
}

fn read_document(path: &Path) -> io::Result<Vec<u8>> {
    let bytes =
        files::coordinate(path, false, || files::read(path, MAX_FILE)).map_err(|e| {
            match e.kind() {
        io::ErrorKind::NotFound => io::Error::new(
            e.kind(),
            "Vault moved or offline. Locate the original or retry; no replacement was created",
        ),
        io::ErrorKind::PermissionDenied => io::Error::new(
            e.kind(),
            "Vault is inaccessible. Check folder access and retry; no replacement was created",
        ),
        _ => e,
    }
        })?;
    if !matches!(
        Database::get_version(&mut bytes.as_slice()),
        Ok(keepass::config::DatabaseVersion::KDB4(0 | 1))
    ) {
        return Err(invalid(
            "This version cannot be edited. Use a compatible editor to save a KDBX 4.0 or 4.1 copy.",
        ));
    }
    Ok(bytes)
}

/// Registration identifies the format without running a KDF or parsing records.
pub fn check_format(path: &Path) -> io::Result<String> {
    use keepass::config::DatabaseVersion;
    let bytes = files::coordinate(path, false, || files::read(path, MAX_FILE))?;
    match Database::get_version(&mut bytes.as_slice()) {
        Ok(DatabaseVersion::KDB3(_) | DatabaseVersion::KDB4(_)) => Ok(files::digest(&bytes)),
        _ => Err(invalid("Choose a KeePass KDBX database")),
    }
}

impl Session {
    pub fn create(path: &Path, name: &str, key: DatabaseKey) -> io::Result<Self> {
        if name.trim().is_empty() || name.len() > 256 || name.chars().any(char::is_control) {
            return Err(invalid("Enter a vault name of at most 256 bytes"));
        }
        let path = absolute_new_path(path)?;
        let _guard = files::lock_kdbx(&path)?;
        if path.try_exists()? {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "A file already exists here; use Open",
            ));
        }
        let mut db = Database::new();
        db.meta.database_name = Some(name.to_owned());
        db.root_mut().name = name.to_owned();
        archive::initialize(&mut db);
        // Keep upstream encryption/KDF implementation; bound our writable profile.
        db.config.compression_config = CompressionConfig::None;
        if let KdfConfig::Argon2 {
            iterations,
            memory,
            parallelism,
            ..
        } = &mut db.config.kdf_config
        {
            *iterations = 3;
            *memory = 64 * 1024 * 1024;
            *parallelism = 2;
        }
        let (bytes, portable) = encode_new(&db, &key)?;
        files::coordinate(&path, true, || {
            files::stage(&path, &bytes)?
                .persist_noclobber(&path)
                .map_err(|e| e.error)?;
            files::sync_parent(&path)
        })?;
        Ok(Self {
            path,
            catalog_receipt: Some(files::digest(&bytes)),
            original: bytes,
            invalidate_grants: Default::default(),
            portable,
            database: db,
            key,
        })
    }
    pub fn open(path: &Path, key: DatabaseKey, writable_digest: Option<&str>) -> io::Result<Self> {
        let bytes = read_document(path)?;
        let raw = document::Portable::open(&bytes, &key)?;
        let database = raw.model()?;
        Ok(Self {
            portable: raw,
            catalog_receipt: writable_digest.map(str::to_owned),
            path: path.to_owned(),
            original: bytes,
            invalidate_grants: Default::default(),
            database,
            key,
        })
    }

    pub(crate) fn catalog_receipt(&self) -> Option<&str> {
        self.catalog_receipt.as_deref()
    }

    /// Validate managed records, including their history, before allowing a
    /// new snapshot to displace an older recovery point.
    pub(crate) fn backup_image(&self) -> io::Result<&[u8]> {
        for entry in self.database.iter_all_entries() {
            if records::is_managed(&entry) {
                records::read(&entry)?;
            }
            if let Some(history) = &entry.history {
                for index in 0..history.get_entries().len() {
                    let old = entry
                        .historical(index)
                        .ok_or_else(|| invalid("Unreadable entry history"))?;
                    if records::is_managed(&old) {
                        records::read(&old)?;
                    }
                }
            }
        }
        Ok(&self.original)
    }

    /// Recover the authenticated ciphertext verbatim, without relying on the old device.
    pub(crate) fn restore_copy(&self, destination: &Path) -> io::Result<()> {
        self.restore_checked(destination, || Ok(()))
    }
    pub(crate) fn restore_checked(
        &self,
        destination: &Path,
        check: impl Fn() -> io::Result<()>,
    ) -> io::Result<()> {
        self.unchanged()?;
        Self::write_checked(destination, &self.original, check)
    }
    pub(super) fn write_copy(destination: &Path, bytes: &[u8]) -> io::Result<()> {
        Self::write_checked(destination, bytes, || Ok(()))
    }
    fn write_checked(
        destination: &Path,
        bytes: &[u8],
        check: impl Fn() -> io::Result<()>,
    ) -> io::Result<()> {
        let dest = absolute_new_path(destination)?;
        files::coordinate(&dest, true, || {
            let copy = files::stage(&dest, bytes)?;
            check()?;
            copy.persist_noclobber(&dest).map_err(|e| e.error)?;
            files::sync_parent(&dest)?;
            if files::read(&dest, MAX_FILE)? != bytes {
                return Err(invalid(
                    "Restored file could not be verified. The backup is still available.",
                ));
            }
            Ok(())
        })
    }
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
    pub fn root_id(&self) -> Uuid {
        self.database.root().id().uuid()
    }
    pub fn fingerprint(&self) -> String {
        files::digest(&self.original)
    }
    pub fn entries(&self) -> Vec<(Uuid, String)> {
        let mut rows: Vec<_> = self
            .database
            .iter_all_entries()
            .filter(|e| !archive::contains(&self.database, e.parent().id()).unwrap_or(true))
            .map(|e| {
                (
                    e.id().uuid(),
                    e.get_title().filter(|s| !s.trim().is_empty()).unwrap_or("Untitled").to_owned(),
                )
            })
            .collect();
        rows.sort_by(|a, b| a.1.cmp(&b.1).then(a.0.cmp(&b.0)));
        rows
    }
    /// Only managed records carry Chain key attachments. Unrelated native
    /// entries can lack a password, but a damaged descriptor must fail the list.
    pub fn key_backups(&self) -> io::Result<Vec<(Uuid, String, String)>> {
        use record::presentation::{note_kind, NoteKind};
        let mut rows = Vec::new();
        let image = self.fingerprint();
        for entry in self.database.iter_all_entries() {
            if !records::is_managed(&entry) {
                continue;
            }
            let id = entry.id().uuid();
            let Some(item) = self.library_record(id)? else {
                continue;
            };
            if record::require_user_record(&item).is_ok() && note_kind(&item) == NoteKind::KeyFile {
                let token = format!("{}@{image}", item.summary.revision_token());
                rows.push((id, item.summary.label, token));
            }
        }
        rows.sort_by(|a, b| a.1.cmp(&b.1).then(a.0.cmp(&b.0)));
        Ok(rows)
    }

    pub fn add_login(&mut self, title: &str, username: &str, password: &str) -> io::Result<Uuid> {
        self.add_record(&Self::login_record(title, username, password)?)
    }

    pub fn login_record(title: &str, username: &str, password: &str) -> io::Result<Interchange> {
        Interchange::new(
            title,
            Category::Login,
            Map(vec![
                ("username".into(), username.into()),
                ("password".into(), password.into()),
            ]),
            vec![],
            Map::default(),
            Map::default(),
            StoragePolicy::ICloud,
        )
        .map_err(edit_error)
    }

    pub fn has_duplicate(&self, draft: &Interchange) -> io::Result<bool> {
        let title = record::csv::title_key(&draft.label);
        for (id, name) in self.entries() {
            if record::csv::title_key(&name) == title
                && self
                    .library_record(id)?
                    .is_some_and(|item| item.summary.category == draft.category)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub fn add_record(&mut self, record: &Interchange) -> io::Result<Uuid> {
        self.insert_record(Uuid::new_v4(), record)
    }
    pub fn insert_record(&mut self, id: Uuid, record: &Interchange) -> io::Result<Uuid> {
        self.insert_with_file(id, record, None)
    }

    fn new_record(&self, id: Uuid, record: &Interchange) -> io::Result<Item> {
        if self.database.entry(EntryId::from_uuid(id)).is_some()
            || self
                .database
                .group(keepass::db::GroupId::from_uuid(id))
                .is_some()
        {
            return Err(invalid("This identity already exists at the destination"));
        }
        if self.database.num_entries() >= 10000 {
            return Err(invalid("Vault entry limit reached"));
        }
        if record.storage_policy == StoragePolicy::LocalOnly {
            return Err(invalid("This record requires device-only custody"));
        }
        record
            .item(
                &id.to_string(),
                &Uuid::new_v4().to_string(),
                Times::now().and_utc().timestamp() as f64,
            )
            .and_then(|item| {
                item.validate_mutation()?;
                Ok(item)
            })
            .map_err(|error| {
                if error == record::Code::InvalidInput {
                    if let Some(field) = record::diagnosis::record(record) {
                        return io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("Check the {field} field"),
                        );
                    }
                }
                edit_error(error)
            })
    }

    fn insert_with_file(&mut self, id: Uuid, record: &Interchange, bytes: Option<&[u8]>) -> io::Result<Uuid> {
        let item = self.new_record(id, record)?;
        let mut candidate = self.portable.clone();
        candidate.insert_many(std::slice::from_ref(&item))?;
        if let Some(bytes) = bytes {
            candidate.put_file(id, &item, bytes)?;
        }
        self.install_document(candidate, std::iter::once(&item))?;
        self.invalidate_grants.insert(id);
        Ok(id)
    }

    pub fn record(&self, id: Uuid) -> io::Result<Item> {
        self.library_record(id)?.ok_or_else(|| {
            invalid("This entry is outside the active library. Restore it before use.")
        })
    }

    /// An external editor's recycle bin is outside both the active library and
    /// Chain's restorable Trash. Keep errors for unreadable entries distinct.
    pub fn library_record(&self, id: Uuid) -> io::Result<Option<Item>> {
        let entry = self
            .database
            .entry(EntryId::from_uuid(id))
            .ok_or_else(|| invalid("Entry no longer exists"))?;
        if archive::contains(&self.database, entry.parent().id())? {
            return Ok(None);
        }
        if let Some(bin) = self.database.recycle_bin() {
            let mut group = Some(entry.parent().id());
            while let Some(id) = group {
                if id == bin.id() {
                    if entry.parent().id() == bin.id() && records::is_managed(&entry) {
                        let Ok(archived) = records::read(&entry) else { return Ok(None) };
                        if archived.summary.category == Category::Deleted {
                            if record::trash_marker(&archived).is_err() { return Ok(None); }
                            return Ok(Some(archived));
                        }
                    }
                    return Ok(None);
                }
                group = self
                    .database
                    .group(id)
                    .and_then(|g| g.parent().map(|p| p.id()));
            }
        }
        if records::is_managed(&entry) {
            let item = records::read(&entry)?;
            // Moving an inactive entry in another editor does not authorize a
            // restore or a timed purge at the new location.
            return Ok((!matches!(item.summary.category, Category::Archived | Category::Deleted)).then_some(item));
        }
        Self::external_record(&entry).map(Some)
    }

    fn external_record(entry: &keepass::db::EntryRef<'_>) -> io::Result<Item> {
        let id = entry.id().uuid();
        let title = entry
            .get_title()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("Untitled");
        // KeePassXC also supports entries containing only a document.
        let password = entry.get_password();
        // A removed Chain descriptor can leave an API key or recovery code
        // in Password. Don't turn that value into a grantable login.
        if entry.custom_data.contains_key(REVISION_KEY) && password.is_some_and(|v| !v.is_empty())
            && !["UserName", "URL"].iter().any(|key| entry.get(key).is_some_and(|s| !s.is_empty()))
        {
            return Err(invalid("This KeePass entry has no verified login mapping"));
        }
        let document = password.is_none_or(str::is_empty)
            && (entry.attachments_named().next().is_some()
                || entry.get("Notes").is_some_and(|v| !v.is_empty())
                || (revision_of(entry).is_ok() && entry.get(records::DESCRIPTOR) != Some(records::NATIVE)));
        let mut values = if document {
            Map(vec![("value".into(), entry.get("Notes").filter(|v| !v.is_empty()).unwrap_or(title).to_owned())])
        } else {
            Map(vec![("password".into(), password.ok_or_else(|| invalid("Choose a KeePass login with a Password field"))?.to_owned())])
        };
        let mut types = Map::default();
        for (name, native) in [("username", "UserName"), ("url", "URL"), ("notes", "Notes")] {
            if document { continue; }
            if let Some(value) = entry.get(native).filter(|v| !v.is_empty()) {
                values.insert(name, value.to_owned());
                if name != "notes" && entry
                    .fields
                    .get(native)
                    .is_some_and(|field| field.is_protected())
                {
                    types.insert(name, chain_engine::policy::FieldType::Password);
                }
            }
        }
        // Unrecognized OTP schemes stay in the original document. A supported
        // external field follows the same display and agent rules as an enrolled OTP.
        if let Some(otp) = entry.get("otp").filter(|value| !document && {
            if value.starts_with("otpauth://") {
                record::totp_from_uri(value).is_ok()
            } else {
                record::validate::base32(value).is_ok()
            }
        }) {
            values.insert("otp", otp.to_owned());
            types.insert("otp", chain_engine::policy::FieldType::Mfa);
        }
        let mut metadata = Map::default();
        if entry.times.expires == Some(true) {
            metadata.insert(records::ENTRY_EXPIRY, record::Value::Integer(entry.times.expiry.and_utc().timestamp()));
        }
        let login = Interchange::new(
            title,
            if document { Category::SecureNote } else { Category::Login },
            values,
            entry.tags.clone(),
            types,
            metadata,
            StoragePolicy::ICloud,
        )
        .map_err(edit_error)?;
        let initial = id.to_string();
        let revision = revision_of(entry).unwrap_or(&initial);
        let mut item = login
            .item(
                &initial,
                revision,
                entry
                    .times
                    .last_modification
                    .map_or(0., |t| t.and_utc().timestamp() as f64),
            )
            .map_err(edit_error)?;
        if let Some(created) = entry.times.creation {
            item.summary.created_at = created.and_utc().timestamp() as f64;
        }
        Ok(item)
    }

    pub fn attachments(&self, id: Uuid) -> io::Result<Vec<(String, usize)>> {
        let entry = self
            .database
            .entry(EntryId::from_uuid(id))
            .ok_or_else(|| invalid("Entry missing"))?;
        Ok(entry
            .attachments_named()
            .map(|(name, a)| (name.to_owned(), a.data.get().len()))
            .collect())
    }

    pub fn remove_attachment(&mut self, id: Uuid, expected: &str, name: &str) -> io::Result<()> {
        self.edit_attachment(id, expected, name, None)
    }
    pub fn attach(&mut self, id: Uuid, expected: &str, source: &Path) -> io::Result<()> {
        let name = source
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|s| portable_name(s))
            .ok_or_else(|| invalid("Choose a file with a portable name"))?;
        self.edit_attachment(id, expected, name, Some(files::read(source, MAX_ATTACHMENT)?))
    }
    fn edit_attachment(
        &mut self,
        id: Uuid,
        expected: &str,
        name: &str,
        source: Option<Vec<u8>>,
    ) -> io::Result<()> {
        let previous = self.record(id)?;
        record::require_user_record(&previous).map_err(edit_error)?;
        let next = record::edit::prepare(
            &previous,
            Some(expected),
            Mutation::Touch,
            &Uuid::new_v4().to_string(),
            Times::now().and_utc().timestamp() as f64,
        )
        .map_err(edit_error)?;
        let mut candidate = self.portable.clone();
        candidate.touch(id, &next)?;
        let hash = if let Some(bytes) = source {
            if !portable_name(name) || bytes.len() as u64 > MAX_ATTACHMENT {
                return Err(invalid("Choose a portable filename and a file up to 16 MiB"));
            }
            let hash = files::digest(&bytes);
            candidate.attach(id, name, bytes)?;
            Some(hash)
        } else {
            if record::presentation::native_file(&previous) == Some(name)
                || records::Image::new(&previous)?.binaries.contains_key(name) {
                return Err(invalid(
                    "This file belongs to an attachment field. Edit the record instead.",
                ));
            }
            candidate.detach(id, name)?;
            None
        };
        let model = candidate.model()?;
        let entry = model
            .entry(EntryId::from_uuid(id))
            .ok_or_else(|| invalid("Entry missing"))?;
        let verified = match (hash, entry.attachment_by_name(name)) {
            (Some(hash), Some(a)) => a.data.is_protected() && files::digest(a.data.get()) == hash,
            (None, None) => true,
            _ => false,
        };
        let saved = if records::is_managed(&entry) {
            records::read(&entry)?
        } else {
            Self::external_record(&entry)?
        };
        if !verified
            || saved.summary.revision_token() != next.summary.revision_token()
            || records::Image::new(&saved)? != records::Image::new(&next)?
        {
            return Err(invalid("Attachment verification failed"));
        }
        self.portable = candidate;
        self.database = model;
        Ok(())
    }

    pub fn export_attachment(
        &self,
        id: Uuid,
        expected: &str,
        field: &str,
        destination: &Path,
    ) -> io::Result<()> {
        self.write_attachment(destination, &self.attachment_bytes(id, expected, field)?)
    }

    pub(crate) fn attachment_bytes(
        &self,
        id: Uuid,
        expected: &str,
        field: &str,
    ) -> io::Result<zeroize::Zeroizing<Vec<u8>>> {
        let item = self.record(id)?;
        record::require_user_record(&item).map_err(edit_error)?;
        if item.summary.revision_token() != expected {
            return Err(invalid("Review the current record again"));
        }
        let entry = self
            .database
            .entry(EntryId::from_uuid(id))
            .ok_or_else(|| invalid("Entry missing"))?;
        let mut matches = entry.attachments_named().filter(|(name, _)| *name == field);
        let (_, attachment) = matches.next().ok_or_else(|| invalid("Choose a listed attachment filename"))?;
        if matches.next().is_some() {
            return Err(invalid("Choose a distinct attachment filename"));
        }
        Ok(zeroize::Zeroizing::new(attachment.data.get().to_vec()))
    }

    pub(crate) fn write_attachment(&self, destination: &Path, data: &[u8]) -> io::Result<()> {
        self.write_attachment_if(destination, data, || Ok(()))
    }

    pub(crate) fn write_attachment_if(
        &self, destination: &Path, data: &[u8], before_publish: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        use std::io::Write;
        let mut temp = tempfile::NamedTempFile::new_in(
            destination
                .parent()
                .ok_or_else(|| invalid("Choose a destination folder"))?,
        )?;
        files::require_private(temp.as_file())?;
        temp.write_all(data)?;
        temp.as_file().sync_all()?;
        self.unchanged()?;
        files::require_private(temp.as_file())?;
        before_publish()?;
        temp.persist_noclobber(destination).map_err(|e| e.error)?;
        files::sync_parent(destination)
    }

    pub fn export_password(&self, id: Uuid) -> io::Result<Interchange> {
        self.unchanged()?;
        let item = self.record(id)?;
        let mut portable = Interchange::portable_password(&item).map_err(edit_error)?;
        if let Some(expiry) = item.metadata.get(records::ENTRY_EXPIRY) {
            portable.metadata.insert(records::ENTRY_EXPIRY, expiry.clone());
        }
        if let Some(labels) = item.metadata.get("chain").and_then(record::Value::as_object)
            .and_then(|app| app.get("customFieldsV1")) {
            portable.metadata.insert("chain", record::Value::Object(Map(vec![("customFieldsV1".into(), labels.clone())])));
        }
        let entry = self
            .database
            .entry(EntryId::from_uuid(id))
            .ok_or_else(|| invalid("Entry missing"))?;
        records::transfer_fields(&entry, portable)
    }

    pub fn password_revision(&self, id: Uuid) -> io::Result<String> {
        Ok(self.record(id)?.summary.revision_token())
    }

    pub fn set_password(&mut self, id: Uuid, expected: &str, password: &str) -> io::Result<String> {
        self.edit(id, expected, Mutation::Password(password))
    }

    pub fn edit(&mut self, id: Uuid, expected: &str, mutation: Mutation<'_>) -> io::Result<String> {
        let previous = self.record(id)?;
        record::require_user_record(&previous).map_err(edit_error)?;
        let next = record::edit::prepare(
            &previous,
            Some(expected),
            mutation,
            &Uuid::new_v4().to_string(),
            Times::now().and_utc().timestamp() as f64,
        )
        .map_err(edit_error)?;
        if next.summary.category != previous.summary.category {
            return Err(invalid("Choose the original record type"));
        }
        self.replace(id, &previous, &next)
    }

    /// Replace only the selected file. Capture history and retain any other
    /// native attachments, even when the file crosses the inline threshold.
    fn write_wallet_file(&mut self, id: Uuid, expected: Option<&str>, draft: &Interchange, bytes: Option<&[u8]>) -> io::Result<()> {
        let Some(expected) = expected else {
            return self.insert_with_file(id, draft, bytes).map(drop);
        };
        let previous = self.record(id)?;
        record::require_user_record(&previous).map_err(edit_error)?;
        if previous.summary.category != Category::SecureNote || draft.category != Category::SecureNote
            || previous.storage_policy() == StoragePolicy::LocalOnly {
            return Err(invalid("Choose the original file"));
        }
        let previous_name = record::presentation::native_file(&previous);
        let next = record::edit::prepare(&previous, Some(expected), Mutation::Replace(draft),
            &Uuid::new_v4().to_string(), Times::now().and_utc().timestamp() as f64).map_err(edit_error)?;
        let next_name = record::presentation::native_file(&next);
        if next_name.is_some() != bytes.is_some() {
            return Err(invalid("Missing file data"));
        }
        let changed = match (previous_name, next_name, bytes) {
            (Some(old), Some(new), Some(bytes)) if old == new =>
                self.attachment_bytes(id, expected, old)?.as_slice() != bytes,
            _ => true,
        };
        // Changing only a native binary still requires a new revision.
        if changed && next.summary.revision_token() == expected {
            return Err(invalid("Review the current file again"));
        }
        let mut candidate = self.portable.clone();
        candidate.change(id, &previous, &next)?;
        if changed {
            if let Some(name) = previous_name { candidate.detach(id, name)?; }
            if let Some(bytes) = bytes { candidate.put_file(id, &next, bytes)?; }
        }
        self.install_document(candidate, std::iter::once(&next))
    }

    pub fn transition(&mut self, id: Uuid, expected: &str, action: Action) -> io::Result<String> {
        if matches!(action, Action::Archive | Action::Unarchive) {
            return self.change_archive(id, expected, action);
        }
        if let Action::LinkOtp(Some(ref login)) = action {
            let login = Uuid::parse_str(login).map_err(|_| invalid("Invalid login UUID"))?;
            if self.record(login)?.summary.category != Category::Login {
                return Err(invalid("Choose a login"));
            }
        }
        let previous = self.record(id)?;
        let invalidate = matches!(action, Action::Trash | Action::TrashFor(_) | Action::Restore);
        let unlink =
            matches!(action, Action::Trash | Action::TrashFor(_)) && previous.summary.category == Category::Login;
        let next = record::lifecycle::prepare(
            &previous,
            expected,
            &Uuid::new_v4().to_string(),
            Times::now().and_utc().timestamp() as f64,
            action,
        )
        .map_err(edit_error)?;
        if unlink {
            // Plan and apply to a private candidate. Either the login and all its
            // authenticators change together, or this session keeps the original.
            let mut changes = Vec::new();
            for entry in self.database.iter_all_entries() {
                if !records::is_managed(&entry) {
                    continue;
                }
                let Some(otp) = records::read_sibling(&entry, &previous.summary.id)? else { continue };
                if otp.summary.category != Category::Totp
                    || otp.summary.linked_login_id.as_ref() != Some(&previous.summary.id)
                {
                    continue;
                }
                let detached = record::lifecycle::prepare(
                    &otp,
                    &otp.summary.revision_token(),
                    &Uuid::new_v4().to_string(),
                    next.summary.updated_at,
                    Action::LinkOtp(None),
                )
                .map_err(edit_error)?;
                changes.push((entry.id().uuid(), otp, detached));
            }
            let token = next.summary.revision_token();
            changes.push((id, previous, next));
            self.apply_changes(&changes)?;
            self.invalidate_grants.insert(id);
            return Ok(token);
        }
        let token = self.replace(id, &previous, &next)?;
        if invalidate {
            self.invalidate_grants.insert(id);
        }
        Ok(token)
    }

    pub fn purge(&mut self, id: Uuid, expected: &str) -> io::Result<()> {
        let item = self.record(id)?;
        record::trash_marker(&item).map_err(edit_error)?;
        if item.summary.revision_token() != expected {
            return Err(invalid("Review the current deleted record"));
        }
        let mut candidate = self.portable.clone();
        candidate.purge(id)?;
        let model = candidate.model()?;
        if model.entry(EntryId::from_uuid(id)).is_some() || !model.deleted_objects.contains_key(&id)
        {
            return Err(invalid("Deletion did not verify"));
        }
        self.install_document(candidate, std::iter::empty())?;
        self.invalidate_grants.insert(id);
        Ok(())
    }

    fn replace(&mut self, id: Uuid, previous: &Item, next: &Item) -> io::Result<String> {
        let token = next.summary.revision_token();
        if token != previous.summary.revision_token() {
            self.apply_changes(&[(id, previous.clone(), next.clone())])?;
        }
        Ok(token)
    }

    fn apply_changes(&mut self, changes: &[(Uuid, Item, Item)]) -> io::Result<()> {
        let mut candidate = self.portable.clone();
        for (id, old, new) in changes {
            candidate.change(*id, old, new)?;
            if old.summary.category != new.summary.category {
                candidate.trash_location(
                    &self.database,
                    *id,
                    new.summary.category == Category::Deleted,
                )?;
            }
        }
        self.install_document(candidate, changes.iter().map(|(_, _, new)| new))
    }

    fn install_document<'a>(
        &mut self,
        document: document::Portable,
        changed: impl Iterator<Item = &'a Item>,
    ) -> io::Result<()> {
        let db = document.model()?;
        for expected in changed {
            let id = Uuid::parse_str(&expected.summary.id)
                .map_err(|_| invalid("Invalid record identifier"))?;
            let row = db
                .entry(EntryId::from_uuid(id))
                .ok_or_else(|| invalid("Missing edited record"))?;
            let saved = records::read(&row)?;
            if records::Image::new(&saved)? != records::Image::new(expected)?
                || saved.summary.revision_token() != expected.summary.revision_token()
            {
                return Err(invalid(
                    "Edited KeePass record did not match the reviewed change. Original retained.",
                ));
            }
        }
        self.portable = document;
        self.database = db;
        Ok(())
    }
    /// Save a verified encrypted image with a versioned encrypted predecessor.
    /// This is a local durability receipt, never a provider sync receipt.
    pub fn save_in(&mut self, home: &Path, key: Option<DatabaseKey>) -> io::Result<String> {
        let source = crate::backups::identity(&self.path, self.root_id())?;
        self.save_with_backup(key, |bytes| {
            crate::backups::Backups::new(home, source).preserve(bytes)
        })
    }
    pub(crate) fn save_with_backup(
        &mut self,
        key: Option<DatabaseKey>,
        preserve: impl FnOnce(&[u8]) -> io::Result<()>,
    ) -> io::Result<String> {
        let _guard = files::lock_kdbx(&self.path)?;
        self.unchanged()?;
        let key = key.unwrap_or_else(|| self.key.clone());
        let bytes = self.portable.encode(&key)?;
        if crate::provider::status(&self.path) == crate::provider::Status::Conflict {
            return Err(invalid("iCloud Drive reports unresolved conflicts. Preserve the competing files and compare them before editing."));
        }
        preserve(&self.original)?;
        files::coordinate(&self.path, true, || self.install(&bytes))?;
        self.original = bytes;
        self.invalidate_grants.clear();
        self.catalog_receipt = Some(self.fingerprint());
        self.key = key;
        Ok(self.fingerprint())
    }

    fn install(&self, bytes: &[u8]) -> io::Result<()> {
        if crate::provider::status(&self.path) == crate::provider::Status::Conflict {
            return Err(invalid(
                "Resolve the conflicting file versions before saving.",
            ));
        }
        let staged = files::stage(&self.path, bytes)?;
        // The exchange must stay on the same filesystem. Its displaced inode
        // is temporary unless a conflict or an uncertain installation occurs.
        let backup = self
            .path
            .with_file_name(format!(".chain-{}.swap.kdbx", Uuid::new_v4()));
        self.unchanged()?;
        files::replace_with_backup(&self.path, staged, &backup)?;
        files::sync_parent(&self.path)?;
        if files::read(&backup, MAX_FILE).as_deref().ok() != Some(self.original.as_slice()) {
            return Err(io::Error::other(format!("Concurrent replacement detected. The edited vault is at {} and the displaced version is at {}. Inspect both before choosing a version.",
                crate::display(&self.path.to_string_lossy()), crate::display(&backup.to_string_lossy()))));
        }
        if files::read(&self.path, MAX_FILE).as_deref().ok() != Some(bytes) {
            return Err(io::Error::other("Vault replacement occurred but local readback failed. Inspect the file before another edit."));
        }
        std::fs::remove_file(&backup).map_err(|_| {
            io::Error::other(format!(
                "Vault saved. Could not remove the encrypted exchange file at {}.",
                crate::display(&backup.to_string_lossy())
            ))
        })
    }
    pub(crate) fn unchanged(&self) -> io::Result<()> {
        self.verify_source(&self.path)
    }

    pub(crate) fn verify_source(&self, source: &Path) -> io::Result<()> {
        if files::read(source, MAX_FILE)? != self.original {
            return Err(invalid("Vault changed on disk. Original and backup retained; reopen and resolve the conflict"));
        }
        Ok(())
    }
}

fn revision_of(entry: &Entry) -> io::Result<&str> {
    match entry
        .custom_data
        .get(REVISION_KEY)
        .and_then(|item| item.value.as_ref())
    {
        Some(CustomDataValue::String(token)) => Ok(token),
        _ => Err(invalid(
            "Entry has no Chain edit revision. Create a new login to edit it in Chain.",
        )),
    }
}

fn set_revision(entry: &mut Entry, token: String) {
    entry.custom_data.insert(
        REVISION_KEY.into(),
        CustomDataItem {
            value: Some(CustomDataValue::String(token)),
            last_modification_time: None,
        },
    );
}

fn edit_error(code: chain_engine::record::Code) -> io::Error {
    match code {
        chain_engine::record::Code::Conflict => {
            invalid("Record changed since review. List it again before editing")
        }
        record::Code::Expired => invalid("The restore period has expired"),
        record::Code::Unsupported => invalid("This credential does not support that operation"),
        _ => invalid("Record does not satisfy Chain rules; nothing changed"),
    }
}

fn absolute_new_path(path: &Path) -> io::Result<PathBuf> {
    let name = path
        .file_name()
        .ok_or_else(|| invalid("Choose a .kdbx file"))?;
    if !path
        .extension()
        .is_some_and(|s| s.eq_ignore_ascii_case("kdbx"))
    {
        return Err(invalid("Choose a .kdbx filename"));
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    Ok(parent.canonicalize()?.join(name))
}

#[cfg(test)]
mod fidelity {
    use super::*;
    use keepass::db::Value;

    #[test]
    fn unrelated_edit_preserves_known_rich_data_and_deleted_objects() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("synthetic-rich.kdbx");
        let master = Uuid::new_v4().to_string();
        let first = Uuid::new_v4().to_string();
        let mut session = Session::create(&path, "Synthetic", key(&master, None).unwrap()).unwrap();
        let edited = session.add_login("Edited", "user", &first).unwrap();
        let deleted = session
            .add_login("Deleted", "user", &Uuid::new_v4().to_string())
            .unwrap();
        {
            let mut login = session
                .database
                .entry_mut(EntryId::from_uuid(edited))
                .unwrap();
            login.set_protected("Unrelated field", "synthetic-opaque");
            login.tags.push("retained".into());
            login.add_attachment("on-login.bin", Value::protected(vec![3, 4, 5]));
        }
        session
            .database
            .entry_mut(EntryId::from_uuid(deleted))
            .unwrap()
            .track_changes()
            .remove();
        let rich;
        let group;
        {
            let mut root = session.database.root_mut();
            let mut nested = root.add_group();
            nested.name = "Synthetic group".into();
            nested.notes = Some("Group notes".into());
            group = nested.id();
            let mut entry = nested.add_entry();
            entry.set_unprotected("Title", "Unrelated rich entry");
            entry.set_unprotected("UserName", "synthetic-user");
            entry.set_protected("Password", "synthetic-retained");
            entry.set_unprotected("URL", "https://example.invalid");
            entry.set_protected(
                "otp",
                "otpauth://totp/Synthetic?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
            );
            entry.set_protected("Unfamiliar protected field", "synthetic-custom");
            entry.set_unprotected("Unfamiliar public field", "Résumé / 日本語");
            entry.tags = vec!["synthetic".into(), "retained".into()];
            entry.custom_data.insert(
                "unfamiliar.plugin".into(),
                CustomDataItem {
                    value: Some(CustomDataValue::String(
                        "synthetic opaque plugin data".into(),
                    )),
                    last_modification_time: None,
                },
            );
            entry.add_attachment("synthetic.bin", Value::protected(vec![0, 1, 2, 255]));
            entry.edit_tracking(|e| {
                e.set_protected("Password", "synthetic-later");
            });
            rich = entry.id();
        }
        // Materialize the external fixture before opening the raw document writer.
        // Mutating its typed read projection would not change the source ciphertext.
        let path = dir.path().join("external-rich.kdbx");
        let (bytes, _) = encode_new(&session.database, &session.key).unwrap();
        std::fs::write(&path, bytes).unwrap();
        drop(session);
        let mut session = Session::open(&path, key(&master, None).unwrap(), None).unwrap();
        let original = session.database.clone();
        assert!(original
            .entry(EntryId::from_uuid(edited))
            .unwrap()
            .fields
            .contains_key("Unrelated field"));
        session
            .set_password(
                edited,
                &session.password_revision(edited).unwrap(),
                &Uuid::new_v4().to_string(),
            )
            .unwrap();
        let receipt = session.save_in(dir.path(), None).unwrap();
        drop(session);
        let restored = Session::open(&path, key(&master, None).unwrap(), Some(&receipt)).unwrap();
        let external_login = restored.record(rich.uuid()).unwrap();
        let projected = record::presentation::copyable(&external_login, "otp", 59.0).unwrap();
        assert_eq!(projected.value.as_deref(), Some("287082"));
        assert_eq!(projected.expires_at, Some(60.0));
        let current = restored.database.entry(EntryId::from_uuid(edited)).unwrap();
        let previous = original.entry(EntryId::from_uuid(edited)).unwrap();
        assert!(current.fields["Unrelated field"] == previous.fields["Unrelated field"]);
        assert_eq!(current.tags, previous.tags);
        assert!(
            current.attachment_by_name("on-login.bin").unwrap().data
                == previous.attachment_by_name("on-login.bin").unwrap().data
        );
        let history = current.history.as_ref().unwrap().get_entries();
        assert_eq!(history.len(), 1);
        assert!(history[0].get_password() == Some(first.as_str()));
        assert!(history[0].custom_data == previous.custom_data);
        let before = original.entry(rich).unwrap();
        let after = restored.database.entry(rich).unwrap();
        // Assert without Debug output, which would disclose synthetic field values.
        assert!(*before == *after, "Unrelated entry changed");
        assert!(
            *original.group(group).unwrap() == *restored.database.group(group).unwrap(),
            "Group changed"
        );
        assert!(
            original.deleted_objects == restored.database.deleted_objects,
            "Deletion markers changed"
        );
        assert!(
            before.attachment_by_name("synthetic.bin").unwrap().data
                == after.attachment_by_name("synthetic.bin").unwrap().data
        );
        assert!(after.fields["otp"].is_protected());
        assert!(after.fields["Unfamiliar protected field"].is_protected());
        assert!(!after.history.as_ref().unwrap().get_entries().is_empty());
    }
}
