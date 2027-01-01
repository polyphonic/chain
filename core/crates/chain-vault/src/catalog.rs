use crate::{files, invalid};
use serde::{Deserialize, Serialize};
use std::{
    io,
    path::{Path, PathBuf},
};
use uuid::Uuid;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "backend", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Location {
    AppleKeychain {
        vault: Uuid,
        helper: PathBuf,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        account: Option<String>,
    },
    Kdbx {
        path: PathBuf,
        writable_digest: Option<String>,
    },
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub id: Uuid,
    pub name: String,
    pub location: Location,
}
impl Location {
    pub fn apple(vault: Uuid, helper: &Path) -> io::Result<Self> {
        Ok(Self::AppleKeychain {
            vault,
            helper: helper.to_owned(),
            account: apple_account(helper)?,
        })
    }

    pub fn same_vault(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::AppleKeychain {
                    vault: a,
                    helper: x,
                    account: first,
                },
                Self::AppleKeychain {
                    vault: b,
                    helper: y,
                    account: second,
                },
            ) => a == b && first == second && (first.is_some() || x == y),
            _ => self == other,
        }
    }
}

/// The installed Rust terminal can discover its verified CLI without a launcher.
/// Do not search PATH or run a neighboring standalone executable implicitly.
#[cfg(target_os = "macos")]
pub fn bundled_apple_helper(terminal: &Path) -> io::Result<Option<PathBuf>> {
    let terminal = terminal.canonicalize()?;
    if terminal.file_name().is_none_or(|name| name != "chain-tui") {
        return Ok(None);
    }
    let Some(macos) = terminal.parent().filter(|p| p.ends_with("Contents/MacOS")) else {
        return Ok(None);
    };
    let Some(app) = macos.parent().and_then(Path::parent) else {
        return Ok(None);
    };
    if !app
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("app"))
    {
        return Ok(None);
    }
    let helper = macos.join("chain");
    if helper.canonicalize()? != helper || apple_account(&helper)?.is_none() {
        return Err(invalid("The bundled Apple helper could not be verified"));
    }
    Ok(Some(helper))
}

#[cfg(target_os = "macos")]
fn apple_account(helper: &Path) -> io::Result<Option<String>> {
    use std::{
        ffi::{c_char, CStr, CString},
        os::unix::ffi::OsStrExt,
    };
    // A standalone helper explicitly selected by the operator is path-bound.
    // A packaged helper must always pass signature and entitlement verification.
    if !helper
        .ancestors()
        .any(|p| p.extension().is_some_and(|s| s.eq_ignore_ascii_case("app")))
    {
        return Ok(None);
    }
    extern "C" {
        fn chain_apple_account(executable: *const c_char, target: *mut c_char, cap: usize) -> bool;
    }
    let path =
        CString::new(helper.as_os_str().as_bytes()).map_err(|_| invalid("Invalid helper path"))?;
    let mut out = [0u8; 1024];
    if !unsafe { chain_apple_account(path.as_ptr(), out.as_mut_ptr().cast(), out.len()) } {
        return Err(invalid(
            "Could not verify the Apple helper signature and Keychain scope",
        ));
    }
    let value = CStr::from_bytes_until_nul(&out)
        .ok()
        .and_then(|s| s.to_str().ok())
        .ok_or_else(|| invalid("Invalid signed scope"))?;
    Ok(Some(value.to_owned()))
}
#[cfg(not(target_os = "macos"))]
fn apple_account(_: &Path) -> io::Result<Option<String>> {
    Err(invalid("Apple Keychain requires macOS"))
}

impl Entry {
    pub fn label(&self) -> String {
        format!(
            "{} ({})",
            crate::display(&self.name),
            match self.location {
                Location::Kdbx { .. } => "KeePass compatible",
                Location::AppleKeychain { .. } => "Apple Keychain",
            }
        )
    }
    pub fn location_label(&self) -> String {
        match &self.location {
            Location::Kdbx { path, .. } => crate::display(&path.to_string_lossy()),
            Location::AppleKeychain {
                vault,
                helper,
                account,
            } => format!(
                "Apple Keychain / {} / {vault} / {}",
                account
                    .as_deref()
                    .map(crate::display)
                    .unwrap_or_else(|| "local helper".into()),
                crate::display(&helper.to_string_lossy())
            ),
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Catalog {
    pub version: u8,
    // Former Windows sharing windows reparse this strict schema before
    // disclosing each field. An explicit pause must also stop those readers.
    #[cfg(windows)]
    #[serde(
        default,
        rename = "windowsAgentPause",
        skip_serializing_if = "Option::is_none",
        deserialize_with = "pause_token"
    )]
    windows_agent_pause: Option<Pause>,
    pub selected: Option<Uuid>,
    /// Explicit startup preference, independent of last selection and CLI scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub startup: Option<Uuid>,
    /// Discovery must not immediately recreate a removed Keychain registration.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hidden_apple: Vec<Location>,
    pub entries: Vec<Entry>,
}
#[cfg(windows)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pause {
    revision: Uuid,
    registrations: Vec<Uuid>,
}
#[cfg(windows)]
fn pause_token<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Option<Pause>, D::Error> {
    let value = Pause::deserialize(de)?;
    if value.revision.is_nil()
        || value.registrations.len() > 256
        || value
            .registrations
            .windows(2)
            .any(|pair| pair[0] >= pair[1])
    {
        return Err(serde::de::Error::custom("Invalid pause token"));
    }
    Ok(Some(value))
}
impl Default for Catalog {
    fn default() -> Self {
        Self {
            version: 1,
            #[cfg(windows)]
            windows_agent_pause: None,
            selected: None,
            startup: None,
            hidden_apple: Vec::new(),
            entries: vec![],
        }
    }
}
impl Catalog {
    #[cfg(windows)]
    pub(crate) fn pause_revision(&self) -> Option<Uuid> {
        self.windows_agent_pause
            .as_ref()
            .map(|pause| pause.revision)
    }

    pub fn validate(&self) -> io::Result<()> {
        let mut ids = std::collections::HashSet::new();
        if self.version != 1 || self.entries.len() > 256 {
            return Err(invalid(
                "Unsupported vault catalog; preserve it and upgrade Chain",
            ));
        }
        let mut scopes = std::collections::HashSet::new();
        for e in &self.entries {
            if !ids.insert(e.id)
                || e.name.trim().is_empty()
                || e.name.len() > 256
                || e.name.chars().any(char::is_control)
            {
                return Err(invalid("Invalid vault catalog entry"));
            }
            let path = match &e.location {
                Location::Kdbx {
                    path,
                    writable_digest,
                } => {
                    if writable_digest
                        .as_ref()
                        .is_some_and(|s| s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()))
                    {
                        return Err(invalid("Invalid file receipt"));
                    }
                    path
                }
                Location::AppleKeychain {
                    vault,
                    helper,
                    account,
                } => {
                    if let Some(scope) = account {
                        if scope.split('/').count() != 4
                            || !scope.split('/').all(|part| {
                                !part.is_empty()
                                    && part.len() <= 255
                                    && part.bytes().all(|b| {
                                        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')
                                    })
                            })
                            || !scopes.insert((scope, vault))
                        {
                            return Err(invalid("Invalid or duplicate signed Apple vault scope"));
                        }
                    }
                    helper
                }
            };
            if !path.is_absolute() || path.to_str().is_none() {
                return Err(invalid("Vault locations must be absolute Unicode paths"));
            }
        }
        if self.hidden_apple.len() > 256
            || self
                .hidden_apple
                .iter()
                .any(|v| !matches!(v, Location::AppleKeychain { .. }))
        {
            return Err(invalid("Invalid Keychain discovery preferences"));
        }
        if [self.selected, self.startup]
            .into_iter()
            .flatten()
            .any(|id| !ids.contains(&id))
        {
            return Err(invalid(
                "Selected vault is missing from catalog; no replacement was created",
            ));
        }
        Ok(())
    }
    pub fn forget(&mut self, id: Uuid) -> io::Result<()> {
        let index = self
            .entries
            .iter()
            .position(|e| e.id == id)
            .ok_or_else(|| invalid("Choose a registered vault"))?;
        let location = &self.entries[index].location;
        if matches!(location, Location::AppleKeychain { .. })
            && !self.hidden_apple.iter().any(|v| v.same_vault(location))
        {
            if self.hidden_apple.len() >= 256 {
                return Err(invalid(
                    "Refresh Apple vaults before removing another registration",
                ));
            }
            self.hidden_apple.push(location.clone());
        }
        self.entries.remove(index);
        self.selected = self.selected.filter(|&selected| selected != id);
        self.startup = self.startup.filter(|&startup| startup != id);
        Ok(())
    }
    pub fn add(&mut self, name: String, location: Location) -> io::Result<Uuid> {
        if let Location::Kdbx { path, .. } = &location {
            if self
                .entries
                .iter()
                .any(|e| matches!(&e.location, Location::Kdbx { path: known, .. } if known == path))
            {
                return Err(invalid(
                    "File already in catalog. Select or locate the known vault",
                ));
            }
        }
        let id = Uuid::new_v4();
        let mut candidate = self.clone();
        candidate.hidden_apple.retain(|v| !v.same_vault(&location));
        candidate.entries.push(Entry { id, name, location });
        candidate.selected = Some(id);
        candidate.validate()?;
        *self = candidate;
        Ok(id)
    }

    pub fn relocate(&mut self, id: Uuid, destination: &Path) -> io::Result<()> {
        let path = destination.canonicalize()?;
        if self.entries.iter().any(|e| {
            e.id != id
                && matches!(&e.location, Location::Kdbx { path: known, .. } if *known == path)
        }) {
            return Err(invalid("That file belongs to another catalog entry"));
        }
        let entry = self
            .entries
            .iter_mut()
            .find(|entry| entry.id == id)
            .ok_or_else(|| invalid("Choose an existing catalog entry"))?;
        let Location::Kdbx {
            path: old,
            writable_digest,
        } = &mut entry.location
        else {
            return Err(invalid(
                "Apple Keychain is selected by vault UUID and signed account",
            ));
        };
        let bytes = files::read(&path, crate::kdbx::MAX_FILE)?;
        if writable_digest.as_ref() != Some(&files::digest(&bytes)) {
            return Err(invalid("That file differs from the last saved vault. Original location retained; inspect the conflict in a compatible app"));
        }
        *old = path;
        Ok(())
    }
}
pub struct Store {
    path: PathBuf,
    original: Option<Vec<u8>>,
    pub catalog: Catalog,
}
impl Store {
    #[cfg(windows)]
    pub fn agent_pause(&self) -> Option<Uuid> {
        self.catalog.pause_revision()
    }

    /// A second pause cancels any pending review without expanding the set of
    /// registrations that can authorize resume.
    #[cfg(windows)]
    pub fn pause_agents(&mut self) -> io::Result<()> {
        let registrations = match &self.catalog.windows_agent_pause {
            Some(previous) => previous.registrations.clone(),
            None => {
                let mut ids: Vec<_> = self
                    .catalog
                    .entries
                    .iter()
                    .filter(|e| matches!(e.location, Location::Kdbx { .. }))
                    .map(|e| e.id)
                    .collect();
                ids.sort_unstable();
                ids
            }
        };
        self.set_pause(
            Some(Pause {
                revision: Uuid::new_v4(),
                registrations,
            }),
            || true,
        )
    }

    /// If the catalog was empty, or the last original registration has been
    /// removed, no original sharing window can still satisfy its binding.
    #[cfg(windows)]
    pub fn can_resume_agents(&self, vault: Uuid) -> bool {
        self.catalog
            .windows_agent_pause
            .as_ref()
            .is_some_and(|pause| {
                let prior = |id| pause.registrations.binary_search(&id).is_ok();
                prior(vault) || !self.catalog.entries.iter().any(|e| prior(e.id))
            })
    }

    #[cfg(windows)]
    pub fn resume_agents(
        &mut self,
        vault: Uuid,
        session: &crate::kdbx::Session,
        expected: Uuid,
        current: impl Fn() -> bool,
    ) -> io::Result<()> {
        if self.agent_pause() != Some(expected) || !self.can_resume_agents(vault) || !current() {
            return Err(invalid("Review the current agent pause"));
        }
        let access = self.access(vault, session)?;
        access.owner_read(session, "authentication", None, || {
            self.set_pause(None, current)
        })
    }

    #[cfg(windows)]
    fn set_pause(&mut self, value: Option<Pause>, current: impl Fn() -> bool) -> io::Result<()> {
        let _guard = self.lock_current()?;
        // A settings action must never persist unrelated pending catalog edits.
        let original = self
            .original
            .as_ref()
            .map(|bytes| serde_json::from_slice::<Catalog>(bytes))
            .transpose()?
            .unwrap_or_default();
        if self.catalog != original || !current() {
            return Err(invalid("Save catalog edits before changing agent access"));
        }
        self.catalog.windows_agent_pause = value;
        self.persist().inspect_err(|_| self.catalog = original)
    }

    pub fn open(directory: &Path) -> io::Result<Self> {
        files::private_dir(directory)?;
        let path = directory.join("vault-catalog.json");
        let original = match files::read(&path, 1024 * 1024) {
            Ok(v) => Some(v),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        let catalog: Catalog = original
            .as_ref()
            .map(|v| {
                serde_json::from_slice(v).map_err(|_| {
                    invalid(
                        "Cannot read catalog; preserve it and retry, no replacement was created",
                    )
                })
            })
            .transpose()?
            .unwrap_or_default();
        catalog.validate()?;
        Ok(Self {
            path,
            original,
            catalog,
        })
    }
    /// Bind device-local permissions to an explicitly unlocked catalog entry.
    pub fn access(
        &self,
        id: Uuid,
        session: &crate::kdbx::Session,
    ) -> io::Result<crate::access::Access> {
        let _guard = self.lock_current()?;
        let entry = self.catalog.entries.iter().find(|entry| entry.id == id);
        if !matches!(entry.map(|e| &e.location), Some(Location::Kdbx { path, .. }) if path == session.path())
        {
            return Err(invalid(
                "Select and unlock the catalog vault before managing access",
            ));
        }
        session.unchanged()?;
        crate::access::Access::open(self.path.clone(), id, session)
    }

    pub fn save(&mut self) -> io::Result<()> {
        self.catalog.validate()?;
        let _guard = self.lock_current()?;
        self.persist()
    }

    /// Hold the catalog lock across creation and registration. A stale selection
    /// must fail before a new encrypted file is created on disk.
    pub fn create_kdbx(
        &mut self,
        name: String,
        path: PathBuf,
        key: crate::kdbx::DatabaseKey,
    ) -> io::Result<Uuid> {
        let mut next = self.catalog.clone();
        let id = next.add(
            name.clone(),
            Location::Kdbx {
                path: path.clone(),
                writable_digest: None,
            },
        )?;
        let _guard = self.lock_current()?;
        let receipt = crate::kdbx::Session::create(&path, &name, key)?.fingerprint();
        if let Location::Kdbx {
            writable_digest, ..
        } = &mut next.entries.last_mut().unwrap().location
        {
            *writable_digest = Some(receipt);
        }
        self.catalog = next;
        self.persist().map_err(|_| io::Error::other("Vault created, but catalog registration could not be confirmed. Keep the file and its unlock factors. Choose Open a KeePass file to locate it."))?;
        Ok(id)
    }

    /// Restore a selected backup or conflict copy into a new file and catalog entry.
    pub fn restore_kdbx(
        &mut self,
        name: String,
        backup: &Path,
        destination: PathBuf,
        key: crate::kdbx::DatabaseKey,
    ) -> io::Result<Uuid> {
        let backup = crate::kdbx::RecoverySource::open(backup)?;
        let session = crate::kdbx::Session::open(backup.path(), key, None)?;
        self.register_recovery(name, &session, destination, || Ok(()))
    }

    /// A local version may have different unlock factors. Keep the exact
    /// authenticated session through staging instead of reopening its path.
    #[cfg(windows)]
    pub fn restore_local_version(
        &mut self,
        vault: Uuid,
        active: &crate::kdbx::Session,
        version: &crate::kdbx::Session,
        destination: PathBuf,
        current: impl Fn() -> bool,
    ) -> io::Result<Uuid> {
        let name = destination
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or_else(|| invalid("Choose a filename"))?
            .to_owned();
        let access = self.access(vault, active)?;
        let check = || {
            version.unchanged()?;
            if active.root_id() != version.root_id()
                || !access.versions(active)?.iter().any(|p| p == version.path())
                || !current()
            {
                return Err(invalid("Select a current recovery copy of this vault"));
            }
            Ok(())
        };
        access.owner_read(active, "backup", None, || {
            check()?;
            self.register_recovery(name, version, destination, check)
        })
    }

    fn register_recovery(
        &mut self,
        name: String,
        session: &crate::kdbx::Session,
        destination: PathBuf,
        check: impl Fn() -> io::Result<()>,
    ) -> io::Result<Uuid> {
        let mut candidate = self.catalog.clone();
        let id = candidate.add(
            name,
            Location::Kdbx {
                path: destination.clone(),
                writable_digest: Some(session.fingerprint()),
            },
        )?;
        let _guard = self.lock_current()?;
        session.restore_checked(&destination, check)?;
        self.catalog = candidate;
        self.persist().map_err(|_| io::Error::other("The restored file was verified. Catalog registration failed. Use Open at the selected destination."))?;
        Ok(id)
    }

    pub fn create_file(
        &mut self,
        vault: Uuid,
        session: crate::kdbx::Session,
        file: crate::kdbx::FileImport,
    ) -> io::Result<Uuid> {
        let id = Uuid::new_v4();
        self.update_record(vault, session, id, "record.create", |db| {
            if db.has_duplicate(&file.draft)? {
                return Err(invalid(
                    "An item of this type already has that title. Choose another title.",
                ));
            }
            file.insert(db, id)
        })
    }

    pub fn create_record(
        &mut self,
        vault: Uuid,
        session: crate::kdbx::Session,
        record: &chain_engine::record::Interchange,
        allow_duplicate: bool,
    ) -> io::Result<Uuid> {
        let id = Uuid::new_v4();
        self.update_record(vault, session, id, "record.create", |db| {
            if !allow_duplicate && db.has_duplicate(record)? {
                return Err(invalid("An item of this type already has that title. Review it before adding a duplicate."));
            }
            db.insert_record(id, record)
        })
    }

    /// Keep edit evidence in this device's history. An unfinished attempt
    /// needs reconciliation if the file or catalog write was interrupted.
    pub fn edit_password(
        &mut self,
        vault: Uuid,
        session: crate::kdbx::Session,
        record: Uuid,
        expected: &str,
        password: &str,
    ) -> io::Result<()> {
        self.update_record(vault, session, record, "record.password.edit", |db| {
            db.set_password(record, expected, password).map(drop)
        })
    }

    pub fn edit_field(
        &mut self,
        vault: Uuid,
        session: crate::kdbx::Session,
        record: Uuid,
        expected: &str,
        field: &str,
        value: &str,
    ) -> io::Result<String> {
        use chain_engine::record::{edit::Mutation, Map};
        self.update_record(vault, session, record, "record.edit", |db| {
            if db.record(record)?.field(field).is_none() {
                return Err(invalid("Choose an existing field from the reviewed item"));
            }
            db.edit(
                record,
                expected,
                Mutation::Fields {
                    values: Map(vec![(field.to_owned(), value.to_owned())]),
                    label: None,
                },
            )
        })
    }

    pub fn update_group(
        &mut self,
        vault: Uuid,
        session: crate::kdbx::Session,
        change: crate::kdbx::GroupChange,
    ) -> io::Result<Uuid> {
        use crate::kdbx::GroupChange::*;
        let (id, operation) = match &change {
            Create { id, .. } => (*id, "group.create"),
            Rename { id, .. } => (*id, "group.rename"),
            Assign { entry, .. } => (*entry, "record.move"),
            RemoveEmpty { id } => (*id, "group.delete"),
        };
        self.update_record(vault, session, id, operation, |db| {
            db.change_group(change)?;
            Ok(id)
        })
    }

    pub fn update_record<T>(
        &mut self,
        vault: Uuid,
        session: crate::kdbx::Session,
        record: Uuid,
        operation: &'static str,
        change: impl FnOnce(&mut crate::kdbx::Session) -> io::Result<T>,
    ) -> io::Result<T> {
        self.audited_edit(vault, session, record, operation, None, change)
    }

    pub fn change_factors(
        &mut self,
        vault: Uuid,
        session: crate::kdbx::Session,
        new_key: crate::kdbx::DatabaseKey,
    ) -> io::Result<()> {
        let root = session.root_id();
        self.audited_edit(
            vault,
            session,
            root,
            "database.factors",
            Some(new_key),
            |_| Ok(()),
        )
    }
    pub fn import_csv(
        &mut self,
        vault: Uuid,
        session: crate::kdbx::Session,
        source: &Path,
        format: chain_engine::record::csv::Format,
        expected: &str,
    ) -> io::Result<usize> {
        let root = session.root_id();
        self.update_record(vault, session, root, "database.import", |session| {
            session.apply_csv(source, format, expected)
        })
    }

    fn audited_edit<T>(
        &mut self,
        vault: Uuid,
        mut session: crate::kdbx::Session,
        record: Uuid,
        operation: &'static str,
        new_key: Option<crate::kdbx::DatabaseKey>,
        change: impl FnOnce(&mut crate::kdbx::Session) -> io::Result<T>,
    ) -> io::Result<T> {
        let access = crate::access::Access::open(self.path.clone(), vault, &session)?;
        let request = Uuid::new_v4();
        let path = self
            .path
            .with_file_name("edit-audit")
            .join(format!("{request}.json"));
        let receipt = |status: &str| {
            if access.encrypted_history() {
                #[cfg(windows)]
                let edit = chain_audit::Edit::parse(operation)
                    .ok_or_else(|| invalid("Unknown edit operation"))?;
                #[cfg(not(windows))]
                let action = match operation {
                    "record.create" | "group.create" => "create",
                    "group.delete" | "trash.purge" => "delete",
                    "credentialImport" | "database.import" => "credentialImport",
                    _ => "update",
                };
                let outcome = match status {
                    "started" => "started",
                    "saved" => "succeeded",
                    _ => "failed",
                };
                #[cfg(windows)]
                return access.receipt_with_context(
                    "human",
                    edit.operation(),
                    Some(record),
                    outcome,
                    request,
                    crate::access::ReceiptContext::Edit(edit),
                );
                #[cfg(not(windows))]
                return access.receipt("human", action, Some(record), outcome, request);
            }
            let time = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(io::Error::other)?
                .as_secs();
            let bytes = serde_json::to_vec(
                &serde_json::json!({"version":1,"operation":operation,"vault":vault,"record":record,"status":status,"time":time}),
            )?;
            if status == "started" {
                return files::new_receipt(&path, &bytes);
            }
            files::stage(&path, &bytes)?
                .persist(&path)
                .map_err(|e| e.error)?;
            files::sync_parent(&path)
        };
        receipt("started")?;
        let result = match change(&mut session) {
            Ok(result) => result,
            Err(error) => {
                receipt("rejected")?;
                return Err(error);
            }
        };
        // Leave an unfinished attempt if the save outcome is uncertain.
        self.save_with_access(vault, &mut session, new_key, &access)?;
        receipt("saved").map_err(|_| {
            io::Error::other(
                "Vault saved locally but audit completion failed. Inspect before another edit.",
            )
        })?;
        Ok(result)
    }

    /// Keep a file edit and its catalog receipt in order across cooperating processes.
    /// Another terminal is free to change selection between unlock and save.
    pub fn save_kdbx(
        &mut self,
        id: Uuid,
        session: &mut crate::kdbx::Session,
        new_key: Option<crate::kdbx::DatabaseKey>,
    ) -> io::Result<()> {
        let access = crate::access::Access::open(self.path.clone(), id, session)?;
        self.save_with_access(id, session, new_key, &access)
    }

    fn save_with_access(
        &mut self,
        id: Uuid,
        session: &mut crate::kdbx::Session,
        new_key: Option<crate::kdbx::DatabaseKey>,
        access: &crate::access::Access,
    ) -> io::Result<()> {
        let _guard = files::lock(&self.path.with_extension("lock"))?;
        let mut latest = Self::open(
            self.path
                .parent()
                .ok_or_else(|| invalid("Missing catalog directory"))?,
        )?;
        let entry = latest
            .catalog
            .entries
            .iter_mut()
            .find(|entry| entry.id == id)
            .ok_or_else(|| invalid("Vault removed from catalog. Reopen it before editing"))?;
        let Location::Kdbx {
            path,
            writable_digest,
        } = &mut entry.location
        else {
            return Err(invalid("Selected vault backend changed. Reopen the vault"));
        };
        if path != session.path() || writable_digest.as_deref() != session.catalog_receipt() {
            return Err(invalid(
                "Vault changed in another session. Reopen it before editing",
            ));
        }
        access.persist_edit(session, new_key)?;
        *writable_digest = session.catalog_receipt().map(str::to_owned);
        latest.persist().map_err(|_| io::Error::other("Vault saved locally, but its catalog receipt could not be confirmed. Reopen the file and check the record before editing again."))?;
        *self = latest;
        Ok(())
    }

    // DocumentEdit holds the catalog lock from before installation through this confirmation.
    pub(crate) fn confirm_document_save(
        &mut self,
        id: Uuid,
        source: &Path,
        digest: String,
    ) -> io::Result<()> {
        let entry = self
            .catalog
            .entries
            .iter_mut()
            .find(|e| e.id == id)
            .ok_or_else(|| invalid("Unknown vault"))?;
        match &mut entry.location {
            Location::Kdbx {
                path,
                writable_digest,
            } if path == source => *writable_digest = Some(digest),
            _ => return Err(invalid("Vault location changed")),
        }
        self.persist()
    }

    pub(crate) fn lock_current(&self) -> io::Result<std::fs::File> {
        let guard = files::lock(&self.path.with_extension("lock"))?;
        let current = match files::read(&self.path, 1024 * 1024) {
            Ok(v) => Some(v),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        if current != self.original {
            return Err(invalid(
                "Catalog changed in another process; reload before saving",
            ));
        }
        Ok(guard)
    }

    fn persist(&mut self) -> io::Result<()> {
        let bytes =
            serde_json::to_vec_pretty(&self.catalog).map_err(|_| invalid("Invalid catalog"))?;
        if bytes.len() > 1024 * 1024 {
            return Err(invalid("Vault catalog exceeds 1 MiB"));
        }
        let staged = files::stage(&self.path, &bytes)?;
        if self.original.is_none() {
            staged.persist_noclobber(&self.path).map_err(|e| e.error)?;
        } else {
            staged.persist(&self.path).map_err(|e| e.error)?;
        }
        files::sync_parent(&self.path)?;
        self.original = Some(bytes);
        Ok(())
    }
}

/// Terminal preferences live beside the catalog. Callers cannot supply a path
/// or use a preference update to replace a vault or its registration.
#[cfg(windows)]
#[derive(Clone, Copy)]
pub enum TerminalPreference {
    Idle,
    Appearance,
}

#[cfg(windows)]
impl TerminalPreference {
    fn name(self) -> &'static str {
        match self {
            Self::Idle => "terminal-idle.json",
            Self::Appearance => "terminal-appearance.json",
        }
    }

    pub fn read(self) -> io::Result<Vec<u8>> {
        self.read_in(&default_directory()?)
    }

    fn read_in(self, home: &Path) -> io::Result<Vec<u8>> {
        chain_windows::private(home)?;
        files::read_private(&home.join(self.name()), 1024)
    }

    pub fn save(self, bytes: &[u8]) -> io::Result<()> {
        self.save_in(&default_directory()?, bytes)
    }

    fn save_in(self, home: &Path, bytes: &[u8]) -> io::Result<()> {
        if bytes.len() > 1024 {
            return Err(invalid("Terminal preference exceeds 1 KiB"));
        }
        files::private_dir(home)?;
        let path = home.join(self.name());
        let staged = files::stage(&path, bytes)?;
        files::require_private(staged.as_file())?;
        match files::read_private(&path, 1024) {
            Ok(_) => staged.persist(&path),
            Err(e) if e.kind() == io::ErrorKind::NotFound => staged.persist_noclobber(&path),
            Err(e) => return Err(e),
        }
        .map(drop)
        .map_err(|e| e.error)
    }
}

#[cfg(all(windows, test))]
#[test]
fn terminal_preferences_refuse_linked_and_oversized_files() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("device");
    let pref = TerminalPreference::Idle;
    let path = home.join(pref.name());
    pref.save_in(&home, b"60").unwrap();
    assert!(pref.save_in(&home, &[0; 1025]).is_err());
    assert_eq!(pref.read_in(&home).unwrap(), b"60");
    let link = root.path().join("linked");
    std::fs::hard_link(&path, &link).unwrap();
    assert!(pref.read_in(&home).is_err());
    assert!(pref.save_in(&home, b"300").is_err());
    assert_eq!(std::fs::read(&link).unwrap(), b"60");
    std::fs::remove_file(&link).unwrap();
    std::fs::write(&path, [0; 1025]).unwrap();
    assert!(pref.read_in(&home).is_err());
    assert!(pref.save_in(&home, b"300").is_err());
    assert_eq!(std::fs::metadata(&path).unwrap().len(), 1025);
}

pub fn default_directory() -> io::Result<PathBuf> {
    if let Some(v) = std::env::var_os("CHAIN_HOME") {
        let p = PathBuf::from(v);
        if p.is_absolute() {
            return Ok(p);
        }
        return Err(invalid("CHAIN_HOME must be absolute"));
    }
    #[cfg(target_os = "macos")]
    let path =
        PathBuf::from(std::env::var_os("HOME").ok_or_else(|| invalid("Missing home directory"))?)
            .join("Library/Application Support/Chain");
    #[cfg(target_os = "windows")]
    let path = PathBuf::from(
        std::env::var_os("LOCALAPPDATA")
            .ok_or_else(|| invalid("Missing local app data directory"))?,
    )
    .join("Chain");
    #[cfg(all(unix, not(target_os = "macos")))]
    let path = xdg_directory(std::env::var_os("XDG_DATA_HOME"), std::env::var_os("HOME"))?;
    if !path.is_absolute() {
        return Err(invalid("Catalog directory must be absolute"));
    }
    Ok(path)
}

#[cfg(all(unix, any(test, not(target_os = "macos"))))]
fn xdg_directory(
    data: Option<std::ffi::OsString>,
    home: Option<std::ffi::OsString>,
) -> io::Result<PathBuf> {
    // Headless launchers can provide XDG_DATA_HOME without a login HOME.
    // XDG requires ignoring empty and relative base directories.
    let base = data
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| {
            home.map(PathBuf::from)
                .filter(|path| path.is_absolute())
                .map(|path| path.join(".local/share"))
        })
        .ok_or_else(|| invalid("Set an absolute XDG_DATA_HOME or HOME"))?;
    Ok(base.join("chain"))
}

#[cfg(all(test, unix))]
#[test]
fn xdg_catalog_is_independent_of_the_working_directory() {
    assert_eq!(
        xdg_directory(Some("/data".into()), None).unwrap(),
        Path::new("/data/chain")
    );
    for data in [None, Some("".into()), Some("relative".into())] {
        assert_eq!(
            xdg_directory(data, Some("/home/test".into())).unwrap(),
            Path::new("/home/test/.local/share/chain")
        );
    }
    assert!(xdg_directory(None, Some("relative".into())).is_err());
}
