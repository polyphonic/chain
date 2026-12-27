//! Chain's local Windows logins. Only UUIDs in this catalog can become WinCred targets.
//! Generic credentials are available to other processes in the same Windows account.
mod names;
mod wincred;
use crate::{files, invalid};
use chain_audit::{Action, Details, Edit};
use chain_engine::{
    authz::{AuditEvent, AuditQuery},
    policy::Category,
    record::{self, edit, lifecycle, Item, StoragePolicy},
};
use std::{
    fs, io,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

fn now() -> io::Result<f64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs_f64())
}
fn bad() -> io::Error {
    invalid("Invalid Windows login or catalog entry")
}
fn stale() -> io::Error {
    invalid("Login changed. Review its current revision and try again.")
}
fn uncertain() -> io::Error {
    io::Error::other("Could not verify the Windows login change. Reopen the vault before retrying.")
}
fn root(home: &Path) -> io::Result<PathBuf> {
    if !home.is_absolute() {
        return Err(bad());
    }
    files::private_dir(home)?;
    let dir = home.join("Windows Logins");
    files::private_dir(&dir)?;
    Ok(dir)
}
fn ids(dir: &Path) -> io::Result<Vec<Uuid>> {
    let mut rows = Vec::new();
    for e in fs::read_dir(dir)? {
        let e = e?;
        let name = e.file_name().into_string().map_err(|_| bad())?;
        let id = Uuid::parse_str(&name).map_err(|_| bad())?;
        if id.to_string() != name || id.is_nil() {
            return Err(bad());
        }
        rows.push(id);
    }
    rows.sort_unstable();
    Ok(rows)
}

pub struct Vault {
    dir: PathBuf,
    history: crate::activity::History,
    pub id: Uuid,
}
#[derive(Clone)]
pub struct Row {
    pub id: Uuid,
    pub label: String,
    pub revision: String,
    pub favorite: bool,
    pub deleted: bool,
}
pub enum Change<'a> {
    Label(&'a str),
    Username(&'a str),
    Password(&'a str),
    Favorite(bool),
    Trash,
    Restore,
}

/// The broker can record a later cancellation against the original, audited
/// agent request without receiving the history key or a generic append API.
pub struct PendingRead {
    vault: Uuid,
    item: Uuid,
    request: Uuid,
    field: String,
    agent: String,
}

// Minimize the lifetime of decoded password and username buffers.
struct Login(Item);
impl Drop for Login {
    fn drop(&mut self) {
        for (_, value) in &mut self.0.fields.0 {
            value.zeroize();
        }
    }
}
impl Login {
    fn row(&self) -> io::Result<Row> {
        let s = &self.0.summary;
        let deleted = s.category == Category::Deleted;
        Ok(Row {
            id: Uuid::parse_str(&s.id).map_err(|_| bad())?,
            label: s.label.clone(),
            revision: s.revision_token(),
            favorite: !deleted && record::is_favorite(&self.0).map_err(|_| bad())?,
            deleted,
        })
    }
    fn encode(&self, vault: Uuid) -> io::Result<Zeroizing<Vec<u8>>> {
        let json = Zeroizing::new(self.0.encode());
        let mut bytes = Zeroizing::new(Vec::with_capacity(16 + json.len()));
        bytes.extend_from_slice(vault.as_bytes());
        bytes.extend_from_slice(json.as_bytes());
        wincred::check_size(bytes.len())?;
        Ok(bytes)
    }
}
impl Vault {
    pub fn create(home: &Path) -> io::Result<Self> {
        let id = Uuid::new_v4();
        let dir = root(home)?.join(id.to_string());
        fs::create_dir(&dir)?;
        chain_windows::private(&dir)?;
        fs::create_dir(dir.join("items"))?;
        Self::open(home, id)
    }
    pub fn vaults(home: &Path) -> io::Result<Vec<Uuid>> {
        let root = root(home)?;
        let entries = ids(&root)?;
        for id in &entries {
            let dir = root.join(id.to_string());
            chain_windows::private(&dir)?;
            chain_windows::private(&dir.join("items"))?;
        }
        Ok(entries)
    }
    pub fn open(home: &Path, id: Uuid) -> io::Result<Self> {
        let dir = root(home)?.join(id.to_string());
        chain_windows::private(&dir)?;
        chain_windows::private(&dir.join("items"))?;
        let history = crate::activity::History::windows(home, &dir, id)?;
        Ok(Self { dir, id, history })
    }
    fn marker(&self, id: Uuid) -> PathBuf {
        self.dir.join("items").join(id.to_string())
    }
    fn load(&self, id: Uuid, expected: Option<&str>) -> io::Result<Login> {
        let bytes = wincred::read(&self.resolve(id)?)?.ok_or_else(uncertain)?;
        let body = bytes.strip_prefix(self.id.as_bytes()).ok_or_else(bad)?;
        let login = Login(Item::decode(body).map_err(|_| bad())?);
        let item = &login.0;
        if item.summary.id != id.to_string().to_ascii_uppercase()
            || item.summary.revision.is_none()
            || item.storage_policy() != StoragePolicy::LocalOnly
            || !matches!(
                item.summary.category,
                Category::Password | Category::Deleted
            )
        {
            return Err(bad());
        }
        item.validate_restored().map_err(|_| bad())?;
        if item.summary.category == Category::Password {
            item.validate_mutation().map_err(|_| bad())?;
        }
        if expected.is_some_and(|e| e != item.summary.revision_token()) {
            return Err(stale());
        }
        Ok(login)
    }
    fn audited<T>(
        &self,
        operation: &'static str,
        id: Option<Uuid>,
        action: Option<Edit>,
        read: Option<(Option<&str>, &str)>,
        run: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<T> {
        self.with_request(Uuid::new_v4(), operation, id, action, read, run)
    }
    fn with_request<T>(
        &self,
        request: Uuid,
        operation: &'static str,
        id: Option<Uuid>,
        action: Option<Edit>,
        read: Option<(Option<&str>, &str)>,
        run: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<T> {
        let _lock = files::lock(&self.dir.join("vault.lock"))?;
        let receipt = |outcome: &str| {
            let event = AuditEvent {
                id: Uuid::new_v4().to_string(),
                request_id: request.to_string(),
                operation: operation.into(),
                time: now()?,
                item_id: id.map(|id| id.to_string()),
                actor: read
                    .and_then(|(a, _)| a)
                    .map_or_else(|| "human".into(), |a| format!("agent:{a}")),
                outcome: outcome.into(),
            };
            let mut details = Details::for_event(&event);
            if let Some(action) = action {
                details.action = Action::Edit(action);
            }
            if let Some((_, field)) = read {
                details.fields.push(field.into());
            }
            self.history.append(&event, &details)
        };
        receipt("started")?;
        let result = run();
        receipt(match &result {
            Ok(_) => "succeeded",
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => "denied",
            Err(_) => "failed",
        })
        .map_err(|_| {
            io::Error::other(
                "Could not finish the Windows access receipt. Review the vault before retrying.",
            )
        })?;
        result
    }
    pub fn activity(&self) -> io::Result<crate::activity::Snapshot> {
        self.query_activity(&AuditQuery {
            limit: 10_000,
            ..Default::default()
        })
    }
    pub fn query_activity(&self, query: &AuditQuery) -> io::Result<crate::activity::Snapshot> {
        self.audited("audit", None, None, None, || {
            self.history.snapshot(query, None)
        })
    }
    pub fn activity_page(
        &self,
        before: Option<crate::activity::Cursor>,
    ) -> io::Result<crate::activity::Snapshot> {
        self.audited("audit", None, None, None, || {
            self.history.snapshot(
                &AuditQuery {
                    limit: 100,
                    ..Default::default()
                },
                before,
            )
        })
    }
    pub fn recent_activity(&self) -> io::Result<Vec<AuditEvent>> {
        self.audited("audit", None, None, None, || self.history.events(None))
    }
    pub fn list(&self, trash: bool, search: Option<&str>) -> io::Result<Vec<Row>> {
        self.rows(Some(trash), search)
    }
    /// One audited snapshot for a desktop library with local view filters.
    pub fn library(&self) -> io::Result<Vec<Row>> {
        self.rows(None, None)
    }
    fn rows(&self, trash: Option<bool>, search: Option<&str>) -> io::Result<Vec<Row>> {
        if let Some(q) = search {
            record::search::validate(q).map_err(|_| bad())?;
        }
        self.audited("list", None, None, None, || {
            let mut rows = Vec::new();
            for id in ids(&self.dir.join("items"))? {
                let login = self.load(id, None)?;
                let row = login.row()?;
                if trash.is_none_or(|deleted| row.deleted == deleted)
                    && search.is_none_or(|q| record::search::matches(&login.0, q).unwrap_or(false))
                {
                    rows.push(row);
                }
            }
            rows.sort_by_cached_key(|r| (!r.favorite, r.label.to_lowercase()));
            Ok(rows)
        })
    }
    pub fn add(&self, title: &str, username: &str, password: &str) -> io::Result<Row> {
        let id = Uuid::new_v4();
        let mut draft = crate::kdbx::Session::login_record(title, username, password)?;
        draft.version = 4;
        draft.storage_policy = StoragePolicy::LocalOnly;
        let item = draft.item(&id.to_string(), &Uuid::new_v4().to_string(), now()?);
        for (_, value) in &mut draft.fields.0 {
            value.zeroize();
        }
        let login = Login(item.map_err(|_| bad())?);
        login.0.validate_mutation().map_err(|_| bad())?;
        self.audited("create", Some(id), None, None, || self.save(login, None))
    }
    pub fn change(&self, id: Uuid, expected: &str, change: Change<'_>) -> io::Result<Row> {
        let action = match change {
            Change::Label(_) => Edit::Edit,
            Change::Username(_) => Edit::Username,
            Change::Password(_) => Edit::Password,
            Change::Favorite(true) => Edit::AddFavorite,
            Change::Favorite(false) => Edit::RemoveFavorite,
            Change::Trash => Edit::Trash,
            Change::Restore => Edit::Restore,
        };
        self.audited("update", Some(id), Some(action), None, || {
            let old = self.load(id, Some(expected))?;
            let revision = Uuid::new_v4().to_string();
            let time = now()?;
            let apply = |action| lifecycle::prepare(&old.0, expected, &revision, time, action);
            let edit = |mutation| edit::prepare(&old.0, Some(expected), mutation, &revision, time);
            let next = match change {
                Change::Label(label) => edit(edit::Mutation::Fields {
                    values: record::Map::default(),
                    label: Some(label),
                }),
                Change::Username(value) => edit(edit::Mutation::Fields {
                    values: record::Map(vec![("username".into(), value.into())]),
                    label: None,
                }),
                Change::Password(value) => edit(edit::Mutation::Password(value)),
                Change::Favorite(v) => apply(lifecycle::Action::Favorite(v)),
                Change::Trash => apply(lifecycle::Action::Trash),
                Change::Restore => apply(lifecycle::Action::Restore),
            }
            .map_err(|_| bad())?;
            self.save(Login(next), Some(&old))
        })
    }
    pub fn purge(&self, id: Uuid, expected: &str) -> io::Result<()> {
        self.audited("delete", Some(id), Some(Edit::Purge), None, || {
            if !self.load(id, Some(expected))?.row()?.deleted {
                return Err(bad());
            }
            let target = self.resolve(id)?;
            wincred::delete(&target)?;
            if wincred::read(&target).map_err(|_| uncertain())?.is_some() {
                return Err(uncertain());
            }
            fs::remove_file(self.marker(id)).map_err(|_| uncertain())
        })
    }
    /// Only one owner window may serve a given vault and launcher at a time.
    pub fn lock_window(&self, agent: &str) -> io::Result<fs::File> {
        if !chain_engine::policy::valid_agent(agent.as_bytes()) {
            return Err(bad());
        }
        files::lock(
            &self
                .dir
                .join(format!("{}.window.lock", files::digest(agent.as_bytes()))),
        )
    }
    pub fn current(&self, id: Uuid, expected: &str) -> io::Result<Row> {
        let _lock = files::lock(&self.dir.join("vault.lock"))?;
        self.history.check_binding()?;
        let row = self.load(id, Some(expected))?.row()?;
        if row.deleted {
            return Err(bad());
        }
        Ok(row)
    }
    /// Log a refused sharing request without persisting caller-supplied text
    /// or trying to resolve the requested credential.
    pub fn denied_read(&self, id: Uuid, agent: &str, field: &str) -> io::Result<()> {
        if !chain_engine::policy::valid_agent(agent.as_bytes()) {
            return Err(bad());
        }
        let request_id = Uuid::new_v4().to_string();
        for outcome in ["started", "denied"] {
            let event = AuditEvent {
                id: Uuid::new_v4().to_string(),
                request_id: request_id.clone(),
                time: now()?,
                actor: format!("agent:{agent}"),
                operation: "read".into(),
                outcome: outcome.into(),
                item_id: Some(id.to_string()),
            };
            let mut details = Details::for_event(&event);
            if matches!(field, "username" | "password") {
                details.fields.push(field.into());
            }
            self.history.append(&event, &details)?;
        }
        Ok(())
    }
    pub fn field(
        &self,
        id: Uuid,
        expected: &str,
        field: &str,
        agent: Option<&str>,
    ) -> io::Result<Zeroizing<String>> {
        self.read_field(Uuid::new_v4(), id, expected, field, agent)
    }
    pub fn shared_field(
        &self,
        id: Uuid,
        expected: &str,
        field: &str,
        agent: &str,
    ) -> io::Result<(Zeroizing<String>, PendingRead)> {
        let request = Uuid::new_v4();
        let value = self.read_field(request, id, expected, field, Some(agent))?;
        Ok((
            value,
            PendingRead {
                vault: self.id,
                item: id,
                request,
                field: field.into(),
                agent: agent.into(),
            },
        ))
    }
    pub fn reject(&self, pending: &PendingRead) -> io::Result<()> {
        if pending.vault != self.id {
            return Err(bad());
        }
        let event = AuditEvent {
            id: Uuid::new_v4().to_string(),
            request_id: pending.request.to_string(),
            time: now()?,
            actor: format!("agent:{}", pending.agent),
            operation: "read".into(),
            outcome: "denied".into(),
            item_id: Some(pending.item.to_string()),
        };
        let mut details = Details::for_event(&event);
        details.fields.push(pending.field.clone());
        self.history.append(&event, &details)
    }
    fn read_field(
        &self,
        request: Uuid,
        id: Uuid,
        expected: &str,
        field: &str,
        agent: Option<&str>,
    ) -> io::Result<Zeroizing<String>> {
        if !matches!(field, "username" | "password")
            || agent.is_some_and(|a| !chain_engine::policy::valid_agent(a.as_bytes()))
        {
            return Err(bad());
        }
        self.with_request(
            request,
            "read",
            Some(id),
            None,
            Some((agent, field)),
            || {
                let login = self.load(id, Some(expected))?;
                if login.row()?.deleted {
                    return Err(bad());
                }
                Ok(Zeroizing::new(
                    login.0.field(field).ok_or_else(bad)?.to_owned(),
                ))
            },
        )
    }
}

/// Use the desktop interop interface; fail closed without an interactive window.
pub fn verify_owner(window: isize, purpose: &str) -> io::Result<()> {
    use windows::{
        core::{factory, HSTRING},
        Security::Credentials::UI::{UserConsentVerificationResult, UserConsentVerifier},
        Win32::{Foundation::HWND, System::WinRT::IUserConsentVerifierInterop},
    };
    use windows_future::IAsyncOperation;
    let denied = || {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Windows Hello unavailable or cancelled",
        )
    };
    if window == 0 {
        return Err(denied());
    }
    let verifier =
        factory::<UserConsentVerifier, IUserConsentVerifierInterop>().map_err(|_| denied())?;
    // SAFETY: an HWND is an opaque OS identifier. Windows verifies the window and owns the prompt.
    let op: IAsyncOperation<UserConsentVerificationResult> = unsafe {
        verifier.RequestVerificationForWindowAsync(HWND(window as _), &HSTRING::from(purpose))
    }
    .map_err(|_| denied())?;
    if op.join().map_err(|_| denied())? != UserConsentVerificationResult::Verified {
        return Err(denied());
    }
    Ok(())
}

pub fn verify_terminal(purpose: &str) -> io::Result<()> {
    // SAFETY: no parameters; a missing console is refused by verify_owner.
    verify_owner(
        unsafe { windows_sys::Win32::System::Console::GetConsoleWindow() } as isize,
        purpose,
    )
}
