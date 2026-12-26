//! Chain's local Windows logins. Only UUIDs in this catalog can become WinCred targets.
//! Generic credentials are available to other processes in the same Windows account.
mod wincred;
use crate::{files, invalid};
use chain_engine::{
    policy::Category,
    record::{self, edit, lifecycle, Item, StoragePolicy},
};
use serde_json::json;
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
        let entries = ids(&root(home)?)?;
        for id in &entries {
            Self::open(home, *id)?;
        }
        Ok(entries)
    }
    pub fn open(home: &Path, id: Uuid) -> io::Result<Self> {
        let dir = root(home)?.join(id.to_string());
        chain_windows::private(&dir)?;
        chain_windows::private(&dir.join("items"))?;
        Ok(Self { dir, id })
    }
    fn marker(&self, id: Uuid) -> PathBuf {
        self.dir.join("items").join(id.to_string())
    }
    fn load(&self, id: Uuid, expected: Option<&str>) -> io::Result<Login> {
        if files::read_private(&self.marker(id), 16)? != self.id.as_bytes() {
            return Err(bad());
        }
        let bytes = wincred::read(self.id, id)?.ok_or_else(uncertain)?;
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
        agent: Option<&str>,
        field: Option<&str>,
        run: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<T> {
        let _lock = files::lock(&self.dir.join("vault.lock"))?;
        let request = Uuid::new_v4();
        let receipt = |status: &str| {
            let path = self
                .dir
                .join("history")
                .join(format!("{request}-{status}.json"));
            files::new_receipt(
                &path,
                &serde_json::to_vec(&json!({
                    "request":request.to_string(), "operation":operation, "time":now()?,
                    "item":id.map(|i|i.to_string()), "agent":agent, "field":field, "status":status
                }))?,
            )
        };
        receipt("started")?;
        let result = run();
        receipt(if result.is_ok() {
            "completed"
        } else {
            "failed"
        })
        .map_err(|_| {
            io::Error::other(
                "Could not finish the Windows access receipt. Review the vault before retrying.",
            )
        })?;
        result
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
    fn save(&self, login: Login, new: bool) -> io::Result<Row> {
        let row = login.row()?;
        let mut bytes = login.encode(self.id)?;
        if new {
            let path = self.marker(row.id);
            files::stage(&path, self.id.as_bytes())?
                .persist_noclobber(&path)
                .map_err(|e| e.error)?;
            if wincred::read(self.id, row.id)?.is_some() {
                return Err(uncertain());
            }
        }
        if let Err(error) = wincred::write(self.id, row.id, &mut bytes) {
            if new && matches!(wincred::read(self.id, row.id), Ok(None)) {
                fs::remove_file(self.marker(row.id))?;
                return Err(error);
            }
            return Err(uncertain());
        }
        let saved = wincred::read(self.id, row.id)
            .map_err(|_| uncertain())?
            .ok_or_else(uncertain)?;
        if saved.as_slice() != bytes.as_slice() {
            return Err(uncertain());
        }
        Ok(row)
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
        self.audited("create", Some(id), None, None, || self.save(login, true))
    }
    pub fn change(&self, id: Uuid, expected: &str, change: Change<'_>) -> io::Result<Row> {
        self.audited("update", Some(id), None, None, || {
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
            self.save(Login(next), false)
        })
    }
    pub fn purge(&self, id: Uuid, expected: &str) -> io::Result<()> {
        self.audited("purge", Some(id), None, None, || {
            if !self.load(id, Some(expected))?.row()?.deleted {
                return Err(bad());
            }
            wincred::delete(self.id, id)?;
            if wincred::read(self.id, id)
                .map_err(|_| uncertain())?
                .is_some()
            {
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
        let row = self.load(id, Some(expected))?.row()?;
        if row.deleted {
            return Err(bad());
        }
        Ok(row)
    }
    pub fn field(
        &self,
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
        self.audited("read", Some(id), agent, Some(field), || {
            let login = self.load(id, Some(expected))?;
            if login.row()?.deleted {
                return Err(bad());
            }
            Ok(Zeroizing::new(
                login.0.field(field).ok_or_else(bad)?.to_owned(),
            ))
        })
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
