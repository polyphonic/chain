use super::{parse_id, valid_outcome, validate, Action, Approval, Details, Error};
use chain_engine::authz::{AuditEvent, AuditQuery};
use rusqlite::{ffi, params, params_from_iter, types::Value, Connection, OpenFlags};
use std::{
    fs, io,
    path::{Path, PathBuf},
    time::Duration,
};
use uuid::Uuid;

const MIB: i64 = 1024 * 1024;
const DEFAULT_LIMIT_MIB: i64 = 512;
const RETAINED_JOURNAL_BYTES: i64 = 4 * 1024 * 1024;

// SQLite enforces this across all write paths on the connection, including
// replication. A database already over budget stays readable at its current size.
pub(super) fn limit_growth(db: &Connection, bytes: i64) -> Result<(), Error> {
    // SQLCipher returns the encrypted page size as text.
    let page = db
        .query_row("PRAGMA cipher_page_size", [], |row| row.get::<_, String>(0))?
        .parse::<i64>()
        .map_err(|_| Error::Unavailable)?;
    let pages = bytes
        .checked_div(page)
        .filter(|n| *n > 0)
        .ok_or(Error::Invalid)?;
    let actual: i64 = db.query_row(&format!("PRAGMA max_page_count={pages}"), [], |row| {
        row.get(0)
    })?;
    if actual > pages
        && actual != db.query_row("PRAGMA page_count", [], |row| row.get::<_, i64>(0))?
    {
        return Err(Error::Unavailable);
    }
    // A reader can pin the live WAL. Limit what remains after a checkpoint,
    // without forcing writers to wait for those readers or dropping receipts.
    let retained: i64 = db.query_row(
        &format!("PRAGMA journal_size_limit={RETAINED_JOURNAL_BYTES}"),
        [],
        |row| row.get(0),
    )?;
    if retained != RETAINED_JOURNAL_BYTES {
        return Err(Error::Unavailable);
    }
    Ok(())
}

const SCHEMA: &str = "
CREATE TABLE scope (singleton INTEGER PRIMARY KEY CHECK(singleton=1), vault BLOB NOT NULL) STRICT;
CREATE TABLE receipts (
    seq INTEGER PRIMARY KEY, id BLOB UNIQUE NOT NULL, at REAL NOT NULL,
    actor TEXT NOT NULL, operation TEXT NOT NULL, item BLOB, outcome TEXT NOT NULL,
    request BLOB NOT NULL, action TEXT NOT NULL, fields TEXT NOT NULL,
    grant_id BLOB, approval TEXT
) STRICT;
CREATE INDEX by_time ON receipts(at,seq);
CREATE INDEX by_actor ON receipts(actor,at,seq);
CREATE INDEX by_item ON receipts(item,at,seq);
CREATE INDEX by_outcome ON receipts(outcome,at,seq);
PRAGMA user_version=1;";
const INSERT: &str = "INSERT INTO receipts
 (id,at,actor,operation,item,outcome,request,action,fields,grant_id,approval)
 VALUES (?,?,?,?,?,?,?,?,?,?,?)";

pub struct AuditStore {
    pub(super) db: Connection,
    vault: Uuid,
    path: PathBuf,
}
#[derive(Clone, Copy, Debug, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Cursor {
    pub time: f64,
    pub sequence: i64,
}
#[derive(Clone, Debug)]
pub struct Row {
    pub event: AuditEvent,
    pub details: Details,
}
pub struct Page {
    pub rows: Vec<Row>,
    pub next: Option<Cursor>,
}

pub(super) fn io_error(e: io::Error) -> Error {
    match e.kind() {
        io::ErrorKind::NotFound => Error::Missing,
        io::ErrorKind::AlreadyExists => Error::Exists,
        _ => Error::Unavailable,
    }
}

pub(super) fn private(path: &Path, directory: bool) -> Result<(), Error> {
    let meta = fs::symlink_metadata(path).map_err(io_error)?;
    if !(if directory {
        meta.is_dir()
    } else {
        meta.is_file()
    }) {
        return Err(Error::UnsafeLocation);
    }
    #[cfg(windows)]
    {
        chain_windows::private(path).map_err(|_| Error::UnsafeLocation)?;
        if !directory {
            let file = fs::File::open(path).map_err(io_error)?;
            chain_windows::private_file(&file).map_err(|_| Error::UnsafeLocation)?;
        }
    }
    #[cfg(target_vendor = "apple")]
    crate::apple::check_acl(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid has no preconditions.
        if meta.uid() != unsafe { libc::geteuid() }
            || meta.mode() & 0o077 != 0
            || (!directory && meta.nlink() != 1)
        {
            return Err(Error::UnsafeLocation);
        }
    }
    Ok(())
}

fn path_in(root: &Path, vault: Uuid) -> Result<PathBuf, Error> {
    if !root.is_absolute() {
        return Err(Error::UnsafeLocation);
    }
    private(root, true)?;
    Ok(fs::canonicalize(root)
        .map_err(io_error)?
        .join(format!("audit-{vault}.db")))
}

pub(super) fn check_files(path: &Path) -> Result<(), Error> {
    private(path.parent().ok_or(Error::UnsafeLocation)?, true)?;
    private(path, false)?;
    for suffix in ["-journal", "-wal", "-shm"] {
        let mut sidecar = path.as_os_str().to_owned();
        sidecar.push(suffix);
        match private(Path::new(&sidecar), false) {
            Ok(()) | Err(Error::Missing) => (),
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

pub(super) fn connect(path: &Path, key: &[u8; 32]) -> Result<Connection, Error> {
    let db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    // SAFETY: the open connection owns this handle for the call. SQLCipher
    // copies the specified number of bytes. Never render key material into SQL.
    if unsafe { ffi::sqlite3_key(db.handle(), key.as_ptr().cast(), 32) } != ffi::SQLITE_OK {
        return Err(Error::Unavailable);
    }
    let version: String = db.query_row("PRAGMA cipher_version", [], |r| r.get(0))?;
    if version.is_empty() {
        return Err(Error::Unavailable);
    }
    db.busy_timeout(Duration::from_secs(5))?;
    db.execute_batch(
        "PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY;
        PRAGMA synchronous=FULL; PRAGMA fullfsync=ON; PRAGMA checkpoint_fullfsync=ON;",
    )?;
    Ok(db)
}

/// Publish a complete encrypted database without replacing an existing file.
pub(super) fn create_database(
    path: &Path,
    key: &[u8; 32],
    initialize: impl FnOnce(&rusqlite::Transaction) -> Result<(), Error>,
) -> Result<(), Error> {
    let root = path.parent().ok_or(Error::UnsafeLocation)?;
    let temp = tempfile::Builder::new()
        .prefix(".audit-")
        .tempfile_in(root)
        .map_err(io_error)?;
    let mut db = connect(temp.path(), key)?;
    let tx = db.transaction()?;
    initialize(&tx)?;
    tx.commit()?;
    db.close().map_err(|_| Error::Unavailable)?;
    temp.as_file().sync_all().map_err(io_error)?;
    // Close the staging descriptor before publishing the live SQLite file.
    temp.into_temp_path()
        .persist_noclobber(path)
        .map_err(|e| io_error(e.error))?;
    #[cfg(unix)]
    fs::File::open(root)
        .and_then(|f| f.sync_all())
        .map_err(io_error)?;
    Ok(())
}

impl AuditStore {
    // Keep the original schema and default for existing stores. The optional
    // allowance is local to this encrypted database and never replicated.
    fn allowance(db: &Connection) -> Result<i64, Error> {
        let exists: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='history_budget')",
            [],
            |r| r.get(0),
        )?;
        if !exists {
            return Ok(DEFAULT_LIMIT_MIB);
        }
        let limit = db.query_row(
            "SELECT mib FROM history_budget WHERE singleton=1",
            [],
            |r| r.get(0),
        )?;
        match limit {
            1024 | 2048 | 4096 | 8192 => Ok(limit),
            _ => Err(Error::WrongStore),
        }
    }

    pub(super) fn capacity(&self) -> Result<(i64, i64), Error> {
        self.check_live_file()?;
        let pages: i64 = self.db.query_row("PRAGMA page_count", [], |r| r.get(0))?;
        let page = self
            .db
            .query_row("PRAGMA cipher_page_size", [], |r| r.get::<_, String>(0))?
            .parse::<i64>()
            .map_err(|_| Error::Unavailable)?;
        let allocated = pages.checked_mul(page).ok_or(Error::Unavailable)?;
        Ok((allocated, Self::allowance(&self.db)?))
    }

    /// Called only by the authenticated owner. No vault data or history is
    /// removed. Reserve room on this connection before writing the decision
    /// so a database that has hit its page limit can still recover.
    pub(super) fn increase_capacity(&self, mib: i64) -> Result<(), Error> {
        let (allocated, previous) = self.capacity()?;
        if !matches!(mib, 1024 | 2048 | 4096 | 8192) || mib <= previous || mib * MIB <= allocated {
            return Err(Error::Invalid);
        }
        limit_growth(&self.db, mib * MIB)?;
        let result = (|| {
            let tx = rusqlite::Transaction::new_unchecked(
                &self.db,
                rusqlite::TransactionBehavior::Immediate,
            )?;
            if Self::allowance(&tx)? != previous {
                return Err(Error::Invalid);
            }
            tx.execute_batch(
                "CREATE TABLE IF NOT EXISTS history_budget (
                singleton INTEGER PRIMARY KEY CHECK(singleton=1), mib INTEGER NOT NULL
            ) STRICT;",
            )?;
            tx.execute("INSERT INTO history_budget VALUES(1,?) ON CONFLICT(singleton) DO UPDATE SET mib=excluded.mib", [mib])?;
            let request_id = Uuid::new_v4().to_string();
            let details = Details {
                fields: vec![format!("capacityMiB:{previous}:{mib}")],
                ..Details::default()
            };
            for outcome in ["started", "succeeded"] {
                let event = AuditEvent {
                    id: Uuid::new_v4().to_string(),
                    time: std::time::UNIX_EPOCH
                        .elapsed()
                        .map_err(|_| Error::Unavailable)?
                        .as_secs_f64(),
                    actor: "human".into(),
                    operation: "auditRotate".into(),
                    item_id: None,
                    outcome: outcome.into(),
                    request_id: request_id.clone(),
                };
                self.insert(&event, &details)?;
            }
            self.check_live_file()?;
            tx.commit()?;
            Ok(())
        })();
        if result.is_err() {
            limit_growth(&self.db, previous * MIB)?;
        }
        result
    }

    /// Fraction of the configured database limit occupied by allocated pages.
    /// A live WAL can require additional disk space.
    pub fn capacity_percent(&self) -> Result<u8, Error> {
        let pages: i64 = self.db.query_row("PRAGMA page_count", [], |r| r.get(0))?;
        let limit: i64 = self
            .db
            .query_row("PRAGMA max_page_count", [], |r| r.get(0))?;
        if limit <= 0 || pages < 0 {
            return Err(Error::Unavailable);
        }
        Ok((pages.saturating_mul(100) / limit).min(100) as u8)
    }

    pub fn create(root: &Path, vault: Uuid, key: &[u8; 32]) -> Result<Self, Error> {
        create_database(&path_in(root, vault)?, key, |tx| {
            tx.execute_batch(SCHEMA)?;
            tx.execute("INSERT INTO scope VALUES (1,?)", [vault.as_bytes()])?;
            Ok(())
        })?;
        Self::open(root, vault, key)
    }

    /// Open an existing database. A missing, inaccessible or unkeyable store
    /// is an error. Only explicit creation can initialize history.
    pub fn open(root: &Path, vault: Uuid, key: &[u8; 32]) -> Result<Self, Error> {
        let path = path_in(root, vault)?;
        check_files(&path)?;
        let db = connect(&path, key)?;
        let version: i64 = db.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if version != 1 {
            return Err(Error::WrongStore);
        }
        let stored: Vec<u8> =
            db.query_row("SELECT vault FROM scope WHERE singleton=1", [], |r| {
                r.get(0)
            })?;
        if stored != vault.as_bytes() {
            return Err(Error::WrongStore);
        }
        let mode: String = db.query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))?;
        if mode != "wal" {
            return Err(Error::Unavailable);
        }
        limit_growth(&db, Self::allowance(&db)? * MIB)?;
        Ok(Self { db, vault, path })
    }

    pub(super) fn check_live_file(&self) -> Result<(), Error> {
        check_files(&self.path)?;
        #[cfg(unix)]
        {
            let mut moved: std::ffi::c_int = 0;
            // Ask the SQLite VFS about its own open descriptor. A new file at
            // the selected path must never stand in for the enrolled history.
            let rc = unsafe {
                ffi::sqlite3_file_control(
                    self.db.handle(),
                    c"main".as_ptr(),
                    ffi::SQLITE_FCNTL_HAS_MOVED,
                    (&mut moved as *mut std::ffi::c_int).cast(),
                )
            };
            if rc != ffi::SQLITE_OK {
                return Err(Error::Unavailable);
            }
            if moved != 0 {
                return Err(Error::WrongStore);
            }
        }
        Ok(())
    }

    pub fn vault(&self) -> Uuid {
        self.vault
    }

    /// Explicit full-store verification for an owner maintenance operation.
    pub fn verify(&self) -> Result<(), Error> {
        self.check_live_file()?;
        let mut check = self.db.prepare("PRAGMA cipher_integrity_check")?;
        if check.query([])?.next()?.is_some() {
            return Err(Error::WrongStore);
        }
        let status: String = self
            .db
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
        if status != "ok" {
            return Err(Error::WrongStore);
        }
        Ok(())
    }

    /// A successful return includes SQLite's FULL synchronous commit.
    pub fn append(&self, event: &AuditEvent, details: &Details) -> Result<(), Error> {
        self.check_live_file()?;
        self.insert(event, details)
    }

    pub(super) fn insert(&self, event: &AuditEvent, details: &Details) -> Result<(), Error> {
        validate(event, details)?;
        let id = parse_id(&event.id)?;
        let request = parse_id(&event.request_id)?;
        let item = event.item_id.as_deref().map(parse_id).transpose()?;
        // Newlines cannot occur in validated field names.
        let fields = details.fields.join("\n");
        let approval = details.approval.map(|a| match a {
            Approval::Automatic => "automatic",
            Approval::OnUse => "onUse",
        });
        let count = self.db.execute(
            INSERT,
            params![
                id.as_bytes(),
                event.time,
                event.actor,
                event.operation,
                item.as_ref().map(Uuid::as_bytes),
                event.outcome,
                request.as_bytes(),
                details.action.name(),
                fields,
                details.grant.as_ref().map(Uuid::as_bytes),
                approval
            ],
        )?;
        if count != 1 {
            return Err(Error::Unavailable);
        }
        Ok(())
    }

    pub(super) fn checkpoint(&self) -> Result<(), Error> {
        // SQLite skips its busy handler when a second checkpoint already
        // holds the WAL checkpoint lock. Retry only this maintenance request,
        // never a receipt write whose commit status could be uncertain.
        let start = std::time::Instant::now();
        loop {
            self.check_live_file()?;
            let busy: i32 = self
                .db
                .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))?;
            if busy == 0 {
                return Ok(());
            }
            if start.elapsed() >= Duration::from_secs(1) {
                return Err(Error::Unavailable);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// The MCP host supplies the authenticated client name, never an actor
    /// filter supplied by its caller. Only that client's receipts are selected.
    pub fn agent_page(
        &self,
        authenticated_client: &str,
        limit: i64,
        before: Option<Cursor>,
    ) -> Result<Page, Error> {
        if !chain_engine::policy::valid_agent(authenticated_client.as_bytes()) {
            return Err(Error::Invalid);
        }
        self.query(
            &AuditQuery {
                actor: Some(format!("agent:{authenticated_client}")),
                limit,
                ..Default::default()
            },
            before,
        )
    }

    /// Trusted owner query. Stable newest-first ordering across equal timestamps.
    pub fn query(&self, q: &AuditQuery, before: Option<Cursor>) -> Result<Page, Error> {
        self.ordered_page(q, before, false)
    }

    pub(super) fn ordered_page(
        &self,
        q: &AuditQuery,
        before: Option<Cursor>,
        ascending: bool,
    ) -> Result<Page, Error> {
        self.check_live_file()?;
        q.validate().map_err(|_| Error::Invalid)?;
        if q.outcome.as_deref().is_some_and(|s| !valid_outcome(s))
            || [q.since, q.until]
                .into_iter()
                .flatten()
                .any(|t| !t.is_finite())
            || before.is_some_and(|c| !c.time.is_finite() || c.sequence <= 0)
        {
            return Err(Error::Invalid);
        }
        let mut conditions = Vec::new();
        let mut args = Vec::<Value>::new();
        for (predicate, value) in [
            ("actor=?", q.actor.clone().map(Value::Text)),
            (
                "item=?",
                q.item_id
                    .as_deref()
                    .map(parse_id)
                    .transpose()?
                    .map(|id| Value::Blob(id.as_bytes().to_vec())),
            ),
            ("outcome=?", q.outcome.clone().map(Value::Text)),
            ("at>=?", q.since.map(Value::Real)),
            ("at<=?", q.until.map(Value::Real)),
        ] {
            if let Some(v) = value {
                conditions.push(predicate);
                args.push(v);
            }
        }
        if let Some(c) = before {
            conditions.push(if ascending {
                "(at,seq)>(?,?)"
            } else {
                "(at,seq)<(?,?)"
            });
            args.extend([Value::Real(c.time), Value::Integer(c.sequence)]);
        }
        let mut sql = String::from("SELECT seq,id,at,actor,operation,item,outcome,request,action,fields,grant_id,approval FROM receipts");
        if !conditions.is_empty() {
            sql.push_str(" WHERE ");
            sql.push_str(&conditions.join(" AND "));
        }
        sql.push_str(if ascending {
            " ORDER BY at,seq LIMIT ?"
        } else {
            " ORDER BY at DESC,seq DESC LIMIT ?"
        });
        args.push(Value::Integer(q.limit + 1));
        let mut stmt = self.db.prepare(&sql)?;
        let mut matches = stmt.query(params_from_iter(args))?;
        let mut rows = Vec::new();
        let mut last = None;
        while let Some(r) = matches.next()? {
            if rows.len() == q.limit as usize {
                return Ok(Page { rows, next: last });
            }
            let uuid_at = |col| -> Result<Option<Uuid>, Error> {
                r.get::<_, Option<[u8; 16]>>(col)
                    .map(|v| v.map(Uuid::from_bytes))
                    .map_err(Into::into)
            };
            let id_at =
                |col| uuid_at(col).map(|v| v.map(|id| id.hyphenated().to_string().to_uppercase()));
            let event = AuditEvent {
                id: id_at(1)?.ok_or(Error::WrongStore)?,
                time: r.get(2)?,
                actor: r.get(3)?,
                operation: r.get(4)?,
                item_id: id_at(5)?,
                outcome: r.get(6)?,
                request_id: id_at(7)?.ok_or(Error::WrongStore)?,
            };
            let fields: String = r.get(9)?;
            let details = Details {
                action: Action::decode(r.get_ref(8)?.as_str().map_err(|_| Error::WrongStore)?)?,
                fields: fields.lines().map(String::from).collect(),
                grant: uuid_at(10)?,
                approval: match r.get::<_, Option<String>>(11)?.as_deref() {
                    None => None,
                    Some("automatic") => Some(Approval::Automatic),
                    Some("onUse") => Some(Approval::OnUse),
                    _ => return Err(Error::WrongStore),
                },
            };
            validate(&event, &details).map_err(|_| Error::WrongStore)?;
            last = Some(Cursor {
                time: event.time,
                sequence: r.get(0)?,
            });
            rows.push(Row { event, details });
        }
        Ok(Page { rows, next: None })
    }
}
