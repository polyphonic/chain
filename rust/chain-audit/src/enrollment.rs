//! First-run and interrupted enrollment in the shared Apple receipt container.
//! The Swift host supplies Keychain callbacks and an OS-resolved receipt root.
use crate::apple::exclude_from_backup;
use crate::store::{io_error, private};
use crate::{AuditStore, Details, Error};
use chain_engine::authz::{verify_audit_line, AUDIT_GENESIS};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use uuid::Uuid;
use zeroize::Zeroizing;

const MAX_FILE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_HISTORY_BYTES: u64 = 2 * MAX_FILE_BYTES;
const MAX_LINE_BYTES: u64 = 65_536;

fn lock(file: &File) -> Result<(), Error> {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(()),
            Err(fs::TryLockError::WouldBlock) => (),
            Err(fs::TryLockError::Error(e)) if e.kind() == io::ErrorKind::Interrupted => (),
            Err(_) => return Err(Error::Unavailable),
        }
        if Instant::now() >= deadline {
            return Err(Error::Unavailable);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

pub(super) fn ensure_directory(path: &Path) -> Result<(), Error> {
    match DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            if fs::symlink_metadata(path).map_err(io_error)?.is_dir() {
                Ok(())
            } else {
                Err(Error::UnsafeLocation)
            }
        }
        Err(e) => Err(io_error(e)),
    }
}

pub(super) fn locked_directory(directory: &Path) -> Result<File, Error> {
    ensure_directory(directory)?;
    private(directory, true)?;
    exclude_from_backup(directory)?;
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(directory)
        .map_err(io_error)?;
    lock(&dir)?;
    Ok(dir)
}

/// Holds the exclusive lock on `receipts-<scope>` until activation is durable.
pub(super) struct AppleEnrollment {
    directory: PathBuf,
    legacy: PathBuf,
    vault: Uuid,
    lock: File,
}

impl AppleEnrollment {
    pub(crate) fn in_root(mut root: PathBuf, scope: &str, vault: Uuid) -> Result<Self, Error> {
        if !root.is_absolute()
            || scope.is_empty()
            || scope.len() > 64
            || !scope.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            return Err(Error::Invalid);
        }
        private(&root, true)?;
        if vault != Uuid::from_u128(2) {
            root.push(format!("vault-{vault}"));
            ensure_directory(&root)?;
            private(&root, true)?;
        }
        let directory = root.join(format!("receipts-{scope}"));
        let dir = locked_directory(&directory)?;
        Ok(Self {
            directory,
            legacy: root,
            vault,
            lock: dir,
        })
    }

    /// `read` returns false only for a missing key. `save` must add a new row
    /// for phase zero, and update the existing device-local row for phase one.
    pub fn enroll(
        self,
        read: impl FnOnce(&mut [u8; 33]) -> Result<bool, Error>,
        save: impl Fn(&[u8; 33]) -> Result<(), Error>,
    ) -> Result<AuditStore, Error> {
        let path = self.directory.join(format!("audit-{}.db", self.vault));
        enroll_database(
            self.lock,
            &path,
            read,
            save,
            |key, create| {
                if create {
                    AuditStore::create(&self.directory, self.vault, key)
                } else {
                    AuditStore::open(&self.directory, self.vault, key)
                }
            },
            |db| db.import_history(|| import_legacy(&self.legacy, db)),
        )
    }
}

/// An orphaned SQLite sidecar is evidence of an existing enrollment too.
pub(super) fn database_exists(path: &Path) -> Result<bool, Error> {
    match private(path, false) {
        Ok(()) => return Ok(true),
        Err(Error::Missing) => (),
        Err(error) => return Err(error),
    }
    for suffix in ["-journal", "-wal", "-shm"] {
        let mut sidecar = path.as_os_str().to_owned();
        sidecar.push(suffix);
        match private(Path::new(&sidecar), false) {
            Err(Error::Missing) => (),
            _ => return Err(Error::WrongStore),
        }
    }
    Ok(false)
}

/// Called under the directory lock for both the key catalog and each vault log.
pub(super) fn enroll_database<T>(
    lock: File,
    path: &Path,
    read: impl FnOnce(&mut [u8; 33]) -> Result<bool, Error>,
    save: impl Fn(&[u8; 33]) -> Result<(), Error>,
    open: impl FnOnce(&[u8; 32], bool) -> Result<T, Error>,
    finish: impl FnOnce(&T) -> Result<(), Error>,
) -> Result<T, Error> {
    let mut state = Zeroizing::new([0u8; 33]);
    if !read(&mut state)? {
        if database_exists(path)? {
            return Err(Error::WrongStore);
        }
        state[0] = 0;
        getrandom::fill(&mut state[1..]).map_err(|_| Error::Unavailable)?;
        save(&state)?;
    }
    if state[0] > 1 {
        return Err(Error::WrongStore);
    }
    let pending = state[0] == 0;
    // Keep creation, legacy import and activation exclusive. Once active,
    // SQLCipher coordinates access; opening each connection under this lock
    // would serialize key derivation across every process using the vault.
    let _activation = pending.then_some(lock);
    let key = state[1..].try_into().map_err(|_| Error::Invalid)?;
    let db = open(key, pending && !database_exists(path)?)?;
    if pending {
        finish(&db)?;
        state[0] = 1;
        save(&state)?;
    }
    Ok(db)
}

// Match FileAudit's no-follow, file ownership, ACL, link count and size checks.
fn checked_file(path: &Path, create: bool, write: bool) -> Result<File, Error> {
    let file = OpenOptions::new()
        .read(true)
        .write(write)
        .create(create)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(io_error)?;
    check_file(&file, path)?;
    Ok(file)
}

fn check_file(file: &File, path: &Path) -> Result<(), Error> {
    private(path, false)?;
    let opened = file.metadata().map_err(io_error)?;
    let named = fs::symlink_metadata(path).map_err(io_error)?;
    if opened.dev() != named.dev() || opened.ino() != named.ino() || opened.len() > MAX_FILE_BYTES {
        return Err(Error::UnsafeLocation);
    }
    Ok(())
}

fn segments(root: &Path) -> Result<(Vec<PathBuf>, bool), Error> {
    let mut archives = Vec::new();
    let mut active = false;
    for (index, entry) in fs::read_dir(root).map_err(io_error)?.enumerate() {
        if index >= 4094 {
            return Err(Error::Unavailable);
        } // FileAudit counts "." and "..".
        let entry = entry.map_err(io_error)?;
        let name = entry.file_name();
        active |= name == "audit.jsonl" || name == "audit.lock";
        if name.as_encoded_bytes().starts_with(b"audit-") {
            archives.push(entry.path());
        }
    }
    archives.sort();
    for (index, path) in archives.iter().enumerate() {
        if path != &root.join(format!("audit-{:020}.jsonl", index + 1)) {
            return Err(Error::WrongStore);
        }
    }
    Ok((archives, active))
}

fn import_legacy(root: &Path, db: &AuditStore) -> Result<(), Error> {
    let (archives, has_active) = segments(root)?;
    if archives.is_empty() && !has_active {
        return Ok(());
    }
    let lock_path = root.join("audit.lock");
    let guard = checked_file(&lock_path, true, true)?;
    lock(&guard)?;
    let deadline = Instant::now() + Duration::from_secs(30);
    let (mut paths, _) = segments(root)?;
    let active = root.join("audit.jsonl");
    paths.push(active.clone());
    let mut previous = AUDIT_GENESIS.to_string();
    let mut remaining = MAX_HISTORY_BYTES;
    let mut line = Vec::new();
    for path in paths {
        // A crash immediately after rotation may leave the active file absent.
        let file = match checked_file(&path, false, false) {
            Err(Error::Missing) if path == active => continue,
            other => other?,
        };
        let mut reader = BufReader::new(&file);
        let mut size = 0;
        loop {
            if Instant::now() >= deadline {
                return Err(Error::Unavailable);
            }
            line.clear();
            let n = reader
                .by_ref()
                .take(MAX_LINE_BYTES + 1)
                .read_until(b'\n', &mut line)
                .map_err(io_error)? as u64;
            if n == 0 {
                break;
            }
            remaining = remaining.checked_sub(n).ok_or(Error::WrongStore)?;
            size += n;
            if size > MAX_FILE_BYTES || line.pop() != Some(b'\n') {
                return Err(Error::WrongStore);
            }
            let event = verify_audit_line(&line, &mut previous).map_err(|_| Error::WrongStore)?;
            db.insert(&event, &Details::default())?;
        }
        if path != active && size == 0 {
            return Err(Error::WrongStore);
        }
        check_file(&file, &path)?;
    }
    private(root, true)?;
    check_file(&guard, &lock_path)
}
