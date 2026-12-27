//! First-run and interrupted enrollment in the shared Apple receipt container.
//! The Swift host supplies Keychain callbacks and an OS-resolved receipt root.
use crate::apple::exclude_from_backup;
use crate::store::{io_error, private};
use crate::{AuditStore, Error};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use uuid::Uuid;
use zeroize::Zeroizing;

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
        enroll_database(self.lock, &path, read, save, |key, create| {
            if create {
                AuditStore::create(&self.directory, self.vault, key)
            } else {
                AuditStore::open(&self.directory, self.vault, key)
            }
        })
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
    // Keep creation and activation exclusive. Once active,
    // SQLCipher coordinates access; opening each connection under this lock
    // would serialize key derivation across every process using the vault.
    let _activation = pending.then_some(lock);
    let key = state[1..].try_into().map_err(|_| Error::Invalid)?;
    let db = open(key, pending && !database_exists(path)?)?;
    if pending {
        state[0] = 1;
        save(&state)?;
    }
    Ok(db)
}
