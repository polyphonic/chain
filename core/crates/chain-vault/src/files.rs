use crate::invalid;
#[cfg(windows)]
pub(crate) use chain_windows as windows;
#[cfg(windows)]
pub(crate) use chain_windows::private_file as require_private;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::Path,
};

pub fn digest(bytes: &[u8]) -> String {
    chain_engine::hex_lower(&Sha256::digest(bytes))
}

pub(crate) fn read(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    read_checked(path, limit, false)
}

pub(crate) fn read_private(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    read_checked(path, limit, true)
}

#[cfg(unix)]
pub(crate) fn require_private(file: &File) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let meta = file.metadata()?;
    // SAFETY: geteuid has no preconditions.
    if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 || meta.nlink() != 1 {
        return Err(invalid("Choose a private file owned by you (mode 0600)"));
    }
    #[cfg(target_vendor = "apple")]
    chain_audit::check_file_acl(file)
        .map_err(|_| invalid("Choose a private file without extended permissions"))?;
    Ok(())
}

fn read_checked(path: &Path, limit: u64, private: bool) -> io::Result<Vec<u8>> {
    #[cfg(windows)]
    if private {
        windows::private(path)?;
    }
    let meta = fs::symlink_metadata(path)?;
    if meta.is_file() && meta.len() > limit {
        return Err(invalid(match limit {
            super::kdbx::MAX_FILE => "KeePass databases can be up to 128 MiB",
            16_777_216 => "Choose a file up to 16 MiB",
            16_384 => "Choose a file up to 16 KiB",
            _ => "File exceeds the supported size",
        }));
    }
    if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > limit {
        return Err(invalid(
            "Expected a bounded regular file; locate the original and retry",
        ));
    }
    let mut bytes = Vec::new();
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    if private {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ};
        // Prevent replacement or writes between checking the owner and reading.
        options.share_mode(FILE_SHARE_READ).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    let opened = file.metadata()?;
    if !opened.is_file() || opened.len() > limit {
        return Err(invalid("Expected a bounded regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if opened.dev() != meta.dev() || opened.ino() != meta.ino() || opened.nlink() != 1 {
            return Err(invalid(
                "File changed or has multiple links; locate the original and retry",
            ));
        }
    }
    if private {
        require_private(&file)?;
    }
    (&file).take(limit + 1).read_to_end(&mut bytes)?;
    if private {
        let after = file.metadata()?;
        require_private(&file)?;
        if after.len() != bytes.len() as u64 || after.modified()? != opened.modified()? {
            return Err(invalid("File changed during import"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if after.ctime() != opened.ctime() || after.ctime_nsec() != opened.ctime_nsec() {
                return Err(invalid("File changed during import"));
            }
        }
    }
    if bytes.len() as u64 > limit {
        return Err(invalid("File exceeds the supported size"));
    }
    Ok(bytes)
}

/// Coordinate short-lived provider access. Local-only catalog operations do
/// not participate. The native accessor is synchronous and called at most once.
#[cfg(target_os = "macos")]
pub(crate) fn coordinate<T>(
    path: &Path,
    write: bool,
    operation: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    use std::{
        ffi::{c_char, c_void, CString},
        os::unix::ffi::OsStrExt,
        panic::{catch_unwind, AssertUnwindSafe},
    };
    extern "C" {
        fn chain_coordinate_file(
            path: *const c_char,
            writing: bool,
            ctx: *mut c_void,
            call: extern "C" fn(*mut c_void),
        ) -> bool;
    }
    extern "C" fn callback<F: FnMut()>(ctx: *mut c_void) {
        // SAFETY: invoke supplies a live exclusive reference of this exact type.
        unsafe { (&mut *ctx.cast::<F>())() };
    }
    fn invoke<F: FnMut()>(path: &CString, write: bool, f: &mut F) -> bool {
        // SAFETY: the native side calls back synchronously and retains no pointers.
        unsafe { chain_coordinate_file(path.as_ptr(), write, (f as *mut F).cast(), callback::<F>) }
    }
    let path =
        CString::new(path.as_os_str().as_bytes()).map_err(|_| invalid("Invalid vault path"))?;
    let mut pending = Some(operation);
    let mut outcome = None;
    let ok = invoke(&path, write, &mut || {
        if let Some(f) = pending.take() {
            outcome = Some(catch_unwind(AssertUnwindSafe(f)));
        }
    });
    if let Some(Err(panic)) = outcome {
        std::panic::resume_unwind(panic);
    }
    if !ok {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "File provider could not coordinate this location. Locate the original or retry.",
        ));
    }
    outcome
        .and_then(Result::ok)
        .ok_or_else(|| invalid("Missing file provider response"))?
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn coordinate<T>(
    _: &Path,
    _: bool,
    operation: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    operation()
}

pub(crate) fn private_dir(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)?;
    #[cfg(windows)]
    windows::private(path)?;
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return Err(invalid("Catalog directory must not be a symlink"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // SAFETY: geteuid has no preconditions.
        if meta.uid() != unsafe { libc::geteuid() } || meta.permissions().mode() & 0o077 != 0 {
            return Err(invalid("Catalog directory must be private (mode 0700)"));
        }
    }
    Ok(())
}

/// Keep the same lock inode across atomic replacement of the vault. Older
/// versions may still hold the previous name, so never rename or unlink it.
pub(crate) fn lock_kdbx(path: &Path) -> io::Result<(File, Option<File>)> {
    let mut name = path.as_os_str().to_owned();
    name.push(".chainlock");
    let current = lock(Path::new(&name))?;
    let legacy = match open_lock(&path.with_extension("kdbx.chain-lock"), false) {
        Ok(file) => Some(file),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    Ok((current, legacy))
}

/// Cooperative process lock. Cloud and third-party writers need fingerprint checks too.
pub(crate) fn lock(path: &Path) -> io::Result<File> {
    open_lock(path, true)
}

fn open_lock(path: &Path, create: bool) -> io::Result<File> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if !meta.is_file() || meta.file_type().is_symlink() {
            return Err(invalid("Unsafe lock file"));
        }
    }
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(create).truncate(false);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(invalid("Unsafe lock file"));
    }
    #[cfg(windows)]
    require_private(&file)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid has no preconditions.
        if meta.nlink() != 1 || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0
        {
            return Err(invalid("Lock file must be private and owned by this user"));
        }
    }
    fs2::FileExt::try_lock_exclusive(&file).map_err(|_| {
        io::Error::new(
            io::ErrorKind::WouldBlock,
            "Another Chain process is saving; retry",
        )
    })?;
    Ok(file)
}

pub(crate) fn stage(path: &Path, bytes: &[u8]) -> io::Result<tempfile::NamedTempFile> {
    let mut temp = tempfile::NamedTempFile::new_in(
        path.parent()
            .ok_or_else(|| invalid("Missing parent folder"))?,
    )?;
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    Ok(temp)
}

pub(crate) fn sync_parent(path: &Path) -> io::Result<()> {
    #[cfg(not(unix))]
    let _ = path;
    #[cfg(unix)]
    File::open(path.parent().ok_or_else(|| invalid("Missing parent"))?)?.sync_all()?;
    Ok(())
}

// Standalone terminals have no shared Keychain entitlement. Keep the existing
// portable receipt format and bound its inode use until native custody is
// available. Reserve and install under one lock; never evict earlier evidence.
pub(crate) const MAX_RECEIPTS: usize = 16_384;

fn remaining(dir: &Path, limit: usize) -> io::Result<usize> {
    let mut slots = limit;
    for entry in fs::read_dir(dir)?.take(limit) {
        entry?;
        slots -= 1;
    }
    Ok(slots)
}

// Advisory only. Never inspect receipt contents or reserve a slot for a status query.
pub(crate) fn receipt_space(dir: &Path) -> io::Result<usize> {
    match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(MAX_RECEIPTS),
        result => result?,
    };
    private_dir(dir)?;
    remaining(dir, MAX_RECEIPTS)
}

pub(crate) fn new_receipt(path: &Path, bytes: &[u8]) -> io::Result<()> {
    install_receipt(path, bytes, MAX_RECEIPTS)
}

fn install_receipt(path: &Path, bytes: &[u8], limit: usize) -> io::Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| invalid("Missing history directory"))?;
    private_dir(dir)?;
    sync_parent(dir)?;
    let _guard = lock(&dir.with_extension("receipts.lock"))?;
    if bytes.len() > 4096 {
        return Err(invalid("Access receipt too large"));
    }
    if remaining(dir, limit)? == 0 {
        return Err(invalid(
            "Device history is full. Existing receipts were retained. Check history capacity in Vault tools or with kdbx status.",
        ));
    }
    stage(path, bytes)?
        .persist_noclobber(path)
        .map_err(|e| e.error)?;
    sync_parent(path)
}

#[test]
fn full_history_keeps_prior_receipts_and_refuses_new_operations() {
    let home = tempfile::tempdir().unwrap();
    let dir = home.path().join("audit");
    let first = dir.join("first.json");
    install_receipt(&first, b"first", 2).unwrap();
    let busy = lock(&dir.with_extension("receipts.lock")).unwrap();
    let second = dir.join("second.json");
    assert_eq!(
        install_receipt(&second, b"second", 2).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert!(!second.exists());
    drop(busy);
    install_receipt(&second, b"second", 2).unwrap();
    assert!(install_receipt(&dir.join("third.json"), b"third", 2).is_err());
    assert_eq!(fs::read(first).unwrap(), b"first");
    assert_eq!(fs::read_dir(dir).unwrap().count(), 2);
}

/// Preserve the exact destination inode displaced by the save, including a
/// third-party rename that occurs after Chain's last optimistic read.
#[cfg(any(target_os = "macos", target_os = "ios", target_os = "linux"))]
pub(crate) fn replace_with_backup(
    path: &Path,
    proposal: tempfile::NamedTempFile,
    backup: &Path,
) -> io::Result<()> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let destination =
        CString::new(path.as_os_str().as_bytes()).map_err(|_| invalid("Invalid vault path"))?;
    let version =
        CString::new(backup.as_os_str().as_bytes()).map_err(|_| invalid("Invalid backup path"))?;
    // Make the recovery name durable before swapping. A crash at either side
    // leaves both complete encrypted files accessible by distinct names.
    drop(proposal.persist_noclobber(backup).map_err(|e| e.error)?);
    sync_parent(backup)?;
    // SAFETY: the C strings are live for the syscall and both paths are in
    // the same directory. Exchange requires both directory entries to exist.
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    let status = unsafe {
        libc::renameatx_np(
            libc::AT_FDCWD,
            version.as_ptr(),
            libc::AT_FDCWD,
            destination.as_ptr(),
            libc::RENAME_SWAP,
        )
    };
    #[cfg(target_os = "linux")]
    let status = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            version.as_ptr(),
            libc::AT_FDCWD,
            destination.as_ptr(),
            libc::RENAME_EXCHANGE,
        )
    };
    if status != 0 {
        return Err(io::Error::other(format!(
            "Atomic exchange unavailable ({}). The proposed encrypted version is at {}",
            io::Error::last_os_error(),
            crate::display(&backup.to_string_lossy())
        )));
    }
    Ok(())
}

#[cfg(windows)]
pub(crate) fn replace_with_backup(
    path: &Path,
    proposal: tempfile::NamedTempFile,
    backup: &Path,
) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    fn wide(p: &Path) -> io::Result<Vec<u16>> {
        let mut value: Vec<_> = p.as_os_str().encode_wide().collect();
        if value.contains(&0) {
            return Err(invalid("Invalid vault path"));
        }
        value.push(0);
        Ok(value)
    }
    let dest = wide(path)?;
    let source = wide(proposal.path())?;
    let previous = wide(backup)?;
    // Release the staging handle before ReplaceFileW. Preserve any surviving
    // file on error: Windows can report partial completion of this operation.
    let (file, staged) = proposal.keep().map_err(|e| e.error)?;
    drop(file);
    // SAFETY: all three NUL-terminated UTF-16 path buffers remain alive.
    let status = unsafe {
        windows_sys::Win32::Storage::FileSystem::ReplaceFileW(
            dest.as_ptr(),
            source.as_ptr(),
            previous.as_ptr(),
            0,
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    if status == 0 {
        return Err(io::Error::other(format!("Windows could not confirm replacement ({}). Inspect the vault, backup {} and staging file {} before retrying.",io::Error::last_os_error(),crate::display(&backup.to_string_lossy()),crate::display(&staged.to_string_lossy()))));
    }
    Ok(())
}

#[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "linux", windows)))]
pub(crate) fn replace_with_backup(
    _: &Path,
    _: tempfile::NamedTempFile,
    _: &Path,
) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Atomic vault replacement is unavailable on this platform",
    ))
}
