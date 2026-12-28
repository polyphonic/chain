//! Opt-in desktop unlock. The catalog holds neither factors nor a reusable
//! decryption key. A separate Hello key per registration allows revocation.
use crate::{dpapi, files, quick_unlock::native::Handle};
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm,
};
use std::{
    fs, io,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;
use zeroize::Zeroizing;

const WEEK: u64 = 7 * 86400;
const LIMIT: u64 = 160 * 1024;
fn unavailable() -> io::Error {
    io::Error::other("Use the master password and any key file.")
}
fn now() -> io::Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| unavailable())?
        .as_secs())
}
fn path(home: &Path, id: Uuid) -> PathBuf {
    home.join("Windows Hello").join(format!("{id}.bin"))
}
fn scope(id: Uuid) -> String {
    format!("Chain/v1/hello/{id}")
}

// Header: enrollment time, authenticated KDBX root, random Hello challenge,
// AES-GCM nonce. Authenticate the complete header and the registration ID.
const HEADER: usize = 8 + 16 + 32 + 12;
fn validate(bytes: &[u8], time: u64) -> io::Result<()> {
    if bytes.len() < HEADER + 16 {
        return Err(unavailable());
    }
    let created = u64::from_le_bytes(bytes[..8].try_into().unwrap());
    if !matches!(time.checked_sub(created), Some(age) if age < WEEK) {
        return Err(unavailable());
    }
    Ok(())
}
fn aad(id: Uuid, data: &[u8]) -> Vec<u8> {
    [id.as_bytes().as_slice(), &data[..HEADER]].concat()
}
fn read(home: &Path, id: Uuid) -> io::Result<Zeroizing<Vec<u8>>> {
    let bytes = files::read_private(&path(home, id), LIMIT)?;
    let data = dpapi::open(&bytes, scope(id).as_bytes())?;
    validate(&data, now()?)?;
    Ok(data)
}
pub fn enrolled(home: &Path, id: Uuid) -> bool {
    read(home, id).is_ok()
}

/// Call only after authenticating the KDBX file with the owner's factors.
pub fn enroll(
    home: &Path,
    id: Uuid,
    root: Uuid,
    password: &str,
    active: impl Fn() -> bool,
) -> io::Result<()> {
    if password.is_empty() || !active() {
        return Err(unavailable());
    }
    let file = path(home, id);
    files::private_dir(file.parent().ok_or_else(unavailable)?)?;
    let _lock = files::lock(&file.with_extension("lock"))?;
    let mut data = vec![0; HEADER];
    data[..8].copy_from_slice(&now()?.to_le_bytes());
    data[8..24].copy_from_slice(root.as_bytes());
    getrandom::fill(&mut data[24..]).map_err(|_| unavailable())?;
    let handle = Handle::desktop(id, data[24..56].try_into().unwrap());
    handle.replace()?;
    let result = (|| {
        if !active() {
            return Err(unavailable());
        }
        let key = handle.key()?;
        let cipher = Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| unavailable())?;
        let sealed = cipher
            .encrypt(
                data[56..HEADER].try_into().map_err(|_| unavailable())?,
                Payload {
                    msg: password.as_bytes(),
                    aad: &aad(id, &data),
                },
            )
            .map_err(|_| unavailable())?;
        data.extend(sealed);
        let wrapped = dpapi::seal(&data, scope(id).as_bytes())?;
        let staged = files::stage(&file, &wrapped)?;
        if !active() {
            return Err(unavailable());
        }
        staged.persist(&file).map_err(|e| e.error)?;
        if !active() {
            return Err(unavailable());
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(file);
        let _ = handle.delete();
    }
    result
}

/// The caller must reopen the exact registered file, obtain its separate key
/// file if required, and compare its authenticated root before showing data.
pub fn unlock(home: &Path, id: Uuid) -> io::Result<(Uuid, Zeroizing<String>)> {
    let data = read(home, id)?;
    let handle = Handle::desktop(id, data[24..56].try_into().unwrap());
    let key = handle.key()?;
    if read(home, id)? != data {
        return Err(unavailable());
    }
    let cipher = Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| unavailable())?;
    let bytes = Zeroizing::new(
        cipher
            .decrypt(
                data[56..HEADER].try_into().map_err(|_| unavailable())?,
                Payload {
                    msg: &data[HEADER..],
                    aad: &aad(id, &data),
                },
            )
            .map_err(|_| unavailable())?,
    );
    let password = std::str::from_utf8(&bytes).map_err(|_| unavailable())?;
    Ok((
        Uuid::from_slice(&data[8..24]).map_err(|_| unavailable())?,
        Zeroizing::new(password.to_owned()),
    ))
}

pub fn forget(home: &Path, id: Uuid) -> io::Result<()> {
    let file = path(home, id);
    if !file.try_exists()? {
        return Ok(());
    }
    let _lock = files::lock(&file.with_extension("lock"))?;
    fs::remove_file(file)?;
    Handle::desktop(id, [0; 32]).delete()
}

#[test]
fn expired_truncated_and_future_desktop_enrollments_fail_before_hello() {
    let mut data = vec![0; HEADER + 16];
    data[..8].copy_from_slice(&42u64.to_le_bytes());
    assert!(validate(&data, 41).is_err());
    assert!(validate(&data, 42 + WEEK - 1).is_ok());
    assert!(validate(&data, 42 + WEEK).is_err());
    assert!(validate(&data[..HEADER], 43).is_err());
    let home = tempfile::tempdir().unwrap();
    let id = Uuid::new_v4();
    assert!(enroll(home.path(), id, id, "synthetic", || false).is_err());
    assert!(unlock(home.path(), id).is_err());
    assert!(!path(home.path(), id).exists());
}
