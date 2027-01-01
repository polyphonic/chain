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

const DAY: u64 = 86400;
pub const DEFAULT_DAYS: u8 = 14;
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
// The reminder and confirmation time live inside the registration's DPAPI
// envelope. Changing either leaves the Hello-protected password untouched.
// A v1 reader sees an impossible creation time and falls back to a password.
const MARKER: [u8; 8] = u64::MAX.to_le_bytes();
const PREFIX: usize = 8 + 8 + 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status {
    pub days: u8,
    pub ready: bool,
    pub legacy: bool,
}

fn valid_days(days: u8) -> bool {
    matches!(days, 0 | 7 | 14 | 30)
}

fn inspect(bytes: &[u8], time: u64) -> io::Result<(Status, &[u8])> {
    let legacy = !bytes.starts_with(&MARKER);
    let data = if legacy {
        bytes
    } else {
        bytes.get(PREFIX..).ok_or_else(unavailable)?
    };
    if data.len() <= HEADER + 16 {
        return Err(unavailable());
    }
    let created = u64::from_le_bytes(data[..8].try_into().unwrap());
    let (confirmed, days) = if legacy {
        (created, 7)
    } else {
        (
            u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
            bytes[16],
        )
    };
    if !valid_days(days) || confirmed < created {
        return Err(unavailable());
    }
    let ready = time
        .checked_sub(confirmed)
        .is_some_and(|age| age < u64::from(days) * DAY);
    // Existing seven-day consent never silently becomes a permanent opt-in.
    if legacy && !ready {
        return Err(unavailable());
    }
    Ok((
        Status {
            days,
            ready,
            legacy,
        },
        data,
    ))
}

fn wrap(id: Uuid, data: &[u8], confirmed: u64, days: u8) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(PREFIX + data.len()));
    bytes.extend(MARKER);
    bytes.extend(confirmed.to_le_bytes());
    bytes.push(days);
    bytes.extend_from_slice(data);
    inspect(&bytes, confirmed)?;
    dpapi::seal(&bytes, scope(id).as_bytes())
}
fn aad(id: Uuid, data: &[u8]) -> Vec<u8> {
    [id.as_bytes().as_slice(), &data[..HEADER]].concat()
}
fn read(home: &Path, id: Uuid) -> io::Result<Zeroizing<Vec<u8>>> {
    let bytes = files::read_private(&path(home, id), LIMIT)?;
    dpapi::open(&bytes, scope(id).as_bytes())
}
pub fn status(home: &Path, id: Uuid) -> Option<Status> {
    Some(inspect(&read(home, id).ok()?, now().ok()?).ok()?.0)
}

pub fn enrolled(home: &Path, id: Uuid) -> bool {
    status(home, id).is_some_and(|s| s.ready)
}

/// With `None`, the caller has just opened the vault with a typed, nonempty
/// password and all required factors. Setting an interval never confirms it.
pub fn update_reminder(
    home: &Path,
    id: Uuid,
    root: Uuid,
    days: Option<u8>,
    active: impl Fn() -> bool,
) -> io::Result<()> {
    let file = path(home, id);
    if !active() || !file.try_exists()? {
        return Err(unavailable());
    }
    let _lock = files::lock(&file.with_extension("lock"))?;
    let bytes = read(home, id)?;
    let time = now()?;
    let (saved, data) = inspect(&bytes, time)?;
    if saved.legacy || data[8..24] != *root.as_bytes() {
        return Err(unavailable());
    }
    let confirmed = if days.is_some() {
        u64::from_le_bytes(bytes[8..16].try_into().unwrap())
    } else {
        time
    };
    let sealed = wrap(id, data, confirmed, days.unwrap_or(saved.days))?;
    let staged = files::stage(&file, &sealed)?;
    if !active() {
        return Err(unavailable());
    }
    staged.persist(&file).map_err(|e| e.error)?;
    Ok(())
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
    let confirmed = now()?;
    data[..8].copy_from_slice(&confirmed.to_le_bytes());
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
        let wrapped = wrap(id, &data, confirmed, DEFAULT_DAYS)?;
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
    let bytes = read(home, id)?;
    let (saved, data) = inspect(&bytes, now()?)?;
    if !saved.ready {
        return Err(unavailable());
    }
    let handle = Handle::desktop(id, data[24..56].try_into().unwrap());
    let key = handle.key()?;
    if read(home, id)? != bytes || !inspect(&bytes, now()?)?.0.ready {
        return Err(unavailable());
    }
    let cipher = Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| unavailable())?;
    let bytes = Zeroizing::new(
        cipher
            .decrypt(
                data[56..HEADER].try_into().map_err(|_| unavailable())?,
                Payload {
                    msg: &data[HEADER..],
                    aad: &aad(id, data),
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
    let mut data = vec![0; HEADER + 17];
    data[..8].copy_from_slice(&42u64.to_le_bytes());
    assert!(inspect(&data, 41).is_err());
    assert!(inspect(&data, 42 + 7 * DAY - 1).unwrap().0.legacy);
    assert!(inspect(&data, 42 + 7 * DAY).is_err());
    assert!(inspect(&data[..HEADER], 43).is_err());
    for days in [0u8, 7, 14, 30] {
        let bytes = [&MARKER[..], &45u64.to_le_bytes(), &[days], &data].concat();
        assert!(!inspect(&bytes, 44).unwrap().0.ready);
        let due = 45 + u64::from(days) * DAY;
        assert_eq!(inspect(&bytes, due - 1).unwrap().0.ready, days > 0);
        assert!(!inspect(&bytes, due).unwrap().0.ready);
        assert!(inspect(&bytes[..PREFIX], 45).is_err());
    }
    let home = tempfile::tempdir().unwrap();
    let id = Uuid::new_v4();
    assert!(enroll(home.path(), id, id, "synthetic", || false).is_err());
    assert!(unlock(home.path(), id).is_err());
    assert!(!path(home.path(), id).exists());
}

#[test]
fn only_password_confirmation_restarts_the_reminder() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path();
    let id = Uuid::new_v4();
    let root = Uuid::new_v4();
    let mut data = vec![0; HEADER + 17];
    data[8..24].copy_from_slice(root.as_bytes());
    let file = path(home, id);
    files::private_dir(file.parent().unwrap()).unwrap();
    let sealed = wrap(id, &data, 42, DEFAULT_DAYS).unwrap();
    files::stage(&file, &sealed)
        .unwrap()
        .persist(&file)
        .unwrap();
    assert_eq!(status(home, id).unwrap().days, 14);
    assert!(unlock(home, id).is_err()); // Due, no system prompt.
    assert!(update_reminder(home, id, id, None, || true).is_err());
    assert!(update_reminder(home, id, root, Some(8), || true).is_err());
    assert!(update_reminder(home, id, root, None, || false).is_err());
    assert_eq!(fs::read(&file).unwrap(), *sealed);
    update_reminder(home, id, root, Some(30), || true).unwrap();
    assert!(!enrolled(home, id));
    update_reminder(home, id, root, None, || true).unwrap();
    assert!(enrolled(home, id));
    update_reminder(home, id, root, Some(0), || true).unwrap();
    assert!(unlock(home, id).is_err());
    assert_eq!(
        inspect(&read(home, id).unwrap(), now().unwrap()).unwrap().1,
        data
    );
}
