//! Device-local custody for the keys that protect individual receipt databases.
use crate::{
    enrollment::{database_exists, enroll_database, locked_directory},
    store::{check_files, connect, create_database, io_error, private},
    Error,
};
use rusqlite::{params, Connection, OptionalExtension};
use std::{fs, path::Path};
use uuid::Uuid;
use zeroize::Zeroizing;

/// The Apple document adapter and the signed sharing host use the same device catalog
/// as Keychain enrollment, but a separate directory and account for each KDBX.
pub fn open_document_history(
    root: &Path,
    scope: &str,
    vault: Uuid,
    read_key: impl Fn(&str, &mut [u8; 33]) -> Result<bool, Error>,
    save_key: impl Fn(&str, &[u8; 33]) -> Result<(), Error>,
) -> Result<crate::AuditStore, Error> {
    private(root, true)?;
    if scope.len() != 64 || !scope.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::Invalid);
    }
    let base = format!("group/{scope}");
    let marker = crate::apple_key_account(&format!("{base}/keepass"), vault);
    let recovery = root.join(format!("history-recovery-{scope}"));
    let pointer = recovery.join(format!("file-{}", vault.to_string().to_uppercase()));
    let (pool, folder, location, account, repaired) = match private(&pointer, false) {
        Err(Error::Missing) => {
            let folder = root.join("keepass");
            crate::enrollment::ensure_directory(&folder)?;
            (root.to_owned(), folder, base, marker.clone(), false)
        }
        Ok(()) => {
            // AppleHistoryRecovery publishes this pointer only after the new
            // catalog row, database and device-local repair marker are durable.
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Generation {
                version: u8,
                pool: Uuid,
                log: Uuid,
            }
            private(&recovery, true)?;
            if fs::metadata(&pointer).map_err(io_error)?.len() > 256 {
                return Err(Error::Invalid);
            }
            let generation: Generation =
                serde_json::from_slice(&fs::read(&pointer).map_err(io_error)?)
                    .map_err(|_| Error::Invalid)?;
            if generation.version != 1 {
                return Err(Error::Invalid);
            }
            let pool = recovery.join(generation.pool.to_string());
            private(&pool, true)?;
            let branch = generation.log.to_string().to_uppercase();
            let address = format!(
                "{base}/recovery/{}",
                generation.pool.to_string().to_uppercase()
            );
            let account = crate::apple_key_account(&format!("{address}/{branch}"), vault);
            (pool.clone(), pool.join(branch), address, account, true)
        }
        Err(error) => return Err(error),
    };
    let catalog = crate::apple_key_account(&location, Uuid::from_u128(2));
    let read_root = |state: &mut [u8; 33]| read_key(&catalog, state);
    let save_root = |state: &[u8; 33]| save_key(&catalog, state);
    let enrollment = crate::enrollment::AppleEnrollment::in_root(folder, scope, vault)?;
    let db = enrollment.enroll(
        |state| {
            let found = access(&pool, scope, &account, false, state, read_root, save_root)?;
            if repaired && (!found || state[0] != 1) {
                return Err(Error::WrongStore);
            }
            Ok(found)
        },
        |state| {
            access(
                &pool,
                scope,
                &account,
                true,
                &mut Zeroizing::new(*state),
                read_root,
                save_root,
            )
            .map(|_| ())
        },
    )?;
    if repaired {
        db.repair_marker(&marker, false)?;
    }
    Ok(db)
}

const SCHEMA: &str = "
CREATE TABLE keys (
    account TEXT PRIMARY KEY, state BLOB NOT NULL CHECK(length(state)=33)
) STRICT, WITHOUT ROWID;
PRAGMA application_id = 1128811348;
PRAGMA user_version = 1;";

pub(super) fn access(
    root: &Path,
    scope: &str,
    account: &str,
    write: bool,
    state: &mut [u8; 33],
    read_root: impl FnOnce(&mut [u8; 33]) -> Result<bool, Error>,
    save_root: impl Fn(&[u8; 33]) -> Result<(), Error>,
) -> Result<bool, Error> {
    if !root.is_absolute()
        || ![scope, account].iter().all(|s| {
            s.len() == 64
                && s.bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        })
    {
        return Err(Error::Invalid);
    }
    private(root, true)?;
    let directory = fs::canonicalize(root)
        .map_err(io_error)?
        .join(format!("key-catalog-v1-{scope}"));
    let lock = locked_directory(&directory)?;
    let path = directory.join("catalog.db");
    let mut root_state = Zeroizing::new([0; 33]);
    let has_key = read_root(&mut root_state)?;
    if !write && !has_key {
        // A lookup for a missing catalog key must not enroll a new Keychain item.
        return if database_exists(&path)? {
            Err(Error::WrongStore)
        } else {
            Ok(false)
        };
    }
    let db = enroll_database(
        lock,
        &path,
        |out| {
            out.copy_from_slice(root_state.as_slice());
            Ok(has_key)
        },
        save_root,
        |key, create| {
            if create {
                create_database(&path, key, |tx| Ok(tx.execute_batch(SCHEMA)?))?;
            }
            check_files(&path)?;
            let db = connect(&path, key)?;
            let application: i64 = db.query_row("PRAGMA application_id", [], |r| r.get(0))?;
            let version: i64 = db.query_row("PRAGMA user_version", [], |r| r.get(0))?;
            if (application, version) != (1128811348, 1) {
                return Err(Error::WrongStore);
            }
            Ok(db)
        },
    )?;
    if write {
        save(&db, account, state)?;
        return Ok(true);
    }
    let mut query = db.prepare("SELECT state FROM keys WHERE account=?")?;
    let found = query
        .query_row([account], |row| {
            let bytes = row.get_ref(0)?.as_blob()?;
            if bytes.len() == state.len() {
                state.copy_from_slice(bytes);
            }
            Ok(bytes.len())
        })
        .optional()?;
    match found {
        None => Ok(false),
        Some(33) if state[0] <= 1 => Ok(true),
        _ => Err(Error::WrongStore),
    }
}

fn save(db: &Connection, account: &str, state: &[u8; 33]) -> Result<(), Error> {
    match state[0] {
        0 => {
            db.execute(
                "INSERT INTO keys(account,state) VALUES(?,?)",
                params![account, state.as_slice()],
            )?;
        }
        1 => {
            let mut pending = Zeroizing::new(*state);
            pending[0] = 0;
            if db.execute(
                "UPDATE keys SET state=? WHERE account=? AND state=?",
                params![state.as_slice(), account, pending.as_slice()],
            )? != 1
            {
                return Err(Error::WrongStore);
            }
        }
        _ => return Err(Error::Invalid),
    }
    Ok(())
}
