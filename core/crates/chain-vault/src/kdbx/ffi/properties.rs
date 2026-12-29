use super::{call, secret, text, Session};
use crate::{invalid, kdbx::document::Portable};
use keepass::config::OuterCipherConfig;
use std::ffi::{c_char, c_void};

#[no_mangle]
extern "C" fn chain_document_properties(
    session: &Session,
    context: *mut c_void,
    receive: extern "C" fn(*mut c_void, *const u8, usize),
) -> bool {
    call(|| {
        let db = &session.database;
        let cipher = match db.config.outer_cipher_config {
            OuterCipherConfig::AES256 => "AES-256",
            OuterCipherConfig::Twofish => "Twofish",
            OuterCipherConfig::ChaCha20 => "ChaCha20",
            _ => "Other",
        };
        let data = serde_json::to_vec(&serde_json::json!({
            "name": db.meta.database_name.as_deref().unwrap_or_default(),
            "description": db.meta.database_description.as_deref().unwrap_or_default(),
            "cipher": cipher,
        }))?;
        receive(context, data.as_ptr(), data.len());
        Ok(())
    })
    .is_some()
}

#[no_mangle]
unsafe extern "C" fn chain_document_set_properties(
    session: &mut Session,
    name: *const c_char,
    description: *const c_char,
) -> bool {
    call(|| {
        let name = unsafe { text(name)? };
        let description = unsafe { text(description)? };
        let meta = &session.database.meta;
        let mut fields = Vec::new();
        if name != meta.database_name.as_deref().unwrap_or_default() {
            if name.len() > 256 || name.chars().any(char::is_control) {
                return Err(invalid("Invalid database name"));
            }
            fields.extend([("DatabaseName", name), ("DatabaseNameChanged", "")]);
        }
        if description != meta.database_description.as_deref().unwrap_or_default() {
            if description.len() > 16_384
                || description
                    .chars()
                    .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
            {
                return Err(invalid("Invalid database description"));
            }
            fields.extend([
                ("DatabaseDescription", description),
                ("DatabaseDescriptionChanged", ""),
            ]);
        }
        let mut candidate = session.portable.clone();
        candidate.update_meta(&fields)?;
        let db = candidate.model()?;
        if db.meta.database_name.as_deref().unwrap_or_default() != name
            || db.meta.database_description.as_deref().unwrap_or_default() != description
        {
            return Err(invalid("Database properties did not round-trip"));
        }
        session.portable = candidate;
        session.database = db;
        Ok(())
    })
    .is_some()
}

#[no_mangle]
unsafe extern "C" fn chain_document_change_password(
    session: &mut Session,
    current: *const u8,
    current_length: usize,
    replacement: *const u8,
    replacement_length: usize,
) -> bool {
    call(|| {
        let current = unsafe { secret(current, current_length)? };
        let replacement = unsafe { secret(replacement, replacement_length)? };
        if current == replacement {
            return Err(invalid("Choose a different master password"));
        }
        // Reauthenticate the original ciphertext through KeePass. Cloning the
        // composite key retains the exact key file and challenge-response slot.
        Portable::open(
            &session.original,
            &session.key.clone().with_password(current),
        )?;
        let mut candidate = session.portable.clone();
        candidate.update_meta(&[("MasterKeyChanged", "")])?;
        session.install_document(candidate, std::iter::empty())?;
        session.key = session.key.clone().with_password(replacement);
        Ok(())
    })
    .is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kdbx::key;
    use uuid::Uuid;

    #[test]
    fn password_change_preserves_database_properties_and_secondary_factor() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("test.kdbx");
        let factor = dir.path().join("factor");
        std::fs::write(&factor, [7; 32]).unwrap();
        let old = Uuid::new_v4().to_string();
        let new = Uuid::new_v4().to_string();
        for cipher in [
            OuterCipherConfig::AES256,
            OuterCipherConfig::Twofish,
            OuterCipherConfig::ChaCha20,
        ] {
            let old_key = key(&old, Some(&factor)).unwrap();
            let mut db = keepass::Database::new();
            db.config.outer_cipher_config = cipher;
            db.meta.default_username = Some("synthetic user".to_owned());
            let mut original = Vec::new();
            db.save(&mut original, old_key.clone()).unwrap();
            std::fs::write(&file, &original).unwrap();
            let mut session = Session::open(&file, old_key.clone(), None).unwrap();
            let root = session.root_id();
            let change = |s: &mut Session, before: &str, after: &str| unsafe {
                chain_document_change_password(
                    s,
                    before.as_ptr(),
                    before.len(),
                    after.as_ptr(),
                    after.len(),
                )
            };
            assert!(!change(&mut session, "wrong", &new));
            assert!(!change(&mut session, &old, &old));
            assert!(!change(&mut session, &old, ""));
            assert_eq!(std::fs::read(&file).unwrap(), original);
            assert!(unsafe {
                chain_document_set_properties(
                    &mut session,
                    c"Name & <Test>".as_ptr(),
                    c"line\nnext".as_ptr(),
                )
            });
            assert!(change(&mut session, &old, &new));
            assert!(super::super::chain_document_save(&mut session));
            assert!(Session::open(&file, old_key, None).is_err());
            assert!(Session::open(&file, key(&new, None).unwrap(), None).is_err());
            let saved = Session::open(&file, key(&new, Some(&factor)).unwrap(), None).unwrap();
            assert_eq!(saved.root_id(), root);
            assert_eq!(saved.database.config, db.config);
            let meta = saved.database.meta;
            assert_eq!(meta.database_name.as_deref(), Some("Name & <Test>"));
            assert_eq!(meta.database_description.as_deref(), Some("line\nnext"));
            assert_eq!(meta.default_username, db.meta.default_username);
            assert!(meta.database_name_changed.is_some());
            assert!(meta.database_description_changed.is_some());
            assert!(meta.master_key_changed.is_some());
        }
    }
}
