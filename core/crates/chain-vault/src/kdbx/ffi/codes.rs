use super::{
    call, edit_error, identifier, invalid, record, Category, FieldType, Session, StoragePolicy,
};
use crate::access::{Access, DocumentBinding};
use record::validate::{self, OtpProfile};
use std::{
    collections::HashMap,
    ffi::{c_char, c_void},
    ptr,
};
use uuid::Uuid;
use zeroize::Zeroize;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::CodeReader;

type Receive = extern "C" fn(*mut c_void, *const u8, usize);

struct Code(OtpProfile);
impl Drop for Code {
    fn drop(&mut self) {
        self.0.secret.zeroize();
    }
}

struct Codes {
    access: Access,
    profiles: HashMap<Uuid, Code>,
}

fn profile(item: &record::Item) -> Option<Code> {
    record::require_user_record(item).ok()?;
    if item.storage_policy() == StoragePolicy::LocalOnly {
        return None;
    }
    let mut profile = match item.summary.category {
        Category::Totp => validate::totp_from_item(item),
        Category::Login if item.field_type("otp") == FieldType::Mfa => {
            let value = item.field("otp")?;
            if value.starts_with("otpauth://") {
                validate::totp_from_uri(value)
            } else {
                OtpProfile::new(value, "SHA1", 6, 30, "", "")
            }
        }
        _ => return None,
    }
    .ok()?;
    profile.account.zeroize();
    profile.issuer.zeroize();
    Some(Code(profile))
}

// Only use this for an unrecognized active entry. A native TOTP URI is
// self-describing. Never interpret arbitrary strings, infer a login link or
// return a seed through the metadata or credential APIs.
fn native_code(session: &Session, id: Uuid) -> Option<Code> {
    let entry = session
        .database
        .entry(keepass::db::EntryId::from_uuid(id))?;
    if super::super::records::future_descriptor(&entry)
        || session.group_path(entry.parent().id().uuid()).is_err()
    {
        return None;
    }
    if let Some(text) = entry.get(super::super::records::DESCRIPTOR) {
        if let Ok(data) = serde_json::from_str::<serde_json::Value>(text) {
            if matches!(
                data["summary"]["category"].as_str(),
                Some("archived" | "deleted")
            ) || data["schemaVersion"].as_u64().is_some_and(|v| v > 3)
            {
                return None;
            }
        }
    }
    let mut profile = validate::totp_from_uri(entry.get("otp")?).ok()?;
    profile.account.zeroize();
    profile.issuer.zeroize();
    Some(Code(profile))
}

pub(super) fn native_period(session: &Session, id: Uuid) -> Option<i64> {
    native_code(session, id).map(|code| code.0.period)
}

#[no_mangle]
unsafe extern "C" fn chain_document_native_code(
    binding: &DocumentBinding,
    session: &Session,
    id: *const c_char,
    context: *mut c_void,
    receive: Receive,
) -> bool {
    call(|| {
        let id = unsafe { identifier(id)? };
        let bytes = binding.access(session)?.owner_code(id, |time| {
            if session.library_record(id).is_ok() {
                return Err(invalid("Choose a native code"));
            }
            let code =
                native_code(session, id).ok_or_else(|| invalid("Unavailable native code"))?;
            current(&code.0, time)
        })?;
        receive(context, bytes.as_ptr(), bytes.len());
        Ok(())
    })
    .is_some()
}

#[no_mangle]
extern "C" fn chain_document_codes(
    binding: &DocumentBinding,
    session: &Session,
    context: *mut c_void,
    receive: Receive,
) -> *mut Codes {
    call(|| {
        let access = binding.access(session)?;
        let (profiles, rows) = access.owner_read(session, "list", None, || {
            let mut profiles = HashMap::new();
            let mut rows = Vec::new();
            for (id, title) in session.entries() {
                let (code, revision) = match session.library_record(id) {
                    Ok(Some(item)) => (profile(&item), item.summary.revision_token()),
                    Ok(None) => continue,
                    Err(_) => (native_code(session, id), id.to_string()),
                };
                let Some(code) = code else { continue };
                rows.push(
                    serde_json::json!({"id":id,"title":title,"period":code.0.period,
                    "revision":revision, "excludedFromSearch":!session.entry_searchable(id)}),
                );
                if profiles.insert(id, code).is_some() {
                    return Err(invalid("Duplicate code identifier"));
                }
            }
            Ok((profiles, serde_json::to_vec(&rows)?))
        })?;
        receive(context, rows.as_ptr(), rows.len());
        Ok(Codes { access, profiles })
    })
    .map_or(ptr::null_mut(), |value| Box::into_raw(Box::new(value)))
}

#[no_mangle]
unsafe extern "C" fn chain_document_codes_current(
    codes: &Codes,
    id: *const c_char,
    context: *mut c_void,
    receive: Receive,
) -> bool {
    call(|| {
        let id = unsafe { identifier(id)? };
        let bytes = codes.access.owner_code(id, |time| {
            let otp = &codes
                .profiles
                .get(&id)
                .ok_or_else(|| invalid("Unknown code"))?
                .0;
            current(otp, time)
        })?;
        receive(context, bytes.as_ptr(), bytes.len());
        Ok(())
    })
    .is_some()
}

fn current(otp: &OtpProfile, time: f64) -> std::io::Result<zeroize::Zeroizing<Vec<u8>>> {
    let (code, expiry) = digits(otp, time)?;
    Ok(zeroize::Zeroizing::new(serde_json::to_vec(&(
        code.as_str(),
        expiry,
    ))?))
}

fn digits(otp: &OtpProfile, time: f64) -> std::io::Result<(zeroize::Zeroizing<String>, f64)> {
    let code = zeroize::Zeroizing::new(
        validate::otp_code(&otp.secret, otp.algorithm, otp.digits, otp.period, time)
            .map_err(edit_error)?,
    );
    let period = otp.period as f64;
    let expiry = ((time / period).floor() + 1.) * period;
    Ok((code, expiry))
}

#[no_mangle]
unsafe extern "C" fn chain_document_codes_close(codes: *mut Codes) {
    if !codes.is_null() {
        drop(unsafe { Box::from_raw(codes) });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kdbx::{archive, key, records};
    use std::{ffi::CString, fs};

    extern "C" fn collect(out: *mut c_void, bytes: *const u8, len: usize) {
        unsafe {
            (*out.cast::<Vec<u8>>()).extend_from_slice(std::slice::from_raw_parts(bytes, len))
        }
    }

    #[test]
    fn damaged_entry_can_only_supply_a_native_owner_code_on_the_reviewed_image() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("codes.kdbx");
        let password = Uuid::new_v4().to_string();
        let factors = || key(&password, None).unwrap();
        let mut db = keepass::Database::new();
        archive::initialize(&mut db);
        let root = db.root().id();
        let archive = archive::group(&db).unwrap().unwrap();
        let bin = db.recycle_bin().unwrap().id();
        let v1 = records::DESCRIPTOR;
        let mut add = |parent, descriptor, value| {
            let mut group = db.group_mut(parent).unwrap();
            let mut entry = group.add_entry();
            entry.set_unprotected("Title", "Synthetic");
            entry.set_protected("Password", "fixture password");
            entry.set_protected("otp", "otpauth://totp/Synthetic?secret=JBSWY3DPEHPK3PXP");
            entry.set_protected(descriptor, value);
            entry.id().uuid()
        };
        let active = add(root, v1, "{");
        let hidden = [
            add(root, "chain.v2.keepass.record", "{}"),
            add(root, v1, r#"{"schemaVersion":999}"#),
            add(root, v1, r#"{"summary":{"category":"archived"}}"#),
            add(archive, v1, "{"),
            add(bin, v1, "{"),
        ];
        db.save(&mut fs::File::create(&file).unwrap(), factors())
            .unwrap();
        let session = Session::open(&file, factors(), None).unwrap();
        let binding =
            DocumentBinding::register(&dir.path().join("catalog"), &file, &session, |_| {})
                .unwrap();
        let mut rows = Vec::<u8>::new();
        assert!(unsafe {
            super::super::chain_document_list(&session, ptr::from_mut(&mut rows).cast(), collect)
        });
        assert!(!String::from_utf8_lossy(&rows).contains("JBSWY"));
        let rows: Vec<serde_json::Value> = serde_json::from_slice(&rows).unwrap();
        assert_eq!(rows.len(), 4);
        assert!(rows
            .iter()
            .all(|row| row["recordRevision"].is_null() && row["category"].is_null()));
        assert_eq!(
            rows.iter()
                .filter(|row| row["nativeCodePeriod"] == 30)
                .count(),
            1
        );
        let read = |id: Uuid| {
            let id = CString::new(id.to_string()).unwrap();
            let mut bytes = Vec::<u8>::new();
            let ok = unsafe {
                chain_document_native_code(
                    &binding,
                    &session,
                    id.as_ptr(),
                    ptr::from_mut(&mut bytes).cast(),
                    collect,
                )
            };
            assert_eq!(ok, !bytes.is_empty());
            if ok {
                let (value, until): (String, f64) = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(value.len(), 6);
                assert!(until > 0.);
            }
            ok
        };
        assert!(read(active));
        for id in hidden {
            assert!(!read(id));
        }
        fs::write(&file, b"competing synthetic image").unwrap();
        assert!(!read(active));
    }
}
