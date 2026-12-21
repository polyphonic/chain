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
        Category::Password if item.field_type("otp") == FieldType::Mfa => {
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
                let Ok(item) = session.record(id) else {
                    continue;
                };
                let Some(code) = profile(&item) else { continue };
                rows.push(
                    serde_json::json!({"id":id,"title":title,"period":code.0.period,
                    "revision":item.summary.revision_token()}),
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
            let code = zeroize::Zeroizing::new(
                validate::otp_code(&otp.secret, otp.algorithm, otp.digits, otp.period, time)
                    .map_err(edit_error)?,
            );
            let period = otp.period as f64;
            let expiry = ((time / period).floor() + 1.) * period;
            Ok(zeroize::Zeroizing::new(serde_json::to_vec(&(
                code.as_str(),
                expiry,
            ))?))
        })?;
        receive(context, bytes.as_ptr(), bytes.len());
        Ok(())
    })
    .is_some()
}

#[no_mangle]
unsafe extern "C" fn chain_document_codes_close(codes: *mut Codes) {
    if !codes.is_null() {
        drop(unsafe { Box::from_raw(codes) });
    }
}
