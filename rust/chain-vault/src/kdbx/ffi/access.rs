use super::{call, edit_error, identifier, invalid, text, Session};
use crate::access::{DocumentBinding, DocumentEdit, ReceiptContext};
use chain_engine::{authz::Grant, record::json};
use std::{
    ffi::{c_char, c_void},
    io,
    path::Path,
    ptr,
};
type Receive = extern "C" fn(*mut c_void, *const u8, usize);

#[no_mangle]
unsafe extern "C" fn chain_document_vault_aliases(
    directory: *const c_char,
    request: *const c_char,
    context: *mut c_void,
    receive: Receive,
) -> bool {
    call(|| {
        let request = serde_json::from_str(unsafe { text(request)? })?;
        let result = crate::aliases::apply(Path::new(unsafe { text(directory)? }), request)?;
        let bytes = serde_json::to_vec(&result)?;
        receive(context, bytes.as_ptr(), bytes.len());
        Ok(())
    })
    .is_some()
}

#[cfg(target_vendor = "apple")]
#[no_mangle]
unsafe extern "C" fn chain_document_activity_page(
    binding: &DocumentBinding,
    session: &Session,
    time: f64,
    sequence: i64,
    portable_id: *const c_char,
    context: *mut c_void,
    receive: Receive,
) -> bool {
    call(|| {
        let before = (sequence != 0).then_some(chain_audit::Cursor { time, sequence });
        let portable = (!portable_id.is_null())
            .then(|| unsafe { text(portable_id) }.map(|id| (time, id)))
            .transpose()?;
        let bytes = binding.activity_page(session, before, portable)?;
        receive(context, bytes.as_ptr(), bytes.len());
        Ok(())
    })
    .is_some()
}

#[cfg(target_vendor = "apple")]
#[no_mangle]
extern "C" fn chain_document_history_batch(
    binding: &DocumentBinding,
    session: &Session,
    after: i64,
    end: i64,
    context: *mut c_void,
    receive: Receive,
) -> bool {
    call(|| {
        let bytes = binding.history_batch(session, after, end)?;
        receive(context, bytes.as_ptr(), bytes.len());
        Ok(())
    })
    .is_some()
}

#[no_mangle]
unsafe extern "C" fn chain_document_bind(
    session: &Session,
    directory: *const c_char,
    source: *const c_char,
) -> *mut DocumentBinding {
    unsafe { chain_document_bind_checked(session, directory, source, ptr::null_mut()) }
}

#[no_mangle]
unsafe extern "C" fn chain_document_bind_checked(
    session: &Session,
    directory: *const c_char,
    source: *const c_char,
    failed_history: *mut [u8; 16],
) -> *mut DocumentBinding {
    if let Some(id) = unsafe { failed_history.as_mut() } {
        *id = [0; 16];
    }
    call(|| {
        DocumentBinding::register(
            Path::new(unsafe { text(directory)? }),
            Path::new(unsafe { text(source)? }),
            session,
            |vault| {
                if let Some(id) = unsafe { failed_history.as_mut() } {
                    *id = *vault.as_bytes();
                }
            },
        )
    })
    .map_or(ptr::null_mut(), |value| Box::into_raw(Box::new(value)))
}

#[no_mangle]
unsafe extern "C" fn chain_document_reopen(
    binding: &DocumentBinding,
    current: &Session,
    working: *const c_char,
    provider: *const c_char,
    retry: &mut bool,
) -> *mut Session {
    *retry = false;
    super::handle(call(|| {
        // Never register a new path or inherit a different vault's history or grants.
        let path = Path::new(unsafe { text(working)? });
        let source = Path::new(unsafe { text(provider)? });
        let reopen = || {
            binding.access(current)?;
            current.unchanged()?;
            let next = Session::open(path, current.key.clone(), None)?;
            binding.check_replacement(&next, source)?;
            Ok(next)
        };
        reopen().inspect_err(|error: &io::Error| {
            use io::ErrorKind::*;
            *retry = matches!(
                error.kind(),
                Interrupted | WouldBlock | TimedOut | NotFound | ResourceBusy
            );
        })
    }))
}

#[no_mangle]
extern "C" fn chain_document_catalog_id(
    binding: &DocumentBinding,
    context: *mut c_void,
    receive: Receive,
) {
    let text = binding.catalog_id().to_string();
    receive(context, text.as_ptr(), text.len());
}

#[no_mangle]
extern "C" fn chain_document_backup_id(
    binding: &DocumentBinding,
    context: *mut c_void,
    receive: Receive,
) -> bool {
    call(|| {
        let text = binding.backup_id()?.to_string();
        receive(context, text.as_ptr(), text.len());
        Ok(())
    })
    .is_some()
}

#[no_mangle]
unsafe extern "C" fn chain_document_unbind(binding: *mut DocumentBinding) {
    if !binding.is_null() {
        drop(unsafe { Box::from_raw(binding) });
    }
}

#[cfg(target_vendor = "apple")]
#[no_mangle]
extern "C" fn chain_document_grant_stamp(
    binding: &DocumentBinding,
    context: *mut c_void,
    receive: Receive,
) -> bool {
    call(|| {
        let stamp = binding.grant_stamp()?;
        receive(context, stamp.as_ptr(), stamp.len());
        Ok(())
    })
    .is_some()
}

#[no_mangle]
extern "C" fn chain_document_grants(
    binding: &DocumentBinding,
    session: &Session,
    context: *mut c_void,
    receive: Receive,
) -> bool {
    call(|| {
        let access = binding.access(session)?;
        let grants = access.list(session)?;
        let encoded = format!(
            "[{}]",
            grants
                .iter()
                .map(Grant::encode)
                .collect::<Vec<_>>()
                .join(",")
        );
        receive(context, encoded.as_ptr(), encoded.len());
        Ok(())
    })
    .is_some()
}

#[no_mangle]
extern "C" fn chain_document_activity(
    binding: &DocumentBinding,
    session: &Session,
    context: *mut c_void,
    receive: Receive,
) -> bool {
    call(|| {
        let events = binding.access(session)?.recent_activity(session)?;
        let encoded = format!(
            "[{}]",
            events
                .iter()
                .map(|e| e.encode())
                .collect::<Vec<_>>()
                .join(",")
        );
        receive(context, encoded.as_ptr(), encoded.len());
        Ok(())
    })
    .is_some()
}

#[no_mangle]
unsafe extern "C" fn chain_document_replace_grants(
    binding: &DocumentBinding,
    session: &Session,
    id: *const c_char,
    revision: *const c_char,
    bytes: *const u8,
    length: usize,
) -> bool {
    call(|| {
        if bytes.is_null() || length > 1_048_576 {
            return Err(invalid("Invalid policy review"));
        }
        let input = json::parse(unsafe { std::slice::from_raw_parts(bytes, length) })
            .map_err(edit_error)?;
        input
            .only_keys(&["expected", "desired"])
            .map_err(edit_error)?;
        let grants = |key| -> io::Result<Vec<Grant>> {
            input
                .get(key)
                .ok_or_else(|| invalid("Missing grant review"))?
                .array()
                .map_err(edit_error)?
                .iter()
                .map(|row| Grant::from_json(row).map_err(edit_error))
                .collect()
        };
        binding.access(session)?.replace_item(
            session,
            unsafe { identifier(id)? },
            unsafe { text(revision)? },
            &grants("expected")?,
            &grants("desired")?,
        )
    })
    .is_some()
}

#[no_mangle]
unsafe extern "C" fn chain_document_authorized_read(
    binding: &DocumentBinding,
    session: &Session,
    id: *const c_char,
    context: *mut c_void,
    read: extern "C" fn(*mut c_void) -> bool,
) -> bool {
    unsafe { chain_document_authorized_read_for(binding, session, id, 0, context, read) }
}

#[no_mangle]
unsafe extern "C" fn chain_document_authorized_read_for(
    binding: &DocumentBinding,
    session: &Session,
    id: *const c_char,
    purpose: u8,
    context: *mut c_void,
    read: extern "C" fn(*mut c_void) -> bool,
) -> bool {
    call(|| {
        let id = if id.is_null() {
            None
        } else {
            Some(unsafe { identifier(id)? })
        };
        let purpose = match purpose {
            0 => ReceiptContext::Ordinary,
            1 | 2 if id.is_some() => ReceiptContext::Attachment {
                sharing: purpose == 2,
            },
            _ => return Err(invalid("Invalid read purpose")),
        };
        binding.access(session)?.owner_read_with_context(
            session,
            if id.is_some() { "read" } else { "list" },
            id,
            purpose,
            || {
                if read(context) {
                    Ok(())
                } else {
                    Err(invalid("Record read failed"))
                }
            },
        )
    })
    .is_some()
}

#[no_mangle]
extern "C" fn chain_document_begin_edit(
    binding: &DocumentBinding,
    session: &Session,
) -> *mut DocumentEdit {
    call(|| binding.begin_edit(session))
        .map_or(ptr::null_mut(), |value| Box::into_raw(Box::new(value)))
}
#[no_mangle]
extern "C" fn chain_document_finish_edit(
    edit: &mut DocumentEdit,
    session: &Session,
    merged: bool,
) -> bool {
    call(|| edit.finish(session, merged)).is_some()
}
#[no_mangle]
unsafe extern "C" fn chain_document_end_edit(edit: *mut DocumentEdit) {
    if !edit.is_null() {
        drop(unsafe { Box::from_raw(edit) });
    }
}
