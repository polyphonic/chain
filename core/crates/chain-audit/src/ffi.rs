//! Native adapter entry points for the same Rust store and disclosure gate.
//! Pointer/lifetime/serialization contracts are in include/ChainAudit.h.
use super::{
    owner::{Disclosure, OwnerSource, Purpose, ReadError},
    AuditStore, Details, Error,
};
use chain_engine::{
    authz::AuditEvent,
    record::{json, Code, Item},
};
use std::{
    ffi::c_void,
    panic::{catch_unwind, AssertUnwindSafe},
    path::Path,
    ptr, slice, str,
};
use uuid::Uuid;

type Check = unsafe extern "C" fn(*mut c_void, *const u8, *const u8, *const u8, usize) -> i32;
type Read = unsafe extern "C" fn(*mut c_void, *const u8, *mut *const u8, *mut usize) -> i32;
type Deliver = unsafe extern "C" fn(*mut c_void, *const u8, usize, *const u8, usize, f64);
#[repr(C)]
pub struct OwnerCallbacks {
    context: *mut c_void,
    check: Option<Check>,
    read: Option<Read>,
    deliver: Option<Deliver>,
}

fn status(error: Error) -> i32 {
    match error {
        Error::Invalid => 1,
        Error::Unavailable => 2,
        Error::Missing => 3,
        Error::Exists => 4,
        Error::UnsafeLocation => 5,
        Error::WrongStore => 6,
    }
}
fn run(f: impl FnOnce() -> Result<(), i32>) -> i32 {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => 0,
        Ok(Err(code)) => code,
        Err(_) => 2,
    }
}
// SAFETY: the caller supplies readable memory of the stated extent for 'a.
unsafe fn bytes<'a>(p: *const u8, len: usize, max: usize) -> Result<&'a [u8], i32> {
    if p.is_null() || len == 0 || len > max {
        return Err(1);
    }
    Ok(unsafe { slice::from_raw_parts(p, len) })
}
unsafe fn text<'a>(p: *const u8, len: usize, max: usize) -> Result<&'a str, i32> {
    str::from_utf8(unsafe { bytes(p, len, max)? }).map_err(|_| 1)
}
// All exported functions are private to the Rust module; foreign callers own
// the pointers and follow the documented contracts.
#[no_mangle]
unsafe extern "C" fn chain_audit_open(
    root: *const u8,
    len: usize,
    vault: *const [u8; 16],
    key: *const [u8; 32],
    create_new: u32,
    out: *mut *mut AuditStore,
) -> i32 {
    if out.is_null() {
        return 1;
    }
    unsafe {
        *out = ptr::null_mut();
    }
    run(|| {
        let root = Path::new(unsafe { text(root, len, 32768)? });
        let vault = Uuid::from_bytes(*unsafe { vault.as_ref() }.ok_or(1)?);
        let key = unsafe { key.as_ref() }.ok_or(1)?;
        let db = match create_new {
            0 => AuditStore::open(root, vault, key),
            1 => AuditStore::create(root, vault, key),
            _ => return Err(1),
        }
        .map_err(status)?;
        unsafe {
            *out = Box::into_raw(Box::new(db));
        }
        Ok(())
    })
}
#[no_mangle]
unsafe extern "C" fn chain_audit_close(db: *mut AuditStore) {
    if !db.is_null() {
        drop(unsafe { Box::from_raw(db) });
    }
}

#[cfg(target_vendor = "apple")]
#[no_mangle]
unsafe extern "C" fn chain_audit_apple_enroll(
    root: *const u8,
    root_len: usize,
    scope: *const u8,
    scope_len: usize,
    vault: *const [u8; 16],
    context: *mut c_void,
    read: Option<unsafe extern "C" fn(*mut c_void, *mut [u8; 33]) -> i32>,
    save: Option<unsafe extern "C" fn(*mut c_void, *const [u8; 33]) -> i32>,
    out: *mut *mut AuditStore,
) -> i32 {
    let Some(out) = (unsafe { out.as_mut() }) else {
        return 1;
    };
    *out = ptr::null_mut();
    run(|| {
        let root = Path::new(unsafe { text(root, root_len, 32768)? }).to_path_buf();
        let scope = unsafe { text(scope, scope_len, 64)? };
        let vault = Uuid::from_bytes(*unsafe { vault.as_ref() }.ok_or(1)?);
        let (read, save) = (read.ok_or(1)?, save.ok_or(1)?);
        let enrollment =
            super::enrollment::AppleEnrollment::in_root(root, scope, vault).map_err(status)?;
        let db = enrollment
            .enroll(
                |state| match unsafe { read(context, state) } {
                    0 => Ok(true),
                    3 => Ok(false),
                    _ => Err(Error::Unavailable),
                },
                |state| {
                    if unsafe { save(context, state) } == 0 {
                        Ok(())
                    } else {
                        Err(Error::Unavailable)
                    }
                },
            )
            .map_err(status)?;
        *out = Box::into_raw(Box::new(db));
        Ok(())
    })
}
#[no_mangle]
#[cfg(target_vendor = "apple")]
unsafe extern "C" fn chain_audit_apple_catalog_state(
    root: *const u8,
    root_len: usize,
    scope: *const u8,
    account: *const u8,
    write: u32,
    state: *mut [u8; 33],
    context: *mut c_void,
    read: Option<unsafe extern "C" fn(*mut c_void, *mut [u8; 33]) -> i32>,
    save: Option<unsafe extern "C" fn(*mut c_void, *const [u8; 33]) -> i32>,
) -> i32 {
    run(|| {
        let root = Path::new(unsafe { text(root, root_len, 32768)? });
        let scope = unsafe { text(scope, 64, 64)? };
        let account = unsafe { text(account, 64, 64)? };
        let state = unsafe { state.as_mut() }.ok_or(1)?;
        let (read, save) = (read.ok_or(1)?, save.ok_or(1)?);
        if write > 1 {
            return Err(1);
        }
        match super::key_catalog::access(
            root,
            scope,
            account,
            write == 1,
            state,
            |key| match unsafe { read(context, key) } {
                0 => Ok(true),
                3 => Ok(false),
                _ => Err(Error::Unavailable),
            },
            |key| {
                if unsafe { save(context, key) } == 0 {
                    Ok(())
                } else {
                    Err(Error::Unavailable)
                }
            },
        ) {
            Ok(true) => Ok(()),
            Ok(false) => Err(3),
            // A missing enrolled *catalog* must never look like a missing account.
            Err(Error::Missing) => Err(6),
            Err(e) => Err(status(e)),
        }
    })
}
#[no_mangle]
unsafe extern "C" fn chain_audit_apple_scope(
    group: *const u8,
    group_len: usize,
    namespace: *const u8,
    namespace_len: usize,
    out: *mut [u8; 64],
) -> i32 {
    run(|| {
        let group = if group_len == 0 {
            ""
        } else {
            unsafe { text(group, group_len, 32768)? }
        };
        let namespace = unsafe { text(namespace, namespace_len, 32768)? };
        let out = unsafe { out.as_mut() }.ok_or(1)?;
        out.copy_from_slice(super::apple_receipt_scope(group, namespace).as_bytes());
        Ok(())
    })
}

#[no_mangle]
unsafe extern "C" fn chain_audit_apple_key_account(
    location: *const u8,
    location_len: usize,
    vault: *const [u8; 16],
    out: *mut [u8; 64],
) -> i32 {
    run(|| {
        let location = unsafe { text(location, location_len, 32768)? };
        let vault = Uuid::from_bytes(*unsafe { vault.as_ref() }.ok_or(1)?);
        let out = unsafe { out.as_mut() }.ok_or(1)?;
        out.copy_from_slice(super::apple_key_account(location, vault).as_bytes());
        Ok(())
    })
}
#[no_mangle]
unsafe extern "C" fn chain_audit_append(db: *mut AuditStore, p: *const u8, n: usize) -> i32 {
    run(|| {
        let db = unsafe { db.as_ref() }.ok_or(1)?;
        let input = json::parse(unsafe { bytes(p, n, 8192)? }).map_err(|_| 1)?;
        let event = AuditEvent::from_json(&input).map_err(|_| 1)?;
        db.append(&event, &Details::for_event(&event))
            .map_err(status)
    })
}

#[no_mangle]
unsafe extern "C" fn chain_audit_append_chainpass(
    db: *const AuditStore,
    p: *const u8,
    n: usize,
    tool: *const u8,
    tool_len: usize,
) -> i32 {
    run(|| {
        let db = unsafe { db.as_ref() }.ok_or(1)?;
        let input = json::parse(unsafe { bytes(p, n, 8192)? }).map_err(|_| 1)?;
        let event = AuditEvent::from_json(&input).map_err(|_| 1)?;
        let name = unsafe { text(tool, tool_len, 64)? };
        if event.operation != "authentication"
            || !event.actor.starts_with("agent:")
            || event.item_id.is_none()
            || !chain_engine::mcp::PASS_TOOLS
                .iter()
                .any(|(t, _)| *t == name)
        {
            return Err(1);
        }
        // Older native clients share this database. Keep the existing action
        // and operation vocabulary; the only detail is a fixed tool identifier.
        let mut details = Details::for_event(&event);
        details.fields.push(name.into());
        db.append(&event, &details).map_err(status)
    })
}

#[no_mangle]
unsafe extern "C" fn chain_audit_append_granted_read(
    db: *const AuditStore,
    p: *const u8,
    n: usize,
    field: *const u8,
    field_len: usize,
    grant: *const [u8; 16],
    on_use: bool,
) -> i32 {
    run(|| {
        let db = unsafe { db.as_ref() }.ok_or(1)?;
        let input = json::parse(unsafe { bytes(p, n, 8192)? }).map_err(|_| 1)?;
        let event = AuditEvent::from_json(&input).map_err(|_| 1)?;
        let details = Details {
            action: super::Action::AgentRead,
            fields: vec![unsafe { text(field, field_len, 64)? }.into()],
            grant: Some(Uuid::from_bytes(*unsafe { grant.as_ref() }.ok_or(1)?)),
            approval: Some(if on_use {
                super::Approval::OnUse
            } else {
                super::Approval::Automatic
            }),
        };
        db.append(&event, &details).map_err(status)
    })
}

struct NativeOwner<'a> {
    ctx: *mut c_void,
    check: Check,
    read: Read,
    vault: Uuid,
    id: Uuid,
    expected: &'a str,
}
fn host_result(code: i32) -> Result<(), Code> {
    match code {
        0 => Ok(()),
        3 => Err(Code::NotFound),
        8 => Err(Code::Conflict),
        9 => Err(Code::Expired),
        // Any unexpected native status fails closed.
        _ => Err(Code::Denied),
    }
}
impl OwnerSource for NativeOwner<'_> {
    fn vault(&self) -> Uuid {
        self.vault
    }
    fn check_session(&mut self) -> Result<(), Code> {
        host_result(unsafe {
            (self.check)(
                self.ctx,
                self.vault.as_bytes().as_ptr(),
                self.id.as_bytes().as_ptr(),
                self.expected.as_ptr(),
                self.expected.len(),
            )
        })
    }
    fn read(&mut self, id: Uuid) -> Result<Item, Code> {
        let mut p = ptr::null();
        let mut len = 0;
        host_result(unsafe { (self.read)(self.ctx, id.as_bytes().as_ptr(), &mut p, &mut len) })?;
        Item::decode(unsafe { bytes(p, len, 1_048_576) }.map_err(|_| Code::InvalidInput)?)
    }
    fn revision(&mut self, _: Uuid) -> Result<String, Code> {
        // The native checkpoint always validates the reviewed revision as
        // well as the session. disclose checks it adjacent to this call.
        Ok(self.expected.to_owned())
    }
}

#[no_mangle]
unsafe extern "C" fn chain_audit_owner_read(
    db: *mut AuditStore,
    owner: *const OwnerCallbacks,
    purpose: u32,
    id: *const [u8; 16],
    revision: *const u8,
    revision_len: usize,
    field: *const u8,
    field_len: usize,
) -> i32 {
    run(|| {
        let db = unsafe { db.as_ref() }.ok_or(1)?;
        let callbacks = unsafe { owner.as_ref() }.ok_or(1)?;
        let deliver = callbacks.deliver.ok_or(1)?;
        let id = Uuid::from_bytes(*unsafe { id.as_ref() }.ok_or(1)?);
        let revision = unsafe { text(revision, revision_len, 80)? };
        let field = unsafe { text(field, field_len, 64)? };
        let purpose = match purpose {
            1 => Purpose::LiveCode,
            2 => Purpose::PreviewAttachment,
            3 => Purpose::ShareAttachment,
            _ => return Err(1),
        };
        let mut source = NativeOwner {
            ctx: callbacks.context,
            check: callbacks.check.ok_or(1)?,
            read: callbacks.read.ok_or(1)?,
            vault: db.vault(),
            id,
            expected: revision,
        };
        let result = db
            .disclose(&mut source, id, revision, field, purpose)
            .map_err(|e| match e {
                ReadError::Audit(e) => status(e),
                ReadError::Record(code) => match code {
                    Code::NotFound => 3,
                    Code::Denied => 7,
                    Code::Conflict => 8,
                    Code::Expired => 9,
                    Code::Unsupported => 10,
                    _ => 1,
                },
            })?;
        match result {
            Disclosure::LiveCode { code, expires_at } => unsafe {
                deliver(
                    callbacks.context,
                    ptr::null(),
                    0,
                    code.as_ptr(),
                    code.len(),
                    expires_at,
                )
            },
            Disclosure::Attachment { filename, bytes } => unsafe {
                deliver(
                    callbacks.context,
                    filename.as_ptr(),
                    filename.len(),
                    bytes.as_ptr(),
                    bytes.len(),
                    0.,
                )
            },
        }
        Ok(())
    })
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PageRequest {
    limit: i64,
    actor: Option<String>,
    #[serde(rename = "itemID")]
    item: Option<String>,
    outcome: Option<String>,
    since: Option<f64>,
    until: Option<f64>,
    before: Option<super::Cursor>,
    #[serde(default)]
    ascending: bool,
}

#[no_mangle]
unsafe extern "C" fn chain_audit_owner_page(
    db: *mut AuditStore,
    p: *const u8,
    n: usize,
    context: *mut c_void,
    receive: Option<unsafe extern "C" fn(*mut c_void, *const u8, usize)>,
) -> i32 {
    run(|| {
        let db = unsafe { db.as_ref() }.ok_or(1)?;
        let receive = receive.ok_or(1)?;
        let req: PageRequest =
            serde_json::from_slice(unsafe { bytes(p, n, 8192)? }).map_err(|_| 1)?;
        if !(1..=100).contains(&req.limit) {
            return Err(1);
        }
        let q = chain_engine::authz::AuditQuery {
            limit: req.limit,
            actor: req.actor,
            item_id: req.item,
            outcome: req.outcome,
            since: req.since,
            until: req.until,
        };
        let page = db
            .ordered_page(&q, req.before, req.ascending)
            .map_err(status)?;
        let data = page.owner_json(db).map_err(status)?;
        unsafe {
            receive(context, data.as_ptr(), data.len());
        }
        Ok(())
    })
}

impl super::Page {
    /// Identical receipt metadata and cursor precision for both native vaults.
    pub fn owner_json(self, db: &AuditStore) -> Result<Vec<u8>, super::Error> {
        let next = self.next;
        self.owner_json_with_cursor(next, Some(db.capacity_percent()?))
    }

    pub fn owner_json_with_cursor(
        self,
        next: impl serde::Serialize,
        capacity_percent: Option<u8>,
    ) -> Result<Vec<u8>, super::Error> {
        let mut rows = Vec::with_capacity(self.rows.len());
        for row in self.rows {
            let event: serde_json::Value =
                serde_json::from_str(&row.event.encode()).map_err(|_| super::Error::Invalid)?;
            let details = row.details;
            rows.push(serde_json::json!({
                "event": event, "action": details.action.name(), "fields": details.fields,
                "grantID": details.grant, "approval": details.approval.map(|a| match a {
                    super::Approval::Automatic => "automatic", super::Approval::OnUse => "onUse",
                })
            }));
        }
        serde_json::to_vec(
            &serde_json::json!({"rows": rows, "next": next, "capacityPercent": capacity_percent}),
        )
        .map_err(|_| super::Error::Invalid)
    }
}

#[no_mangle]
unsafe extern "C" fn chain_audit_repair_marker(
    db: *const AuditStore,
    source: *const u8,
    size: usize,
    authorize: bool,
) -> i32 {
    run(|| {
        unsafe { db.as_ref() }
            .ok_or(1)?
            .repair_marker(unsafe { text(source, size, 64)? }, authorize)
            .map_err(status)
    })
}

#[no_mangle]
unsafe extern "C" fn chain_audit_export_batch(
    db: *const AuditStore,
    after: i64,
    end: i64,
    through: *mut i64,
    context: *mut c_void,
    receive: Option<unsafe extern "C" fn(*mut c_void, *const u8, usize)>,
) -> i32 {
    run(|| {
        let db = unsafe { db.as_ref() }.ok_or(1)?;
        let through = unsafe { through.as_mut() }.ok_or(1)?;
        let receive = receive.ok_or(1)?;
        let (seq, data) = db.export_batch(after, end).map_err(status)?;
        unsafe {
            receive(context, data.as_ptr(), data.len());
        }
        *through = seq;
        Ok(())
    })
}
#[no_mangle]
unsafe extern "C" fn chain_audit_merge_batch(db: *const AuditStore, p: *const u8, n: usize) -> i32 {
    run(|| {
        unsafe { db.as_ref() }
            .ok_or(1)?
            .merge_batch(unsafe { bytes(p, n, 2 * 1024 * 1024)? })
            .map_err(status)
    })
}
#[no_mangle]
unsafe extern "C" fn chain_audit_capacity(
    db: *const AuditStore,
    allocated_bytes: *mut i64,
    limit_mib: *mut i64,
) -> i32 {
    run(|| {
        let (allocated, limit) = unsafe { db.as_ref() }
            .ok_or(1)?
            .capacity()
            .map_err(status)?;
        *unsafe { allocated_bytes.as_mut() }.ok_or(1)? = allocated;
        *unsafe { limit_mib.as_mut() }.ok_or(1)? = limit;
        Ok(())
    })
}
#[no_mangle]
unsafe extern "C" fn chain_audit_increase_capacity(db: *const AuditStore, limit_mib: i64) -> i32 {
    run(|| {
        unsafe { db.as_ref() }
            .ok_or(1)?
            .increase_capacity(limit_mib)
            .map_err(status)
    })
}
#[no_mangle]
unsafe extern "C" fn chain_audit_checkpoint(db: *const AuditStore) -> i32 {
    run(|| {
        unsafe { db.as_ref() }
            .ok_or(1)?
            .checkpoint()
            .map_err(status)
    })
}
