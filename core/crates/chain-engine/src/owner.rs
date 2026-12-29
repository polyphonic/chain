//! Human-only JSON-RPC envelope. The adapter owns the private transport,
//! native authentication, cancellation and the authorization epoch.
use crate::record::{json, Value};

pub const MAX_REQUEST: usize = 1_048_576;
pub const VERSION: u32 = 1;

/// Protocol v1 vocabulary. Each host negotiates the subset it can actually
/// serve; membership in this table is not a grant or a capability assertion.
pub const SESSION_METHODS: [&str; 39] = [
    "archive.inspect",
    "archive.summaries",
    "audit.list",
    "autofill.code",
    "autofill.identities",
    "autofill.password",
    "capabilities",
    "favorite.get",
    "favorite.list",
    "folder.list",
    "generate",
    "grant.list",
    "grant.revocationPlan",
    "import.preview",
    "initialize",
    "library.list",
    "record.get",
    "record.disclose",
    "record.inspect",
    "record.list",
    "record.present",
    "record.search",
    "record.validate",
    "security.check",
    "session.activity",
    "session.lock",
    "session.status",
    "session.unlock",
    "totp.get",
    "totp.parse",
    "trash.inspect",
    "trash.list",
    "trash.summaries",
    "vault.changeToken",
    "vault.cloudBackup",
    "vault.list",
    "vault.snapshot",
    "vault.status",
    "field.copy",
];
pub const NATIVE_METHODS: [&str; 3] = ["totp.decodeQR", "wifi.qr", "file.preview"];
pub const MUTATIONS: [&str; 28] = [
    "archive.move",
    "archive.restore",
    "file.apply",
    "file.backup",
    "vault.initialize",
    "vault.rename",
    "vault.delete",
    "record.create",
    "record.replace",
    "record.password.edit",
    "record.delete",
    "record.batchCreate",
    "totp.link",
    "totp.import",
    "import.apply",
    "grant.create",
    "grant.revoke",
    "grant.revokeReviewed",
    "grant.replaceForItem",
    "grant.revokeAgent",
    "folder.replace",
    "folder.assign",
    "folder.repair",
    "favorite.set",
    "trash.move",
    "trash.restore",
    "trash.purge",
    "recoveryCode.use",
];

#[no_mangle]
pub extern "C" fn chain_engine_owner_protocol_version() -> u32 {
    VERSION
}

/// # Safety
/// `length` must be null or aligned and writable for one usize.
#[no_mangle]
pub unsafe extern "C" fn chain_engine_owner_method(
    mutating: u32,
    index: usize,
    length: *mut usize,
) -> *const u8 {
    let Some(length) = (unsafe { length.as_mut() }) else {
        return std::ptr::null();
    };
    let name = match mutating {
        0 => SESSION_METHODS.iter().chain(&NATIVE_METHODS).nth(index),
        1 => MUTATIONS.get(index),
        _ => None,
    };
    *length = name.map_or(0, |s| s.len());
    name.map_or(std::ptr::null(), |s| s.as_ptr())
}

fn failure(code: i32, id: Option<&Value>) -> String {
    json::encode_object(vec![
        ("error".into(), code.to_string()),
        ("id".into(), id.map_or_else(|| "null".into(), Value::encode)),
    ])
}

pub fn decode_request(frame: &[u8]) -> String {
    if frame.len() > MAX_REQUEST {
        return failure(-32700, None);
    }
    let Ok(value) = json::parse(frame).and_then(|j| Value::decode(&j)) else {
        return failure(-32700, None);
    };
    let Some(request) = value.as_object() else {
        return failure(-32600, None);
    };
    if !matches!(request.get("jsonrpc"), Some(Value::String(v)) if v == "2.0")
        || request
            .keys()
            .any(|k| !matches!(k, "jsonrpc" | "method" | "params" | "id"))
    {
        return failure(-32600, None);
    }
    let Some(Value::String(method)) = request.get("method") else {
        return failure(-32600, None);
    };
    let Some(id) = request.get("id") else {
        return failure(-32600, None);
    };
    if method.len() > 128
        || !(matches!(id, Value::Integer(_)) || matches!(id, Value::String(s) if s.len() <= 128))
    {
        return failure(-32600, None);
    }
    let params = match request.get("params") {
        None => "{}".into(),
        Some(obj @ Value::Object(_)) => obj.encode(),
        Some(_) => return failure(-32602, Some(id)),
    };
    json::encode_object(vec![
        ("id".into(), id.encode()),
        ("method".into(), json::encode_string(method)),
        ("params".into(), params),
    ])
}
