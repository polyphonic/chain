//! Decisions about a recovery manifest. Hosts stream bounded record bytes and
//! compare storage snapshots under their native cancellation and audit scopes.
use super::{json::Json, uuid, Code, Result};
use std::collections::HashSet;

pub(super) fn validate(row: &Json) -> Result<String> {
    if row.get("format").and_then(|v| v.str().ok()) != Some("polyphonic.chain.records")
        || row.get("version").and_then(|v| v.int().ok()) != Some(1)
    {
        return Err(Code::Unsupported);
    }
    let ids = row.get("ids").ok_or(Code::InvalidInput)?.array()?;
    if ids.len() > 10_000 {
        return Err(Code::InvalidInput);
    }
    let mut seen = HashSet::with_capacity(ids.len());
    for id in ids {
        if !seen.insert(uuid(id.str()?)?) {
            return Err(Code::InvalidInput);
        }
    }
    Ok(String::new())
}
