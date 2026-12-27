//! Read-only import of older one-file receipts. A completed import can be
//! repeated after a crash; conflicts abort the whole SQL transaction.
use super::{exists, publish, unavailable as bad};
use crate::{access::PortableReceipt, files};
use chain_audit::{Action, Details, Edit, Row};
use chain_engine::authz::AuditEvent;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{fs, io, path::Path};
use uuid::Uuid;

fn id(value: &str) -> io::Result<Uuid> {
    let uuid = Uuid::parse_str(value).map_err(|_| bad())?;
    if uuid.is_nil() || !uuid.to_string().eq_ignore_ascii_case(value) {
        return Err(bad());
    }
    Ok(uuid)
}

// These formats stored only the request UUID. Derive distinct, repeatable
// event UUIDs from the source format and phase, never from a credential.
fn event_id(kind: &[u8], request: Uuid, status: &str) -> String {
    let hash = Sha256::new()
        .chain_update(kind)
        .chain_update(request.as_bytes())
        .chain_update(status)
        .finalize();
    let mut bytes = [0; 16];
    bytes.copy_from_slice(&hash[..16]);
    uuid::Builder::from_custom_bytes(bytes)
        .into_uuid()
        .to_string()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Login {
    request: String,
    time: f64,
    operation: String,
    status: String,
    item: Option<String>,
    agent: Option<String>,
    field: Option<String>,
}

pub(super) fn windows(dir: &Path) -> io::Result<Vec<Row>> {
    let mut rows = Vec::new();
    collect(&dir.join("history"), &mut rows, |path, bytes| {
        let r: Login = serde_json::from_slice(bytes).map_err(|_| bad())?;
        let request = id(&r.request)?;
        let name = format!("{request}-{}.json", r.status);
        if path.file_name().and_then(|s| s.to_str()) != Some(&name)
            || (r.agent.is_some() && r.operation != "read")
            || (r.field.is_some()
                && (r.operation != "read"
                    || !matches!(r.field.as_deref(), Some("username" | "password"))))
            || (r.item.is_none() != (r.operation == "list"))
        {
            return Err(bad());
        }
        let operation = match r.operation.as_str() {
            "list" | "read" | "create" | "update" => &r.operation,
            "purge" => "delete",
            _ => return Err(bad()),
        };
        let outcome = match r.status.as_str() {
            "completed" => "succeeded",
            "started" | "failed" => &r.status,
            _ => return Err(bad()),
        };
        let event = AuditEvent {
            id: event_id(b"chain.login", request, &r.status),
            request_id: r.request,
            time: r.time,
            actor: r
                .agent
                .map_or_else(|| "human".into(), |a| format!("agent:{a}")),
            operation: operation.into(),
            outcome: outcome.into(),
            item_id: r.item,
        };
        let mut details = Details::for_event(&event);
        if r.operation == "purge" {
            details.action = Action::Edit(Edit::Purge);
        }
        details.fields.extend(r.field);
        Ok(Some(Row { event, details }))
    })?;
    Ok(rows)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    version: u8,
    vault: String,
    record: String,
    time: u64,
    operation: String,
    status: String,
}

pub(super) fn keepass(
    home: &Path,
    dir: &Path,
    registration: Uuid,
    vault: Uuid,
) -> io::Result<Vec<Row>> {
    let mut rows = Vec::new();
    let origin = dir.join("legacy-history-origin");
    // A new root at the same location must not inherit the old registration's log.
    if exists(&origin)? && files::read_private(&origin, 16)? != vault.as_bytes() {
        return Ok(rows);
    }
    collect(&dir.join("audit"), &mut rows, |path, bytes| {
        let row = PortableReceipt::decode(path, bytes)?.into_row()?;
        let stem = format!(
            "{}-{}",
            row.event.time as u64,
            row.event.id.to_ascii_lowercase()
        );
        let suffix = match row.details.action {
            Action::PreviewAttachment => ".attachmentPreview",
            Action::ShareAttachment => ".attachmentShare",
            _ => "",
        };
        let name = format!("{stem}{suffix}.json");
        if path.file_name().and_then(|s| s.to_str()) != Some(&name) {
            return Err(bad());
        }
        Ok(Some(row))
    })?;
    collect(&home.join("edit-audit"), &mut rows, |path, bytes| {
        let r: Change = serde_json::from_slice(bytes).map_err(|_| bad())?;
        if r.version != 1 {
            return Err(bad());
        }
        if id(&r.vault)? != registration {
            return Ok(None);
        }
        let request = id(path.file_stem().and_then(|s| s.to_str()).ok_or_else(bad)?)?;
        let edit = Edit::parse(&r.operation).ok_or_else(bad)?;
        let outcome = match r.status.as_str() {
            "started" => "started",
            "saved" => "succeeded",
            "rejected" => "failed",
            _ => return Err(bad()),
        };
        Ok(Some(Row {
            event: AuditEvent {
                id: event_id(b"chain.edit", request, &r.status),
                request_id: request.to_string(),
                time: r.time as f64,
                actor: "human".into(),
                operation: edit.operation().into(),
                outcome: outcome.into(),
                item_id: Some(r.record),
            },
            details: Details {
                action: Action::Edit(edit),
                ..Default::default()
            },
        }))
    })?;
    if !rows.is_empty() && !exists(&origin)? {
        publish(&origin, vault.as_bytes())?;
    }
    Ok(rows)
}

fn collect(
    dir: &Path,
    rows: &mut Vec<Row>,
    decode: impl Fn(&Path, &[u8]) -> io::Result<Option<Row>>,
) -> io::Result<()> {
    if !exists(dir)? {
        return Ok(());
    }
    files::private_dir(dir)?;
    for (i, entry) in fs::read_dir(dir)?.enumerate() {
        if i >= files::MAX_RECEIPTS {
            return Err(bad());
        }
        let path = entry?.path();
        if path.extension().is_some_and(|s| s == "json") {
            if let Some(row) = decode(&path, &files::read_private(&path, 4096)?)? {
                if id(&row.event.id)? == id(&row.event.request_id)? || row.event.time < 0. {
                    return Err(bad());
                }
                if let Some(item) = &row.event.item_id {
                    id(item)?;
                }
                rows.push(row);
            }
        }
    }
    rows.sort_by_key(|row| match row.event.outcome.as_str() {
        "started" => 0,
        "denied" => 2,
        _ => 1,
    });
    Ok(())
}
