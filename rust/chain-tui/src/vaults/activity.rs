//! Both Windows vault types use the same owner-only receipt browser.
use crate::workspace::{dialog, menu};
use chain_engine::record::date;
use chain_vault::activity::{Cursor, Row, Snapshot};
use serde_json::Value;
use std::io;
use zeroize::Zeroizing;

pub(super) fn json(snapshot: Snapshot, details: bool) -> io::Result<Value> {
    let mut events = Vec::with_capacity(snapshot.rows.len());
    for row in snapshot.rows {
        let mut event: Value = serde_json::from_str(&row.event().encode())?;
        if details {
            for (key, value) in [
                ("field", row.field),
                ("grantID", row.grant_id),
                ("approval", row.approval),
                ("action", row.action),
            ] {
                if let Some(value) = value {
                    event[key] = Value::String(value);
                }
            }
        }
        events.push(event);
    }
    Ok(Value::Array(events))
}

fn action(row: &Row) -> &str {
    match row.action.as_deref().unwrap_or(&row.operation) {
        "trash.move" | "record.delete" => "Move to Recycle Bin",
        "trash.restore" => "Restore from Recycle Bin",
        "trash.purge" => "Delete permanently",
        "trash.expire" => "Remove expired items from Recycle Bin",
        "record.create" | "create" => "Create item",
        "record.edit" | "update" => "Edit item",
        "record.password.edit" => "Change password",
        "record.username.edit" => "Change username",
        "attachmentPreview" => "Preview attachment",
        "attachmentShare" => "Share attachment",
        "liveCode" => "Read verification code",
        "audit" => "View activity",
        a => a,
    }
}

fn matches(row: &Row, filter: &str, search: &str) -> bool {
    let included = match filter {
        "All" => true,
        "People" => row.actor == "human",
        "Agents" => row.actor.starts_with("agent:"),
        state => row.outcome.eq_ignore_ascii_case(state),
    };
    included
        && (search.is_empty()
            || [
                Some(action(row)),
                Some(&row.operation),
                Some(&row.actor),
                Some(&row.outcome),
                Some(&row.id),
                Some(&row.request_id),
                row.item_id.as_deref(),
                row.field.as_deref(),
                row.approval.as_deref(),
                row.grant_id.as_deref(),
            ]
            .into_iter()
            .flatten()
            .any(|s| s.to_lowercase().contains(search)))
}

fn details(snapshot: &Snapshot, row: &Row) -> io::Result<()> {
    let mut text = format!(
        "{} · {}\nRequest: {}\nEvent: {}",
        action(row),
        row.actor,
        row.request_id,
        row.id
    );
    for (label, value) in [
        ("Item", &row.item_id),
        ("Field", &row.field),
        ("Grant", &row.grant_id),
        ("Approval", &row.approval),
    ] {
        if let Some(value) = value {
            text.push_str(&format!("\n{label}: {}", chain_vault::display(value)));
        }
    }
    text.push_str("\n\nRelated events in this snapshot (UTC)");
    for event in snapshot
        .rows
        .iter()
        .rev()
        .filter(|other| other.request_id == row.request_id)
    {
        text.push_str(&format!(
            "\n{}   {}",
            date::encode(event.time),
            event.outcome
        ));
    }
    dialog::message("Request details", &text, false)
}

pub(super) fn browse(load: impl Fn(Option<Cursor>) -> io::Result<Snapshot>) -> io::Result<()> {
    const PAGE: usize = 50;
    const FILTERS: [&str; 7] = [
        "All",
        "People",
        "Agents",
        "Succeeded",
        "Denied",
        "Failed",
        "Started",
    ];
    let mut snapshot = load(None)?;
    let mut pages = vec![None];
    let mut filter = 0;
    let mut search = Zeroizing::new(String::new());
    let mut offset = 0;
    let mut selected = 0;
    loop {
        let found = snapshot
            .rows
            .iter()
            .filter(|r| matches(r, FILTERS[filter], &search))
            .collect::<Vec<_>>();
        let mut rows = vec![
            (
                "Search".into(),
                if search.is_empty() {
                    "Actor, action, field or ID"
                } else {
                    "Clear with an empty search"
                }
                .into(),
            ),
            ("Filter".into(), FILTERS[filter].into()),
            (
                "Refresh".into(),
                format!("Encrypted history: {}% used", snapshot.capacity_percent),
            ),
        ];
        let first = rows.len();
        let end = (offset + PAGE).min(found.len());
        for r in &found[offset..end] {
            rows.push((
                format!("{} · {}", action(r), r.outcome),
                format!("{} · {}", date::encode(r.time), r.actor),
            ));
        }
        let older = rows.len();
        if end < found.len() {
            rows.push(("Older events".into(), String::new()));
        }
        if offset > 0 {
            rows.push(("Newer events".into(), String::new()));
        }
        let more = rows.len();
        if snapshot.next.is_some() {
            rows.push(("Load older activity".into(), "Next 100 events".into()));
        }
        if pages.len() > 1 {
            rows.push(("Previous page".into(), String::new()));
        }
        let title = format!(
            "Access activity · This PC · Page {} · {} matches",
            pages.len(),
            found.len()
        );
        let Some(i) = menu(&title, &rows, selected)? else {
            return Ok(());
        };
        selected = 0;
        match i {
            0 => {
                search = Zeroizing::new(
                    dialog::input("Search activity", false)?
                        .trim()
                        .to_lowercase(),
                )
            }
            1 => {
                let options = FILTERS.map(|s| (s.to_string(), String::new()));
                let Some(choice) = menu("Filter activity", &options, filter)? else {
                    continue;
                };
                filter = choice;
            }
            2 => {
                snapshot = load(None)?;
                pages.truncate(1);
            }
            _ if i < older => {
                details(&snapshot, found[offset + i - first])?;
                selected = i;
                continue;
            }
            _ if i >= more => {
                if i == more && snapshot.next.is_some() {
                    pages.push(snapshot.next);
                } else {
                    pages.pop();
                }
                snapshot = load(pages.last().copied().flatten())?;
            }
            _ => {
                offset = if i == older && end < found.len() {
                    end
                } else {
                    offset.saturating_sub(PAGE)
                };
                continue;
            }
        }
        offset = 0;
    }
}
