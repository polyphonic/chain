use super::prompt;
use chain_engine::{
    authz::{self, Approval},
    policy::valid_agent,
    record,
};
use chain_vault::{access::Access, display, kdbx::Session};
use std::io;
use uuid::Uuid;

pub(super) fn grantable(item: &record::Item) -> bool {
    item.summary.category.agent_readable()
        && record::require_user_record(item).is_ok()
        && item
            .fields
            .0
            .iter()
            .any(|(name, _)| item.field_type(name).agent_readable())
}

pub(super) fn grant(
    access: &Access,
    session: &Session,
    id: Uuid,
    revision: &str,
) -> io::Result<()> {
    let item = session.record(id)?;
    if item.summary.revision_token() != revision || !grantable(&item) {
        return Err(io::Error::other(
            "Review a shareable item before granting access",
        ));
    }
    let fields = item
        .fields
        .0
        .iter()
        .filter(|(name, _)| item.field_type(name).agent_readable())
        .map(|(name, _)| {
            (
                name.clone(),
                record::field_type_name(item.field_type(name)).into(),
            )
        })
        .collect::<Vec<_>>();
    let Some(index) = crate::workspace::menu("Choose one field to share", &fields, 0)? else {
        return Ok(());
    };
    let field = &fields[index].0;
    let agent = prompt("Agent launcher name: ")?;
    if !valid_agent(agent.as_bytes()) {
        return Err(io::Error::other("Invalid agent name"));
    }
    let minutes = prompt("Duration in minutes (1–1440): ")?
        .parse::<u16>()
        .ok()
        .filter(|n| (1..=1440).contains(n))
        .ok_or_else(|| io::Error::other("Choose 1 to 1440 minutes"))?;
    let modes = [
        (
            "Ask on each read".into(),
            if cfg!(target_os = "linux") {
                "Requires biometric FIDO2 quick unlock"
            } else {
                "Requires device quick unlock in this session"
            }
            .into(),
        ),
        (
            "Automatic".into(),
            "No further prompts during sharing".into(),
        ),
    ];
    let (mode, approval) = match crate::workspace::menu("Approval", &modes, 0)? {
        Some(1) => (1, Approval::Automatic),
        Some(0) => (0, Approval::OnUse),
        _ => return Ok(()),
    };
    notice!(
        "Launcher (unverified): {agent}\nField: {}\nRecord: {} ({id})\nDuration: {minutes} minutes\nApproval: {}\n\nThe launcher can keep a copy of any value it receives.",
        display(field), display(&item.summary.label), modes[mode].0
    );
    if prompt("Type GRANT to confirm: ")? == "GRANT" {
        let grant = access.issue(session, &item, &agent, field, minutes, approval)?;
        notice!(
            "Granted {}. Use F2 → Open agent sharing window to allow reads.",
            grant.id
        );
    }
    Ok(())
}

pub(super) fn manage(access: &Access, session: &Session) -> io::Result<()> {
    let grants = access.list(session)?;
    let rows = grants
        .iter()
        .map(|g| {
            format!(
                "{}  {}  {}  {}  {:?}  expires {}",
                g.id,
                display(&g.agent),
                g.item_ids.join(", "),
                display(&g.fields.join(", ")),
                g.approval,
                g.expires_at
                    .map(record::date::encode)
                    .unwrap_or_else(|| "when revoked".into())
            )
        })
        .collect::<Vec<_>>();
    let actions = [
        ("Grant one field".into(), String::new()),
        (
            "Review current grants".into(),
            format!("{} grants", grants.len()),
        ),
        ("Revoke a grant".into(), String::new()),
        ("Revoke by agent".into(), String::new()),
    ];
    match crate::workspace::menu("Agent permissions", &actions, 0)? {
        Some(1) => {
            notice!(
                "{}",
                if rows.is_empty() {
                    "This vault has no device-local grants.".into()
                } else {
                    rows.join("\n")
                }
            );
        }
        Some(0) => {
            if let Some((id, revision)) =
                super::records::pick(access, session, "grant", None, "Choose a shareable record")?
            {
                grant(access, session, id, &revision)?;
            }
        }
        Some(3) => {
            let agent = prompt("Agent launcher name: ")?;
            if !valid_agent(agent.as_bytes()) {
                return Err(io::Error::other("Invalid agent name"));
            }
            let plan = authz::revocation_plan(&agent, &grants)
                .map_err(|_| io::Error::other("Could not review this agent's permissions"))?;
            if plan.grant_ids.is_empty() {
                notice!("This agent has no grants.");
                return Ok(());
            }
            for grant in grants.iter().filter(|g| g.includes(&agent)) {
                notice!(
                    "{}  {}  {}",
                    grant.id,
                    grant.item_ids.join(", "),
                    display(&grant.fields.join(", "))
                );
            }
            if prompt("Type REVOKE to confirm: ")? == "REVOKE" {
                let count = access.revoke_agent(session, &agent, &plan.revision)?;
                notice!("Revoked {count} grants.");
            }
        }
        Some(2) => {
            let rows = grants
                .iter()
                .map(|g| {
                    (
                        format!("{} · {}", display(&g.agent), display(&g.fields.join(", "))),
                        g.id.clone(),
                    )
                })
                .collect::<Vec<_>>();
            let Some(i) = crate::workspace::menu("Revoke a grant", &rows, 0)? else {
                return Ok(());
            };
            let grant = &grants[i];
            notice!(
                "Revoke {}'s grant {} for {}.",
                display(&grant.agent),
                grant.id,
                display(&grant.fields.join(", "))
            );
            if prompt("Type REVOKE to confirm: ")? == "REVOKE" {
                access.revoke(session, grant)?;
                notice!("Revoked.");
            }
        }
        _ => {}
    }
    Ok(())
}
