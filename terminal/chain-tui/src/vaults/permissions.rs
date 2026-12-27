use super::prompt;
use chain_engine::{
    authz::{self, Approval},
    policy::valid_agent,
    record,
};
use chain_vault::{access::Access, display, kdbx::Session};
use std::io;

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
            let agent = prompt("Agent launcher name: ")?;
            if !valid_agent(agent.as_bytes()) {
                return Err(io::Error::other("Invalid agent name"));
            }
            let Some((id, _)) =
                super::records::pick(access, session, "l", None, "Choose a record")?
            else {
                return Ok(());
            };
            let item = session.record(id)?;
            let field = super::records::field(&item)?;
            let minutes = prompt("Duration in minutes (1–1440): ")?
                .parse()
                .map_err(|_| io::Error::other("Enter a duration in minutes"))?;
            let modes = [
                #[cfg(target_os = "linux")]
                (
                    "Ask on each read".into(),
                    "Requires biometric FIDO2 quick unlock".into(),
                ),
                #[cfg(not(target_os = "linux"))]
                ("Ask on each read".into(), String::new()),
                ("Automatic".into(), String::new()),
            ];
            let approval = match crate::workspace::menu("Approval", &modes, 0)? {
                Some(1) => Approval::Automatic,
                Some(0) => Approval::OnUse,
                _ => return Ok(()),
            };
            notice!(
                "Allow {} to read {} from {} ({}) for {} minutes on this device. Approval: {:?}.",
                display(&agent),
                display(&field),
                display(&item.summary.label),
                id,
                minutes,
                approval
            );
            if prompt("Type GRANT to confirm: ")? == "GRANT" {
                let grant = access.issue(session, &item, &agent, &field, minutes, approval)?;
                notice!("Granted {}.", grant.id);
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
