use super::prompt;
use chain_vault::{
    catalog::Store,
    display,
    kdbx::{GroupChange, Session},
};
use std::io;
use uuid::Uuid;

pub(super) fn manage(store: &mut Store, vault: Uuid, session: Session) -> io::Result<()> {
    let groups = session.groups();
    let select = |label| -> io::Result<Uuid> {
        let rows = groups
            .iter()
            .map(|g| (g.path.clone(), g.id.to_string()))
            .collect::<Vec<_>>();
        let index = crate::workspace::menu(label, &rows, 0)?
            .ok_or_else(crate::workspace::lifecycle::relock)?;
        Ok(groups[index].id)
    };
    let rows = [
        "Create project",
        "Rename project",
        "Move item to project",
        "Delete empty project",
    ]
    .map(|s| (s.into(), String::new()));
    let (id, operation, change) = match crate::workspace::menu("Projects", &rows, 0)? {
        Some(0) => {
            let parent = select("Parent group")?;
            let name = prompt("New group name: ")?;
            let id = Uuid::new_v4();
            (id, "group.create", GroupChange::Create { parent, id, name })
        }
        Some(1) => {
            let id = select("Rename project")?;
            let name = prompt("New group name: ")?;
            (id, "group.rename", GroupChange::Rename { id, name })
        }
        Some(2) => {
            let access = store.access(vault, &session)?;
            let Some((entry, expected)) =
                super::records::pick(&access, &session, "l", None, "Move item")?
            else {
                return Ok(());
            };
            let item = session.record(entry)?;
            let to = select("Destination project")?;
            if prompt(&format!(
                "Move {} to {}? [y/N] ",
                display(&item.summary.label),
                groups
                    .iter()
                    .find(|g| g.id == to)
                    .map(|g| display(&g.path))
                    .unwrap_or_default()
            ))? != "y"
            {
                return Ok(());
            }
            (
                entry,
                "record.move",
                GroupChange::Assign {
                    entry,
                    expected,
                    to,
                },
            )
        }
        Some(3) => {
            let id = select("Delete empty project")?;
            if prompt(&format!("Type DELETE to remove group {id}: "))? != "DELETE" {
                return Ok(());
            }
            (id, "group.delete", GroupChange::RemoveEmpty { id })
        }
        _ => return Ok(()),
    };
    store.update_record(vault, session, id, operation, |db| db.change_group(change))?;
    notice!("Saved locally. Provider sync is unconfirmed.");
    Ok(())
}
