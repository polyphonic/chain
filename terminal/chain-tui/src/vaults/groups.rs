use super::prompt;
use chain_vault::{
    catalog::Store,
    display,
    kdbx::{GroupChange, Session},
};
use std::io;
use uuid::Uuid;

pub(super) fn manage(store: &mut Store, vault: Uuid, session: Session) -> io::Result<()> {
    let groups = store
        .access(vault, &session)?
        .owner_metadata(&session, None, || Ok(session.groups()))?;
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
        "Create folder",
        "Rename folder",
        "Move item to folder",
        "Delete empty folder",
    ]
    .map(|s| (s.into(), String::new()));
    let change = match crate::workspace::menu("Folders", &rows, 0)? {
        Some(0) => {
            let parent = select("Parent folder")?;
            let name = prompt("New folder name: ")?;
            let id = Uuid::new_v4();
            GroupChange::Create { parent, id, name }
        }
        Some(1) => {
            let id = select("Rename folder")?;
            let name = prompt("New folder name: ")?;
            GroupChange::Rename { id, name }
        }
        Some(2) => {
            let access = store.access(vault, &session)?;
            let Some((entry, expected)) =
                super::records::pick(&access, &session, "l", None, "Move item")?
            else {
                return Ok(());
            };
            let item = session.record(entry)?;
            let to = select("Destination folder")?;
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
            GroupChange::Assign {
                entry,
                expected,
                to,
            }
        }
        Some(3) => {
            let id = select("Delete empty folder")?;
            if prompt(&format!("Type DELETE to remove folder {id}: "))? != "DELETE" {
                return Ok(());
            }
            GroupChange::RemoveEmpty { id }
        }
        _ => return Ok(()),
    };
    store.update_group(vault, session, change)?;
    notice!("Saved locally. Provider sync is unconfirmed.");
    Ok(())
}
