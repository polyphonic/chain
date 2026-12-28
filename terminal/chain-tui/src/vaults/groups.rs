use super::prompt;
use chain_vault::{
    catalog::Store,
    display,
    kdbx::{GroupChange, Session},
};
use std::io;
use uuid::Uuid;

pub(super) fn move_item(
    store: &mut Store,
    vault: Uuid,
    session: Session,
    entry: Uuid,
    expected: String,
) -> io::Result<()> {
    let (title, destinations) =
        store
            .access(vault, &session)?
            .owner_metadata(&session, Some(entry), || {
                let item = session.record(entry)?;
                if item.summary.revision_token() != expected {
                    return Err(io::Error::other("Item changed. Review it before moving."));
                }
                let current = session.entry_group(entry);
                let destinations = session
                    .groups()
                    .into_iter()
                    .filter(|g| Some(g.id) != current)
                    .collect::<Vec<_>>();
                Ok((item.summary.label, destinations))
            })?;
    if destinations.is_empty() {
        notice!("Create another folder under Manage folders first.");
        return Ok(());
    }
    let choices = destinations
        .iter()
        .map(|g| (g.path.clone(), g.id.to_string()))
        .collect::<Vec<_>>();
    let Some(index) = crate::workspace::menu("Destination folder", &choices, 0)? else {
        return Ok(());
    };
    let target = &destinations[index];
    notice!(
        "Move {} ({entry}) to {} ({})?",
        display(&title),
        display(&target.path),
        target.id
    );
    if prompt("Type MOVE to confirm: ")? == "MOVE" {
        store.update_group(
            vault,
            session,
            GroupChange::Assign {
                entry,
                expected,
                to: target.id,
            },
        )?;
        notice!("Saved locally. Provider sync is unconfirmed.");
    }
    Ok(())
}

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
            return move_item(store, vault, session, entry, expected);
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
