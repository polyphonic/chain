use super::*;
use crate::kdbx::GroupChange;

impl Portable {
    pub(in crate::kdbx) fn trash_location(
        &mut self,
        database: &Database,
        id: Uuid,
        deleting: bool,
    ) -> io::Result<()> {
        let entry = database
            .entry(keepass::db::EntryId::from_uuid(id))
            .ok_or_else(structure)?;
        let destination = if deleting {
            if database.meta.recyclebin_enabled == Some(false) {
                return Err(invalid(
                    "Enable the Recycle Bin in the database settings before deleting an item.",
                ));
            }
            if let Some(bin) = database.recycle_bin() {
                bin.id().uuid()
            } else {
                if database.meta.recyclebin_uuid.is_some_and(|u| !u.is_nil()) {
                    return Err(invalid(
                        "The configured Recycle Bin is missing. Repair it in the original editor.",
                    ));
                }
                let bin = Uuid::new_v4();
                self.group_change(&GroupChange::Create {
                    parent: database.root().id().uuid(),
                    id: bin,
                    name: "Recycle Bin".into(),
                })?;
                let doc = parse(&self.xml)?;
                let meta = required(doc.root_element(), "Meta")?;
                let mut edits = Vec::new();
                let mut absent = String::new();
                for (tag, text) in [
                    ("RecycleBinUUID", STANDARD.encode(bin.as_bytes())),
                    ("RecycleBinChanged", timestamp()),
                    ("RecycleBinEnabled", "True".to_owned()),
                ] {
                    if let Some(n) = child(meta, tag)? {
                        edits.push(plain_body(n, &text)?);
                    } else {
                        absent.push_str(&format!("<{tag}>{text}</{tag}>"));
                    }
                }
                if !absent.is_empty() {
                    edits.push(insert_at_end(meta, absent)?);
                }
                self.xml = apply(&self.xml, edits)?;
                bin
            }
        } else {
            let bin = database.recycle_bin().map(|g| g.id());
            if Some(entry.parent().id()) != bin {
                return Ok(());
            }
            let original = entry.previous_parent().filter(|g| {
                let mut current = Some(g.id());
                while let Some(group) = current {
                    if Some(group) == bin {
                        return false;
                    }
                    current = database
                        .group(group)
                        .and_then(|g| g.parent().map(|p| p.id()));
                }
                true
            });
            original.unwrap_or_else(|| database.root()).id().uuid()
        };
        self.move_entry(id, destination)
    }

    pub(in crate::kdbx) fn purge(&mut self, id: Uuid) -> io::Result<()> {
        let parsed = parse(&self.xml)?;
        let entry = find_entry(&parsed, id)?;
        let root = required(parsed.root_element(), "Root")?;
        let mut removed = HashSet::new();
        let mut retained = HashSet::new();
        for n in parsed.descendants().filter(Node::is_element) {
            if let Some(index) = n.attribute("Ref").and_then(|v| v.parse::<usize>().ok()) {
                if n.ancestors().any(|a| a == entry) {
                    removed.insert(index);
                } else {
                    retained.insert(index);
                }
            }
        }
        let xml = apply(
            &self.xml,
            vec![
                (entry.range(), String::new()),
                tombstone(root, &STANDARD.encode(id.as_bytes()), &timestamp())?,
            ],
        )?;
        for index in removed.difference(&retained) {
            let bytes = self.attachments.get_mut(*index).ok_or_else(structure)?;
            *bytes = Value::protected(Vec::new());
        }
        self.xml = xml;
        Ok(())
    }
}
