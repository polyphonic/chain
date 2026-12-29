//! Owner library setup. Read-only opens (AutoFill, agents, comparison,
//! recovery sources and CLI queries) never write to the source document.
use super::*;
use keepass::db::EntryRef;

pub(super) struct Binding {
    pub id: Uuid,
    pub descriptor: Option<String>,
    pub revision: Option<Uuid>,
}

fn binding(entry: &EntryRef<'_>) -> Option<Binding> {
    if records::future_descriptor(entry) {
        return None;
    }
    let id = entry.id().uuid();
    let revision = (!entry.custom_data.contains_key(REVISION_KEY)).then_some(id);
    if revision.is_none() {
        // Unknown or invalid revisions belong to the originating editor.
        Uuid::parse_str(revision_of(entry).ok()?).ok()?;
    }
    let descriptor = if entry.fields.contains_key(records::DESCRIPTOR) {
        // Preserve unknown or damaged descriptors verbatim. Only restore a
        // missing revision if the existing mapping can be fully validated.
        revision?;
        if entry.get(records::DESCRIPTOR) != Some(records::NATIVE) {
            records::read_for_setup(entry).ok()?;
        }
        None
    } else {
        let image = Session::external_record(entry)
            .ok()
            .filter(|item| {
                // A projected title or attachment label is not a native value.
                entry.times.creation.is_some()
                    && entry.get_title() == Some(&item.summary.label)
                    && (item.summary.category != Category::SecureNote
                        || entry.get("Notes") == item.field("value"))
            })
            .and_then(|item| records::Image::new(&item).ok());
        Some(image.map_or_else(|| records::NATIVE.to_owned(), |i| i.descriptor))
    };
    Some(Binding {
        id,
        descriptor,
        revision,
    })
}

impl Session {
    /// Stage all additions together. The owner persists a changed image through
    /// the normal coordinated save, including the encrypted predecessor.
    pub fn prepare_library(&mut self) -> io::Result<bool> {
        let archive = archive::group(&self.database)?;
        let needs_bin = self.database.meta.recyclebin_enabled != Some(false)
            && self.database.recycle_bin().is_none();
        let mut additions = Vec::new();
        for entry in self.database.iter_all_entries() {
            let parent = entry.parent().id();
            if self.in_recycle_bin(parent) || archive::contains(&self.database, parent)? {
                continue;
            }
            if let Some(addition) = binding(&entry) {
                additions.push(addition);
            }
        }
        if archive.is_some() && !needs_bin && additions.is_empty() {
            return Ok(false);
        }
        self.unchanged()?;
        let mut candidate = self.portable.clone();
        let archive_id = if let Some(id) = archive {
            id.uuid()
        } else {
            let id = Uuid::new_v4();
            candidate.add_reserved_group(self.root_id(), id, "Archive")?;
            candidate.set_custom_data(archive::ARCHIVE_GROUP, &id.to_string())?;
            id
        };
        if needs_bin {
            candidate.create_recycle_bin(&self.database)?;
        }
        if !additions.is_empty() {
            candidate.add_bindings(&additions)?;
        }
        let db = candidate.model()?;
        if archive::group(&db)?.map(|g| g.uuid()) != Some(archive_id)
            || (needs_bin && db.recycle_bin().is_none())
            || db.num_entries() != self.database.num_entries()
        {
            return Err(invalid("Library setup did not verify"));
        }
        for addition in &additions {
            let entry = db
                .entry(EntryId::from_uuid(addition.id))
                .ok_or_else(|| invalid("Missing entry after library setup"))?;
            if let Some(descriptor) = &addition.descriptor {
                if !entry
                    .fields
                    .get(records::DESCRIPTOR)
                    .is_some_and(|f| f.is_protected() && f.get() == descriptor)
                {
                    return Err(invalid("Entry mapping did not verify"));
                }
            }
            if let Some(id) = addition.revision {
                if revision_of(&entry)? != id.to_string() {
                    return Err(invalid("Entry revision did not verify"));
                }
            }
            if records::is_managed(&entry) {
                records::read(&entry)?;
            }
        }
        self.portable = candidate;
        self.database = db;
        Ok(true)
    }
}
