//! The group identifies the archive in KeePass. The protected record marker
//! keeps older Chain clients from treating the contents as active credentials.
use super::*;
use keepass::db::GroupId;
use record::lifecycle::{archive_marker, prepare};

pub(super) const ARCHIVE_GROUP: &str = "chain.v1.archive-group";

pub(super) fn initialize(db: &mut Database) {
    let mut add = |name: &str| {
        let mut root = db.root_mut();
        let mut folder = root.add_group();
        folder.name = name.into();
        folder.enable_searching = Some(false);
        folder.enable_autotype = Some(false);
        folder.id().uuid()
    };
    let archive = add("Archive");
    let deleted = add("Recycle Bin");
    db.meta.recyclebin_enabled = Some(true);
    db.meta.recyclebin_uuid = Some(deleted);
    db.meta.recyclebin_changed = Some(Times::now());
    db.meta.custom_data.insert(
        ARCHIVE_GROUP.into(),
        CustomDataItem {
            value: Some(CustomDataValue::String(archive.to_string())),
            last_modification_time: None,
        },
    );
}

pub(super) fn group(db: &Database) -> io::Result<Option<GroupId>> {
    let Some(marker) = db.meta.custom_data.get(ARCHIVE_GROUP) else {
        return Ok(None);
    };
    let bad = || invalid("The Archive group changed. Check the group in the original editor.");
    let Some(CustomDataValue::String(raw)) = &marker.value else {
        return Err(bad());
    };
    let id = GroupId::from_uuid(Uuid::parse_str(raw).map_err(|_| bad())?);
    if id == db.root().id() { return Err(bad()); }
    // A different editor can move Archive into the bin or delete it outright.
    // Preserve an ordinary move or rename by following the UUID.
    if db.group(id).is_none() { return Ok(None); }
    let mut current = Some(id);
    while let Some(group) = current {
        if db.meta.recyclebin_uuid == Some(group.uuid()) { return Ok(None); }
        current = db.group(group).and_then(|g| g.parent().map(|p| p.id()));
    }
    Ok(Some(id))
}

pub(super) fn contains(db: &Database, parent: GroupId) -> io::Result<bool> {
    let Some(archive) = group(db)? else { return Ok(false) };
    let mut current = Some(parent);
    while let Some(id) = current {
        if id == archive {
            return Ok(true);
        }
        current = db.group(id).and_then(|g| g.parent().map(|p| p.id()));
    }
    Ok(false)
}

/// Only display metadata leaves the archive. No field values or grants.
pub struct ArchivedEntry {
    pub id: Uuid,
    pub title: String,
    pub revision: String,
    pub category: Category,
    pub tags: Vec<String>,
    pub destination: Uuid,
}

impl Session {
    fn restore_destination(&self, id: Uuid) -> Uuid {
        self.database.entry(EntryId::from_uuid(id))
            .and_then(|e| {
                let current = e.parent().id().uuid();
                if self.group_path(current).is_ok() { Some(current) }
                else { e.previous_parent().map(|g| g.id().uuid()) }
            })
            .filter(|g| self.group_path(*g).is_ok()).unwrap_or_else(|| self.root_id())
    }

    fn archived_record(&self, id: Uuid) -> io::Result<Item> {
        let entry = self.database.entry(EntryId::from_uuid(id))
            .ok_or_else(|| invalid("Archived entry missing"))?;
        if group(&self.database)?.is_none() || self.in_recycle_bin(entry.parent().id()) {
            return Err(invalid("Choose an entry in Archive"));
        }
        let item = records::read(&entry)?;
        archive_marker(&item).map_err(edit_error)?;
        Ok(item)
    }

    pub fn archived_entries(&self) -> io::Result<Vec<ArchivedEntry>> {
        if group(&self.database)?.is_none() { return Ok(vec![]); }
        let mut rows = Vec::new();
        for entry in self.database.iter_all_entries().filter(records::is_managed) {
            // In another editor a user can move a marked record, or place
            // ordinary entries here. Only a verified marker offers recovery.
            if self.in_recycle_bin(entry.parent().id()) { continue; }
            let Ok(item) = records::read(&entry) else { continue };
            let Ok((category, login)) = archive_marker(&item) else { continue };
            // A linked authenticator moves with its login and appears once.
            if login.is_some_and(|id| Uuid::parse_str(&id).ok().is_some_and(|id|
                self.archived_record(id).is_ok_and(|r| archive_marker(&r).is_ok_and(|m| m.0 == Category::Login))
            )) {
                continue;
            }
            rows.push(ArchivedEntry {
                id: entry.id().uuid(),
                revision: item.summary.revision_token(),
                title: item.summary.label,
                category,
                tags: item.tags,
                destination: self.restore_destination(entry.id().uuid()),
            });
        }
        Ok(rows)
    }

    pub(super) fn in_recycle_bin(&self, parent: GroupId) -> bool {
        let Some(bin) = self.database.recycle_bin() else { return false };
        let mut current = Some(parent);
        while let Some(id) = current {
            if id == bin.id() { return true; }
            current = self.database.group(id).and_then(|g| g.parent().map(|p| p.id()));
        }
        false
    }

    pub(super) fn change_archive(&mut self, id: Uuid, expected: &str, action: Action) -> io::Result<String> {
        let restoring = matches!(action, Action::Unarchive);
        let old = if restoring { self.archived_record(id)? } else { self.record(id)? };
        let time = Times::now().and_utc().timestamp() as f64;
        let mut next = prepare(&old, expected, &Uuid::new_v4().to_string(), time, action).map_err(edit_error)?;
        if !restoring && old.summary.linked_login_id.is_some() {
            return Err(invalid("Archive the linked login instead"));
        }
        if let Some(login) = &next.summary.linked_login_id {
            let parent = Uuid::parse_str(login).map_err(|_| invalid("Invalid login link"))?;
            if self.archived_record(parent).is_ok() {
                return Err(invalid("Restore the linked login instead"));
            }
            // An orphan cannot silently attach to a new login using an old ID.
            next.summary.linked_login_id = None;
        }
        let revision = next.summary.revision_token();
        let login = old.summary.category == Category::Login || next.summary.category == Category::Login;
        let mut changes = vec![(id, old, next)];
        if login {
            for entry in self.database.iter_all_entries().filter(records::is_managed) {
                if self.in_recycle_bin(entry.parent().id()) { continue; }
                if contains(&self.database, entry.parent().id())? && !restoring { continue; }
                if restoring && self.archived_record(entry.id().uuid()).is_err() { continue; }
                let Some(code) = records::read_sibling(&entry, &changes[0].1.summary.id)? else { continue };
                let linked = if restoring {
                    code.summary.category == Category::Archived
                        && archive_marker(&code).map_err(edit_error)?.1.as_ref() == Some(&changes[0].1.summary.id)
                } else {
                    code.summary.category == Category::Totp
                        && code.summary.linked_login_id.as_ref() == Some(&changes[0].1.summary.id)
                };
                if !linked { continue; }
                let code_id = entry.id().uuid();
                if restoring {
                    self.archived_record(code_id)?;
                } else if self.library_record(code_id)?.is_none() {
                    continue;
                }
                let action = if restoring { Action::Unarchive } else { Action::Archive };
                let after = prepare(&code, &code.summary.revision_token(), &Uuid::new_v4().to_string(), time, action)
                    .map_err(edit_error)?;
                changes.push((code_id, code, after));
            }
        }
        let mut candidate = self.portable.clone();
        let archive = match group(&self.database)? {
            Some(group) => group.uuid(),
            None => {
                let new_id = Uuid::new_v4();
                candidate.add_reserved_group(self.root_id(), new_id, "Archive")?;
                candidate.set_custom_data(ARCHIVE_GROUP, &new_id.to_string())?;
                new_id
            }
        };
        let mut destinations = Vec::new();
        for (id, old, new) in &changes {
            let to = if restoring {
                self.restore_destination(*id)
            } else { archive };
            candidate.change(*id, old, new)?;
            if self.entry_group(*id) != Some(to) { candidate.move_entry(*id, to)?; }
            destinations.push((*id, to));
        }
        let model = candidate.model()?;
        if group(&model)?.map(|g| g.uuid()) != Some(archive)
            || destinations.iter().any(|(id, to)| model.entry(EntryId::from_uuid(*id))
                .is_none_or(|e| e.parent().id().uuid() != *to))
        {
            return Err(invalid("Archive move did not verify"));
        }
        self.install_document(candidate, changes.iter().map(|(_, _, new)| new))?;
        self.invalidate_grants.extend(changes.iter().map(|(id, _, _)| *id));
        Ok(revision)
    }
}
