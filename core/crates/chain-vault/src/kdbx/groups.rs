//! KeePass group placement is native to the file. The owner reviews group IDs
//! and the session compares the complete source ciphertext before replacement.
use super::{invalid, Session};
use chain_engine::record::{self, edit::Mutation};
use keepass::db::{EntryId, GroupId, Times};
use std::io;
use uuid::Uuid;

pub(super) const LAYOUT_KEY: &str = "chain.v1.group-layout";

#[derive(serde::Deserialize, serde::Serialize)]
pub struct GroupStyle {
    pub id: Uuid,
    pub color: String,
    pub symbol: String,
}

impl Session {
    pub fn group_layout(&self) -> io::Result<Vec<GroupStyle>> {
        match self.portable.group_layout()? {
            Some(text) => Ok(serde_json::from_str(&text)?),
            None => Ok(Vec::new()),
        }
    }

    pub fn set_group_layout(&mut self, layout: &[GroupStyle]) -> io::Result<()> {
        let mut ids: std::collections::HashSet<_> = self
            .groups()
            .into_iter()
            .map(|g| g.id)
            .filter(|id| *id != self.root_id())
            .collect();
        for style in layout {
            if !ids.remove(&style.id) {
                return Err(invalid("Group layout changed"));
            }
            let folder = record::Folder {
                id: style.id.to_string(),
                name: "Group".into(),
                color: style.color.clone(),
                symbol: style.symbol.clone(),
            };
            folder.validate().map_err(super::edit_error)?;
        }
        if !ids.is_empty() {
            return Err(invalid("Incomplete group layout"));
        }
        let mut candidate = self.portable.clone();
        candidate.set_group_layout(&serde_json::to_string(layout)?)?;
        self.install_document(candidate, std::iter::empty())
    }
}

pub struct GroupInfo {
    pub id: Uuid,
    pub path: String,
    pub name: String,
    pub parent: Option<Uuid>,
}

/// Effective settings are resolved independently. No inherited setting is
/// written back to a child, so subsequent parent edits still take effect.
pub struct GroupSettings {
    pub searching: bool,
    pub auto_type: bool,
    pub default_sequence: Option<String>,
}
pub enum GroupChange {
    Create {
        parent: Uuid,
        id: Uuid,
        name: String,
    },
    Rename {
        id: Uuid,
        name: String,
    },
    RemoveEmpty {
        id: Uuid,
    },
    Assign {
        entry: Uuid,
        expected: String,
        to: Uuid,
    },
}

impl Session {
    pub fn group_settings(&self, group: Uuid) -> Option<GroupSettings> {
        let mut next = Some(GroupId::from_uuid(group));
        let (mut searching, mut auto_type, mut default_sequence) = (None, None, None);
        while let Some(id) = next {
            let current = self.database.group(id)?;
            searching = searching.or(current.enable_searching);
            auto_type = auto_type.or(current.enable_autotype);
            if default_sequence.is_none() {
                default_sequence = current.default_autotype_sequence.as_ref()
                    .filter(|s| !s.is_empty()).cloned();
            }
            next = current.parent().map(|p| p.id());
        }
        Some(GroupSettings {
            searching: searching.unwrap_or(true),
            auto_type: auto_type.unwrap_or(true),
            default_sequence,
        })
    }

    pub fn entry_searchable(&self, id: Uuid) -> bool {
        let Some(entry) = self.database.entry(EntryId::from_uuid(id)) else { return false };
        let mut next = Some(entry.parent().id());
        while let Some(id) = next {
            let Some(group) = self.database.group(id) else { return false };
            if let Some(enabled) = group.enable_searching {
                return enabled;
            }
            next = group.parent().map(|p| p.id());
        }
        true
    }

    pub(super) fn group_path(&self, id: Uuid) -> io::Result<Vec<String>> {
        let bin = self.database.recycle_bin().map(|b| b.id());
        let archive = super::archive::group(&self.database)?;
        let mut next = Some(GroupId::from_uuid(id));
        let mut names = Vec::new();
        while let Some(id) = next {
            if Some(id) == archive {
                return Err(invalid("Choose a group outside Archive"));
            }
            if Some(id) == bin {
                return Err(invalid("Choose a group outside the Recycle Bin"));
            }
            let group = self
                .database
                .group(id)
                .ok_or_else(|| invalid("Choose a listed group"))?;
            names.push(group.name.clone());
            next = group.parent().map(|p| p.id());
        }
        names.reverse();
        Ok(names)
    }
    pub fn entry_group(&self, id: Uuid) -> Option<Uuid> {
        self.database
            .entry(EntryId::from_uuid(id))
            .map(|entry| entry.parent().id().uuid())
    }

    pub fn groups(&self) -> Vec<GroupInfo> {
        let mut groups: Vec<_> = self
            .database
            .iter_all_groups()
            .filter_map(|g| {
                let id = g.id().uuid();
                Some(GroupInfo {
                    id,
                    path: self.group_path(id).ok()?.join(" / "),
                    name: g.name.clone(),
                    parent: g.parent().map(|p| p.id().uuid()),
                })
            })
            .collect();
        groups.sort_by(|a, b| a.path.cmp(&b.path).then(a.id.cmp(&b.id)));
        groups
    }
    pub fn change_group(&mut self, change: GroupChange) -> io::Result<()> {
        if let GroupChange::Create { name, .. } | GroupChange::Rename { name, .. } = &change {
            if ["Archive", "Recycle Bin", "Categories"].iter().any(|reserved| name.trim().eq_ignore_ascii_case(reserved)) {
                return Err(invalid("Archive, Recycle Bin and Categories are reserved group names"));
            }
        }
        let mut candidate = self.portable.clone();
        let mut reviewed = None;
        match &change {
            GroupChange::Create { parent, id, name } => {
                self.group_path(*parent)?;
                if !record::Folder::valid_name(name)
                    || self.database.group(GroupId::from_uuid(*id)).is_some()
                    || self.database.entry(EntryId::from_uuid(*id)).is_some()
                {
                    return Err(invalid("Invalid group name or duplicate identity"));
                }
            }
            GroupChange::Rename { id, name } => {
                self.group_path(*id)?;
                if !record::Folder::valid_name(name) {
                    return Err(invalid("Choose a group name of at most 128 bytes"));
                }
            }
            GroupChange::RemoveEmpty { id } => {
                self.group_path(*id)?;
                let group = self
                    .database
                    .group(GroupId::from_uuid(*id))
                    .ok_or_else(|| invalid("Group missing"))?;
                if group.parent().is_none()
                    || group.entry_ids().next().is_some()
                    || group.group_ids().next().is_some()
                {
                    return Err(invalid("Only empty non-root groups can be removed"));
                }
            }
            GroupChange::Assign {
                entry,
                expected,
                to,
            } => {
                self.group_path(*to)?;
                let old = self.record(*entry)?;
                record::require_user_record(&old).map_err(super::edit_error)?;
                let next = record::edit::prepare(
                    &old,
                    Some(expected),
                    Mutation::Touch,
                    &Uuid::new_v4().to_string(),
                    Times::now().and_utc().timestamp() as f64,
                )
                .map_err(super::edit_error)?;
                candidate.change(*entry, &old, &next)?;
                reviewed = Some(next);
            }
        }
        candidate.group_change(&change)?;
        let model = candidate.model()?;
        let correct = match &change {
            GroupChange::Create { parent, id, name } => {
                model.group(GroupId::from_uuid(*id)).is_some_and(|g| {
                    g.name == *name && g.parent().map(|p| p.id().uuid()) == Some(*parent)
                })
            }
            GroupChange::Rename { id, name } => model
                .group(GroupId::from_uuid(*id))
                .is_some_and(|g| g.name == *name),
            GroupChange::RemoveEmpty { id } => {
                model.group(GroupId::from_uuid(*id)).is_none()
                    && model.deleted_objects.contains_key(id)
            }
            GroupChange::Assign { entry, to, .. } => model
                .entry(EntryId::from_uuid(*entry))
                .is_some_and(|e| e.parent().id().uuid() == *to),
        };
        if !correct {
            return Err(invalid("Group verification failed; original retained"));
        }
        self.install_document(candidate, reviewed.iter())
    }
}
