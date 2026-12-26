//! Filters for a single unlocked KeePass snapshot. Labels are display-only:
//! two folders can have identical paths and still contain different entries.
use super::{display_safe, Row};
use std::collections::BTreeSet;
use uuid::Uuid;

pub(super) enum Scope {
    All,
    Folder(String, Uuid),
    Tag(String),
}

impl Scope {
    pub(super) fn choices(rows: &[Row]) -> Vec<Self> {
        let mut folders = BTreeSet::new();
        let mut tags = BTreeSet::new();
        for row in rows.iter().filter(|row| !row.deleted) {
            if let Some(folder) = &row.folder {
                folders.insert((&folder.path, folder.id));
            }
            tags.extend(&row.tags);
        }
        std::iter::once(Self::All)
            .chain(
                folders
                    .into_iter()
                    .map(|(path, id)| Self::Folder(display_safe(path), id)),
            )
            .chain(tags.into_iter().cloned().map(Self::Tag))
            .collect()
    }

    pub(super) fn label(&self) -> String {
        match self {
            Self::All => "All folders and tags".into(),
            Self::Folder(path, _) => format!("Folder: {path}"),
            Self::Tag(tag) => format!("Tag: {}", display_safe(tag)),
        }
    }

    pub(super) fn option(&self) -> (String, String) {
        let note = match self {
            Self::All => "Clear this filter".into(),
            Self::Folder(_, id) => id.to_string(),
            Self::Tag(_) => "Exact tag".into(),
        };
        (self.label(), note)
    }

    pub(super) fn matches(&self, row: &Row) -> bool {
        match self {
            Self::All => true,
            Self::Folder(_, id) => row.folder.as_ref().is_some_and(|folder| folder.id == *id),
            Self::Tag(tag) => row.tags.contains(tag),
        }
    }
}
