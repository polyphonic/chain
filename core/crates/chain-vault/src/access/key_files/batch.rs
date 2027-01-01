//! A reviewed collection of key files. Hold at most one item's contents in
//! memory at a time. Only publish the folder after all reads have receipts.
use super::{
    denied, inventory, read_files, restore::directory, Access, Output, ReceiptContext, Session,
};
use std::{
    collections::HashSet,
    fs, io,
    path::{Path, PathBuf},
};
use uuid::Uuid;

struct Group {
    id: Uuid,
    revision: String,
    files: Vec<(String, usize)>,
}

pub struct KeyBatch {
    vault: Uuid,
    image: String,
    parent_id: (u64, [u8; 16]),
    target: PathBuf,
    groups: Vec<Group>,
}

impl Access {
    pub fn review_key_batch(
        &self,
        session: &Session,
        parent: &Path,
        selected: Vec<(Uuid, String)>,
        current: impl Fn() -> bool,
    ) -> io::Result<KeyBatch> {
        if selected.is_empty() || !current() {
            return Err(denied());
        }
        let (_handle, parent_id) = directory(parent)?;
        self.owner_metadata(session, None, || {
            let mut seen = HashSet::new();
            let mut groups = Vec::new();
            for (id, revision) in selected {
                if !current() || !seen.insert(id) {
                    return Err(denied());
                }
                let files = inventory(&read_files(session, id, &revision, Output::Batch)?);
                groups.push(Group {
                    id,
                    revision,
                    files,
                });
            }
            Ok(KeyBatch {
                vault: self.vault,
                image: self.image.clone(),
                parent_id,
                target: parent.join(format!("Chain keys {}", Uuid::new_v4())),
                groups,
            })
        })
    }
}

impl KeyBatch {
    pub fn directory(&self) -> &Path {
        &self.target
    }

    pub fn groups(&self) -> impl Iterator<Item = (Uuid, &[(String, usize)])> {
        self.groups.iter().map(|g| (g.id, g.files.as_slice()))
    }

    pub fn export(
        self,
        access: &Access,
        session: &Session,
        current: impl Fn() -> bool,
    ) -> io::Result<()> {
        if !current() || self.vault != access.vault || self.image != access.image {
            return Err(denied());
        }
        let parent = self.target.parent().ok_or_else(denied)?;
        let (_parent, identity) = directory(parent)?;
        if identity != self.parent_id || self.target.try_exists()? {
            return Err(denied());
        }
        access.check(session)?;
        let stage = tempfile::tempdir_in(parent)?;
        let (guard, stage_id) = directory(stage.path())?;
        let check = || {
            if !current()
                || directory(parent)?.1 != self.parent_id
                || directory(stage.path())?.1 != stage_id
            {
                return Err(denied());
            }
            Ok(())
        };
        for group in self.groups {
            check()?;
            let files = access.owner_read_with_context(
                session,
                "read",
                Some(group.id),
                ReceiptContext::Attachment { sharing: true },
                || read_files(session, group.id, &group.revision, Output::Batch),
            )?;
            if inventory(&files) != group.files {
                return Err(denied());
            }
            check()?;
            // A title, source path or filename must never select a subfolder.
            let folder = stage.path().join(group.id.to_string());
            fs::create_dir(&folder)?;
            let (_folder, folder_id) = directory(&folder)?;
            for (name, data) in files {
                check()?;
                session.write_attachment_if(&folder.join(name), &data, || {
                    if directory(&folder)?.1 != folder_id {
                        return Err(denied());
                    }
                    check()
                })?;
            }
        }
        access.check(session)?;
        check()?;
        drop(guard);
        // On Windows rename cannot replace an existing directory.
        if self.target.try_exists()? || !current() {
            return Err(denied());
        }
        fs::rename(stage.path(), self.target)?;
        let _ = stage.keep();
        Ok(())
    }
}
