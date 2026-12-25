//! Local recovery copies. Never use a display name, a caller-supplied filename
//! or the registration's grant ID to select a document's retention budget.
use crate::{files, invalid, kdbx::MAX_FILE};
use sha2::{Digest, Sha256};
use std::{
    fs, io,
    path::{Path, PathBuf},
};
use uuid::Uuid;

pub(crate) fn identity(source: &Path, root: Uuid) -> io::Result<Uuid> {
    let path = source.canonicalize()?;
    let digest = Sha256::new()
        .chain_update(b"chain.v1/keepass-history\0")
        .chain_update(root.as_bytes())
        .chain_update(path.as_os_str().as_encoded_bytes())
        .finalize();
    let mut bytes = [0; 16];
    bytes.copy_from_slice(&digest[..16]);
    Ok(uuid::Builder::from_custom_bytes(bytes).into_uuid())
}

pub(crate) struct Backups {
    folder: PathBuf,
    source: Uuid,
}

impl Backups {
    pub(crate) fn new(home: &Path, source: Uuid) -> Self {
        Self {
            folder: home.join("Backups").join("KeePass"),
            source,
        }
    }

    fn prepare(&self) -> io::Result<()> {
        files::private_dir(
            self.folder
                .parent()
                .ok_or_else(|| invalid("Missing backup folder"))?,
        )?;
        files::private_dir(&self.folder)
    }

    pub(crate) fn versions(&self) -> io::Result<Vec<PathBuf>> {
        self.prepare()?;
        let prefix = format!("{}.", self.source.to_string().to_uppercase());
        let mut found = Vec::new();
        for entry in fs::read_dir(&self.folder)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(rest) = name.to_str().and_then(|s| s.strip_prefix(&prefix)) else {
                continue;
            };
            let Some(id) = rest
                .strip_suffix(".backup.kdbx")
                .or_else(|| rest.strip_suffix(".snapshot.kdbx"))
                .or_else(|| rest.strip_suffix(".external.kdbx"))
                .or_else(|| rest.strip_suffix(".edited.kdbx"))
                .or_else(|| rest.strip_suffix(".archived.kdbx"))
            else {
                continue;
            };
            if id.len() != 36 || Uuid::parse_str(id).is_err() || !entry.file_type()?.is_file() {
                continue;
            }
            let meta = entry.metadata()?;
            if !(1..=MAX_FILE).contains(&meta.len()) {
                continue;
            }
            if found.len() >= 1024 {
                return Err(invalid("Too many local recovery copies"));
            }
            found.push((meta.modified()?, entry.path()));
        }
        found.sort_unstable_by(|a, b| b.cmp(a));
        Ok(found.into_iter().map(|(_, p)| p).collect())
    }

    pub(crate) fn preserve(&self, bytes: &[u8]) -> io::Result<()> {
        if !(1..=MAX_FILE).contains(&(bytes.len() as u64)) {
            return Err(invalid("Invalid backup size"));
        }
        self.prepare()?;
        let path = self.folder.join(format!(
            "{}.{}.backup.kdbx",
            self.source.to_string().to_uppercase(),
            Uuid::new_v4()
        ));
        files::stage(&path, bytes)?
            .persist_noclobber(&path)
            .map_err(|e| e.error)?;
        files::sync_parent(&path)?;
        if files::read(&path, MAX_FILE)? != bytes {
            return Err(invalid(
                "Could not verify the encrypted backup. Vault unchanged.",
            ));
        }
        // Never prune the new point, pending edits, conflicts, or snapshots.
        // Keep a verified predecessor even after a clock change.
        for old in self
            .versions()?
            .into_iter()
            .filter(|p| {
                *p != path
                    && p.file_stem()
                        .is_some_and(|s| Path::new(s).extension().is_some_and(|k| k == "backup"))
            })
            .skip(9)
        {
            fs::remove_file(old)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rotation_is_bound_to_root_and_path_and_leaves_conflicts_and_snapshots() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("test.kdbx");
        fs::write(&source, b"fixture").unwrap();
        let root = Uuid::new_v4();
        let id = identity(&source, root).unwrap();
        let copies = Backups::new(dir.path(), id);
        let other = Backups::new(dir.path(), identity(&source, Uuid::new_v4()).unwrap());
        other.preserve(b"other").unwrap();
        for kind in ["snapshot", "edited", "external"] {
            fs::write(
                copies.folder.join(format!(
                    "{}.{}.{kind}.kdbx",
                    id.to_string().to_uppercase(),
                    Uuid::new_v4()
                )),
                b"fixture",
            )
            .unwrap();
        }
        for i in 0..14 {
            copies.preserve(&[i]).unwrap();
        }
        assert_eq!(copies.versions().unwrap().len(), 13);
        assert_eq!(other.versions().unwrap().len(), 1);
        assert_eq!(fs::read_dir(copies.folder).unwrap().count(), 14);
    }
}
