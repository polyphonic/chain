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
    // Apple writes "Title YYYY-MM-DDTHH-MM-SSZ-NONCE.SOURCE.kind.kdbx".
    // Older copies and the CLI use "SOURCE.UUID.kind.kdbx". Reject arbitrary
    // siblings before they can enter either recovery or retention.
    pub(crate) fn source_id(name: &str) -> Option<Uuid> {
        let mut parts = name.split('.');
        let first = parts.next()?;
        let second = parts.next()?;
        if !matches!(
            parts.next()?,
            "backup" | "snapshot" | "external" | "edited" | "archived"
        ) || parts.next()? != "kdbx"
            || parts.next().is_some()
            || second.len() != 36
        {
            return None;
        }
        let token = Uuid::parse_str(second).ok()?;
        if first.len() == 36 {
            if let Ok(source) = Uuid::parse_str(first) {
                return Some(source);
            }
        }
        let (title, stamp) = first.rsplit_once(' ')?;
        let pattern = b"0000-00-00T00-00-00Z-XXXXXXXX";
        if title.is_empty()
            || stamp.len() != pattern.len()
            || !stamp
                .bytes()
                .zip(pattern)
                .all(|(byte, &expected)| match expected {
                    b'0' => byte.is_ascii_digit(),
                    b'X' => byte.is_ascii_hexdigit() && !byte.is_ascii_lowercase(),
                    other => byte == other,
                })
        {
            return None;
        }
        Some(token)
    }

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
        let mut found = Vec::new();
        for entry in fs::read_dir(&self.folder)? {
            let entry = entry?;
            let name = entry.file_name();
            if name.to_str().and_then(Self::source_id) != Some(self.source)
                || !entry.file_type()?.is_file()
            {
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
        self.write(bytes, "backup", 10, || Ok(()))
    }

    #[cfg(windows)]
    pub(crate) fn snapshot(
        &self,
        bytes: &[u8],
        check: impl Fn() -> io::Result<()>,
    ) -> io::Result<bool> {
        if let Some(latest) = self
            .versions()?
            .into_iter()
            .find(|p| Self::kind(p, "snapshot"))
        {
            if files::read_private(&latest, MAX_FILE)? == bytes {
                check()?;
                // Finish retention if the last run stopped after committing.
                self.prune(&latest, "snapshot", 7)?;
                return Ok(false);
            }
        }
        self.write(bytes, "snapshot", 7, check)?;
        Ok(true)
    }

    fn kind(path: &Path, kind: &str) -> bool {
        path.file_stem()
            .is_some_and(|s| Path::new(s).extension().is_some_and(|k| k == kind))
    }

    fn write(
        &self,
        bytes: &[u8],
        kind: &str,
        keep: usize,
        check: impl Fn() -> io::Result<()>,
    ) -> io::Result<()> {
        if !(1..=MAX_FILE).contains(&(bytes.len() as u64)) {
            return Err(invalid("Invalid backup size"));
        }
        self.prepare()?;
        let path = self.folder.join(format!(
            "{}.{}.{kind}.kdbx",
            self.source.to_string().to_uppercase(),
            Uuid::new_v4()
        ));
        let staged = files::stage(&path, bytes)?;
        check()?;
        staged.persist_noclobber(&path).map_err(|e| e.error)?;
        files::sync_parent(&path)?;
        let verified = if kind == "snapshot" {
            files::read_private(&path, MAX_FILE)?
        } else {
            files::read(&path, MAX_FILE)?
        };
        if verified != bytes {
            return Err(invalid(
                "Could not verify the encrypted backup. Vault unchanged.",
            ));
        }
        check()?;
        self.prune(&path, kind, keep)
    }

    // Keep the verified new point even after a clock change. Never
    // charge pending edits, conflicts or other kinds to this budget.
    fn prune(&self, path: &Path, kind: &str, keep: usize) -> io::Result<()> {
        for old in self
            .versions()?
            .into_iter()
            .filter(|p| *p != path && Self::kind(p, kind))
            .skip(keep - 1)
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
    fn apple_dated_copies_belong_only_to_the_embedded_source() {
        let home = tempfile::tempdir().unwrap();
        let id = Uuid::new_v4();
        let copies = Backups::new(home.path(), id);
        copies.prepare().unwrap();
        let name = format!("Test Vault 2026-12-30T08-51-32Z-3AB0CDEF.{id}.snapshot.kdbx");
        let path = copies.folder.join(&name);
        fs::write(&path, b"fixture").unwrap();
        for bad in [
            name.replace("3AB0CDEF", "invalid!"),
            name.replace("Z-", "-"),
            name.replace("snapshot", "extra.snapshot"),
            format!("Work.{id}.backup.kdbx"),
        ] {
            fs::write(copies.folder.join(bad), b"other").unwrap();
        }
        assert_eq!(copies.versions().unwrap(), vec![path]);
        assert!(Backups::new(home.path(), Uuid::new_v4())
            .versions()
            .unwrap()
            .is_empty());
    }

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

    #[cfg(windows)]
    #[test]
    fn snapshots_have_their_own_budget_and_cancel_before_installation() {
        let home = tempfile::tempdir().unwrap();
        let copies = Backups::new(home.path(), Uuid::new_v4());
        let other = Backups::new(home.path(), Uuid::new_v4());
        assert!(other.snapshot(b"other", || Ok(())).unwrap());
        for i in 0..12 {
            copies.preserve(&[i]).unwrap();
            assert!(copies.snapshot(&[i], || Ok(())).unwrap());
        }
        let prior = copies.versions().unwrap();
        assert_eq!(prior.len(), 17);
        assert_eq!(
            prior
                .iter()
                .filter(|p| Backups::kind(p, "snapshot"))
                .count(),
            7
        );
        assert_eq!(other.versions().unwrap().len(), 1);
        assert!(copies
            .snapshot(b"cancel", || Err(invalid("locked")))
            .is_err());
        assert_eq!(copies.versions().unwrap(), prior);
        assert_eq!(fs::read_dir(&copies.folder).unwrap().count(), 18);
    }
}
