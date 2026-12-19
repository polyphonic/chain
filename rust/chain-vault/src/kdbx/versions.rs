//! Compare independently unlocked copies without exporting field values or
//! deriving an edit from an unauthenticated filename or timestamp.
use super::{invalid, Session};
use std::{
    fs, io,
    path::{Path, PathBuf},
};
use uuid::Uuid;

pub struct Comparison {
    pub selected_only: Vec<Uuid>,
    pub other_only: Vec<Uuid>,
    pub changed: Vec<Uuid>,
    pub structure_changed: bool,
    pub binary_pool_changed: bool,
    pub settings_changed: bool,
}

pub fn versions(path: &Path) -> io::Result<Vec<PathBuf>> {
    let directory = path
        .parent()
        .ok_or_else(|| invalid("Missing vault directory"))?;
    let prefix = format!(
        "{}.",
        path.file_stem()
            .and_then(|x| x.to_str())
            .ok_or_else(|| invalid("Invalid vault name"))?
    );
    let mut copies = vec![];
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(id) = name
            .to_str()
            .and_then(|s| s.strip_prefix(&prefix))
            .and_then(|s| s.strip_suffix(".backup.kdbx"))
        else {
            continue;
        };
        if Uuid::parse_str(id).is_err() || !entry.file_type()?.is_file() {
            continue;
        }
        if copies.len() >= 10_000 {
            return Err(invalid(
                "Too many versions to list; choose the copy directly",
            ));
        }
        copies.push((entry.metadata()?.modified()?, entry.path()));
    }
    copies.sort_unstable_by(|a, b| b.cmp(a));
    Ok(copies.into_iter().map(|(_, path)| path).collect())
}

impl Session {
    pub fn preview_merge(
        &self,
        base: &Session,
        other: &Session,
        destination: &Path,
    ) -> io::Result<String> {
        if destination.try_exists()? {
            return Err(invalid("Choose a new file for the merged vault"));
        }
        if self.root_id() != base.root_id() || self.root_id() != other.root_id() {
            return Err(invalid(
                "Choose three versions of the same KeePass database",
            ));
        }
        self.portable.merge(&base.portable, &other.portable)?;
        for source in [self, base, other] {
            source.unchanged()?;
        }
        let output = destination
            .to_str()
            .ok_or_else(|| invalid("Use a Unicode destination"))?;
        Ok(crate::digest(
            format!(
                "merge-v1:{}:{}:{}:{output}",
                self.fingerprint(),
                base.fingerprint(),
                other.fingerprint()
            )
            .as_bytes(),
        ))
    }
    pub fn merge_copy(
        &self,
        base: &Session,
        other: &Session,
        destination: &Path,
    ) -> io::Result<String> {
        if self.root_id() != base.root_id() || self.root_id() != other.root_id() {
            return Err(invalid(
                "Choose three versions of the same KeePass database",
            ));
        }
        let joined = self.portable.merge(&base.portable, &other.portable)?;
        let bytes = joined.encode(&self.key)?;
        for source in [self, base, other] {
            source.unchanged()?;
        }
        Self::write_copy(destination, &bytes)?;
        Ok(crate::digest(&bytes))
    }
    pub fn compare(&self, other: &Session) -> io::Result<Comparison> {
        if self.root_id() != other.root_id() {
            return Err(invalid(
                "These databases have different root group IDs. Open them as separate vaults",
            ));
        }
        let diff = self.portable.compare(&other.portable)?;
        self.unchanged()?;
        other.unchanged()?;
        Ok(diff)
    }
}
