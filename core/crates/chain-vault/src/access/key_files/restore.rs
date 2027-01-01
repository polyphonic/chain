//! Restore only missing files to a freshly selected private folder. The saved
//! path is display and comparison data. Never open a path from the database.
use super::{
    denied, private_parent, read_files, safe_name, Access, Contents, Output, ReceiptContext,
    Session,
};
use crate::files;
use chain_engine::record::{self, presentation, Item, Value};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read},
    os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
    path::{Path, PathBuf},
};
use uuid::Uuid;
use windows_sys::Win32::Storage::FileSystem::{
    FileIdInfo, GetFileInformationByHandleEx, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_INFO, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES,
    FILE_SHARE_READ, FILE_SHARE_WRITE, READ_CONTROL,
};
use zeroize::Zeroizing;

type Inventory = Vec<(String, usize)>;

pub struct KeyRestore {
    vault: Uuid,
    image: String,
    id: Uuid,
    revision: String,
    directory: PathBuf,
    folder_id: (u64, [u8; 16]),
    missing: Inventory,
}

pub(super) fn origin(item: &Item, revision: &str) -> io::Result<PathBuf> {
    record::require_user_record(item).map_err(|_| denied())?;
    let source = item
        .metadata
        .get("chain")
        .and_then(Value::as_object)
        .and_then(|m| m.get("keySourceV1"))
        .and_then(Value::as_object)
        .ok_or_else(denied)?;
    let path = source
        .get("path")
        .and_then(Value::as_str)
        .ok_or_else(denied)?;
    let name = item
        .field("value")
        .filter(|name| safe_name(name))
        .ok_or_else(denied)?;
    if item.summary.revision_token() != revision
        || presentation::note_kind(item) != presentation::NoteKind::KeyFile
        || item.metadata.contains("openPGPSignerV1")
        || !matches!(
            source.get("kind").and_then(Value::as_str),
            Some("ssh" | "openPGP" | "aws" | "googleCloud" | "apple" | "kubernetes" | "plugin")
        )
        || path.len() > 4096
        || crate::display(path) != path
        || path.contains(['\u{2028}', '\u{2029}'])
        || Path::new(path).file_name().and_then(|s| s.to_str()) != Some(name)
        || !path.ends_with(name)
        || name.eq_ignore_ascii_case("chain-profile-1.part")
    {
        return Err(denied());
    }
    Ok(path.into())
}

pub(super) fn directory(path: &Path) -> io::Result<(File, (u64, [u8; 16]))> {
    private_parent(path)?;
    let handle = OpenOptions::new()
        .access_mode(FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | READ_CONTROL)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .open(path)?;
    if !handle.metadata()?.is_dir() {
        return Err(denied());
    }
    let mut id = FILE_ID_INFO::default();
    // SAFETY: the owned directory handle and matching information buffer
    // remain live throughout this synchronous call.
    if unsafe {
        GetFileInformationByHandleEx(
            handle.as_raw_handle(),
            FileIdInfo,
            std::ptr::addr_of_mut!(id).cast(),
            size_of::<FILE_ID_INFO>() as u32,
        )
    } == 0
    {
        return Err(denied());
    }
    private_parent(path)?;
    Ok((handle, (id.VolumeSerialNumber, id.FileId.Identifier)))
}

// Hold the matching sibling open without write or delete sharing until the
// other file is published. Never accept a symlink, hard link or different key.
fn matching(path: &Path, expected: &[u8]) -> io::Result<File> {
    let mut file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    files::require_private(&file)?;
    let info = file.metadata()?;
    if !info.is_file() || info.len() != expected.len() as u64 {
        return Err(denied());
    }
    let mut data = Zeroizing::new(vec![0; expected.len()]);
    file.read_exact(&mut data)?;
    if data.as_slice() != expected {
        return Err(denied());
    }
    Ok(file)
}

fn check_targets(folder: &Path, files: &Contents) -> io::Result<(Inventory, Option<File>)> {
    let mut held = None;
    let mut missing = Vec::new();
    for (name, bytes) in files {
        let path = folder.join(name);
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                missing.push((name.clone(), bytes.len()))
            }
            Ok(info) if files.len() == 2 && info.is_file() && held.is_none() => {
                held = Some(matching(&path, bytes)?);
            }
            _ => return Err(denied()),
        }
    }
    if missing.is_empty() {
        return Err(denied());
    }
    Ok((missing, held))
}

impl Access {
    pub fn key_origin(&self, session: &Session, id: Uuid, revision: &str) -> io::Result<PathBuf> {
        self.owner_metadata(session, Some(id), || origin(&session.record(id)?, revision))
    }

    pub fn review_key_restore(
        &self,
        session: &Session,
        id: Uuid,
        revision: &str,
        chosen: &Path,
    ) -> io::Result<KeyRestore> {
        self.owner_metadata(session, Some(id), || {
            let files = read_files(session, id, revision, Output::Restore(chosen))?;
            let (_handle, folder_id) = directory(chosen)?;
            let (missing, _) = check_targets(chosen, &files)?;
            Ok(KeyRestore {
                vault: self.vault,
                image: self.image.clone(),
                id,
                revision: revision.into(),
                directory: chosen.to_owned(),
                folder_id,
                missing,
            })
        })
    }
}

impl KeyRestore {
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    pub fn files(&self) -> &[(String, usize)] {
        &self.missing
    }

    pub fn restore(
        self,
        access: &Access,
        session: &Session,
        current: impl Fn() -> bool,
    ) -> io::Result<()> {
        let check = || {
            if !current()
                || self.vault != access.vault
                || self.image != access.image
                || directory(&self.directory)?.1 != self.folder_id
            {
                return Err(denied());
            }
            Ok(())
        };
        if !current() {
            return Err(denied());
        }
        let (_handle, identity) = directory(&self.directory)?;
        if identity != self.folder_id {
            return Err(denied());
        }
        check()?;
        let files = access.owner_read_with_context(
            session,
            "read",
            Some(self.id),
            ReceiptContext::Attachment { sharing: true },
            || {
                read_files(
                    session,
                    self.id,
                    &self.revision,
                    Output::Restore(&self.directory),
                )
            },
        )?;
        let (missing, mut held) = check_targets(&self.directory, &files)?;
        if missing != self.missing {
            return Err(denied());
        }
        // If both keys are missing, publish the public file first. A later
        // failure may leave that public file; a new review can resume safely.
        for (name, size) in missing.iter().rev() {
            let (_, bytes) = files
                .iter()
                .find(|(n, b)| n == name && b.len() == *size)
                .ok_or_else(denied)?;
            let path = self.directory.join(name);
            check()?;
            session.write_attachment_if(&path, bytes, || {
                if let Some(sibling) = &held {
                    files::require_private(sibling)?;
                }
                access.check(session)?;
                check()
            })?;
            if missing.len() == 2 && held.is_none() {
                held = Some(matching(&path, bytes)?);
            }
        }
        Ok(())
    }
}
