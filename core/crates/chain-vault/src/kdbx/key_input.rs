//! Owner-selected Windows backups. Inspection reads metadata only. A source
//! saved inside a vault is never used to select or open a file.
mod formats;
mod search;
pub use search::KeySearch;

use super::{add_companion, file_draft, FileImport, MAX_ATTACHMENT};
use crate::{
    access::{private_parent, safe_name, ssh_companion},
    files, invalid,
};
use chain_engine::record::{self, Map, Value};
use std::{
    fs::{File, OpenOptions},
    io::{self, Read},
    os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
    path::{Path, PathBuf},
};
use windows_sys::Win32::Storage::FileSystem::{
    FileBasicInfo, FileIdInfo, GetFileInformationByHandleEx, FILE_BASIC_INFO,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_INFO, FILE_READ_ATTRIBUTES, FILE_SHARE_READ,
    READ_CONTROL,
};
use zeroize::Zeroizing;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum KeyFormat {
    OpenPgpOrOpenSsh,
    OpenSshPair,
    SshPem,
    GnuPgAgent,
    Aws,
    AppStoreConnect,
    ProvisioningProfile,
    GoogleCloud,
    Kubernetes,
}

#[derive(PartialEq, Eq)]
struct Identity {
    volume: u64,
    id: [u8; 16],
    size: u64,
    created: i64,
    changed: i64,
    written: i64,
}

pub struct KeySelection {
    path: PathBuf,
    identity: Identity,
}

// Kept inside the worker between validation and commit. No plaintext survives
// in the review. Check the exact bytes as well as Windows file identities.
#[derive(PartialEq, Eq)]
pub struct KeyRevision {
    format: KeyFormat,
    label: String,
    digest: String,
    public: Option<(Identity, String)>,
}

fn changed() -> io::Error {
    invalid("Choose the private key backup again")
}

fn identity(file: &File, limit: u64) -> io::Result<Identity> {
    let meta = file.metadata()?;
    if !meta.is_file() || !(1..=limit).contains(&meta.len()) {
        return Err(changed());
    }
    files::require_private(file)?;
    let mut id = FILE_ID_INFO::default();
    let mut times = FILE_BASIC_INFO::default();
    // SAFETY: the file owns the handle. Each information class is paired
    // with a writable instance of its documented structure and exact size.
    unsafe {
        if GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileIdInfo,
            std::ptr::addr_of_mut!(id).cast(),
            size_of::<FILE_ID_INFO>() as u32,
        ) == 0
            || GetFileInformationByHandleEx(
                file.as_raw_handle(),
                FileBasicInfo,
                std::ptr::addr_of_mut!(times).cast(),
                size_of::<FILE_BASIC_INFO>() as u32,
            ) == 0
        {
            return Err(changed());
        }
    }
    Ok(Identity {
        volume: id.VolumeSerialNumber,
        id: id.FileId.Identifier,
        size: meta.len(),
        created: times.CreationTime,
        changed: times.ChangeTime,
        written: times.LastWriteTime,
    })
}

fn open(path: &Path, limit: u64, metadata_only: bool) -> io::Result<(File, Identity)> {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(changed)?;
    let raw = path.to_str().ok_or_else(changed)?;
    let lower = name.to_ascii_lowercase();
    if !safe_name(name)
        || raw.len() > 4096
        || record::text::has_control(raw)
        || !raw.ends_with(name)
        || lower == ".env"
        || lower.starts_with(".env.")
        || lower == "chain-profile-1.part"
    {
        return Err(changed());
    }
    private_parent(path.parent().ok_or_else(changed)?)?;
    let mut options = OpenOptions::new();
    if metadata_only {
        options.access_mode(FILE_READ_ATTRIBUTES | READ_CONTROL);
    } else {
        options.read(true);
    }
    let file = options
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let info = identity(&file, limit)?;
    Ok((file, info))
}

fn read(file: &File, reviewed: &Identity) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(reviewed.size as usize));
    file.take(reviewed.size + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != reviewed.size || identity(file, reviewed.size)? != *reviewed {
        return Err(changed());
    }
    Ok(bytes)
}

impl KeySelection {
    pub fn inspect(path: &Path) -> io::Result<Self> {
        let (_, identity) = open(path, MAX_ATTACHMENT, true)?;
        Ok(Self {
            path: path.to_owned(),
            identity,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn size(&self) -> u64 {
        self.identity.size
    }

    pub fn is_current(&self) -> bool {
        Self::inspect(&self.path).is_ok_and(|new| self.identity == new.identity)
    }

    /// Only call after the owner confirms the selection and format. Use the
    /// same selection again at commit and require the returned revision to match.
    pub fn draft(&self, label: &str, format: KeyFormat) -> io::Result<(FileImport, KeyRevision)> {
        if record::text::has_control(label) || record::text::blank(label) || label.len() > 256 {
            return Err(changed());
        }
        let (file, current) = open(&self.path, MAX_ATTACHMENT, false)?;
        if current != self.identity {
            return Err(changed());
        }
        let bytes = read(&file, &current)?;
        let mut revision = KeyRevision {
            label: label.into(),
            format,
            digest: files::digest(&bytes),
            public: None,
        };
        if format == KeyFormat::OpenSshPair {
            let name = self
                .path
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(changed)?;
            let path = self.path.with_file_name(format!("{name}.pub"));
            let (other, info) = open(&path, record::validate::INLINE_BYTES as u64, false)?;
            let mut public = read(&other, &info)?;
            if !ssh_companion(&bytes, &public) {
                return Err(changed());
            }
            revision.public = Some((info, files::digest(&public)));
            let draft = file_draft(&self.path, label, bytes, true)?;
            let pair = add_companion(draft, &path, std::mem::take(&mut *public))?;
            return Ok((pair, revision));
        }
        if format == KeyFormat::OpenPgpOrOpenSsh {
            return Ok((file_draft(&self.path, label, bytes, true)?, revision));
        }
        let (kind, provider) =
            formats::recognize(format, &self.path, &bytes).ok_or_else(changed)?;
        let source = Value::Object(Map(vec![
            ("kind".into(), Value::String(kind.into())),
            ("provider".into(), Value::String(provider.into())),
            (
                "path".into(),
                Value::String(self.path.to_str().ok_or_else(changed)?.into()),
            ),
        ]));
        let mut draft = file_draft(&self.path, label, bytes, false)?;
        let mut app = draft
            .draft
            .metadata
            .get("chain")
            .and_then(Value::as_object)
            .ok_or_else(changed)?
            .clone();
        app.insert("keySourceV1", source);
        draft.draft.metadata.insert("chain", Value::Object(app));
        draft.draft = draft.draft.normalized().map_err(super::edit_error)?;
        Ok((draft, revision))
    }
}
