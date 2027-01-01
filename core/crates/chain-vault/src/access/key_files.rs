//! Windows owner export of complete Mac key backups. Neither the source path
//! nor a single part is ever a destination or a signing credential.
use super::{denied, Access, ReceiptContext};
use crate::{files, kdbx::Session};
use base64::{engine::general_purpose::STANDARD, Engine};
use chain_engine::{
    policy::FieldType,
    record::{self, presentation, Value},
};
use std::{
    fs, io,
    os::windows::fs::MetadataExt,
    path::{Component, Path, PathBuf, Prefix},
};
use uuid::Uuid;
use windows_sys::Win32::{
    Storage::FileSystem::{GetDriveTypeW, FILE_ATTRIBUTE_REPARSE_POINT},
    System::WindowsProgramming::{DRIVE_FIXED, DRIVE_REMOVABLE},
};
use zeroize::Zeroizing;

mod batch;
mod restore;
pub use batch::KeyBatch;
pub use restore::KeyRestore;

type Contents = Vec<(String, Zeroizing<Vec<u8>>)>;

enum Output<'a> {
    Multipart,
    Restore(&'a Path),
    Batch,
    Aws,
    Ssh,
}

// Keep the review free of key material. The owner must consume it to export.
pub struct KeyExport {
    vault: Uuid,
    image: String,
    id: Uuid,
    revision: String,
    directory: PathBuf,
    files: Vec<(String, usize)>,
}

pub(crate) fn private_parent(path: &Path) -> io::Result<()> {
    local_directory(path)?;
    files::windows::private(path)
}

pub(crate) fn local_directory(path: &Path) -> io::Result<()> {
    let Some(Component::Prefix(prefix)) = path.components().next() else {
        return Err(denied());
    };
    let Prefix::Disk(letter) = prefix.kind() else {
        return Err(denied());
    };
    if !path.is_absolute() || path.components().any(|p| p == Component::ParentDir) {
        return Err(denied());
    }
    let root = [letter as u16, b':' as u16, b'\\' as u16, 0];
    // SAFETY: root is a NUL-terminated drive root. Mapped network drives can
    // have a normal drive letter; reject them before querying any directory.
    if !matches!(
        unsafe { GetDriveTypeW(root.as_ptr()) },
        DRIVE_FIXED | DRIVE_REMOVABLE
    ) {
        return Err(denied());
    }
    // Check the ancestors first, so a junction cannot redirect a later probe.
    for folder in path.ancestors().collect::<Vec<_>>().into_iter().rev() {
        let meta = fs::symlink_metadata(folder)?;
        if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(denied());
        }
    }
    Ok(())
}

impl Access {
    fn aws_read<T>(
        &self,
        session: &Session,
        id: Uuid,
        revision: &str,
        read: impl FnOnce(&[u8]) -> Option<T>,
        sharing: bool,
    ) -> io::Result<T> {
        self.owner_read_with_context(
            session,
            "read",
            Some(id),
            ReceiptContext::Attachment { sharing },
            || {
                let files = read_files(session, id, revision, Output::Aws)?;
                let [(_, data)] = files.as_slice() else {
                    return Err(denied());
                };
                read(data).ok_or_else(denied)
            },
        )
    }

    pub fn aws_profiles(
        &self,
        session: &Session,
        id: Uuid,
        revision: &str,
    ) -> io::Result<Vec<String>> {
        self.aws_read(session, id, revision, crate::aws::names, false)
    }

    /// Owner-only. The caller must authenticate for this request and restrict
    /// delivery to the requesting credential_process pipe.
    pub fn aws_process(
        &self,
        session: &Session,
        id: Uuid,
        revision: &str,
        profile: &str,
    ) -> io::Result<Zeroizing<Vec<u8>>> {
        self.aws_read(
            session,
            id,
            revision,
            |data| crate::aws::response(data, profile),
            true,
        )
    }

    /// Validate the whole backup (including the public companion if saved)
    /// before review. No key bytes leave the vault for this step.
    pub fn review_ssh_add(&self, session: &Session, id: Uuid, revision: &str) -> io::Result<()> {
        self.owner_read_with_context(
            session,
            "read",
            Some(id),
            ReceiptContext::Attachment { sharing: false },
            || ssh_private(session, id, revision).map(drop),
        )
    }

    /// Only for the owner's approved, time-limited ssh-add stdin pipe.
    pub fn ssh_add(
        &self,
        session: &Session,
        id: Uuid,
        revision: &str,
    ) -> io::Result<Zeroizing<Vec<u8>>> {
        self.owner_read_with_context(
            session,
            "read",
            Some(id),
            ReceiptContext::Attachment { sharing: true },
            || ssh_private(session, id, revision),
        )
    }

    pub fn review_key_files(
        &self,
        session: &Session,
        id: Uuid,
        revision: &str,
        parent: &Path,
    ) -> io::Result<KeyExport> {
        private_parent(parent)?;
        self.owner_metadata(session, Some(id), || {
            let contents = read_files(session, id, revision, Output::Multipart)?;
            Ok(KeyExport {
                vault: self.vault,
                image: self.image.clone(),
                id,
                revision: revision.into(),
                directory: parent.join(format!("Chain keys {}", Uuid::new_v4())),
                files: inventory(&contents),
            })
        })
    }
}

fn inventory(contents: &Contents) -> Vec<(String, usize)> {
    contents.iter().map(|(n, b)| (n.clone(), b.len())).collect()
}

impl KeyExport {
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    pub fn files(&self) -> &[(String, usize)] {
        &self.files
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
        let parent = self.directory.parent().ok_or_else(denied)?;
        private_parent(parent)?;
        if self.directory.try_exists()? {
            return Err(denied());
        }
        let files = access.owner_read_with_context(
            session,
            "read",
            Some(self.id),
            ReceiptContext::Attachment { sharing: true },
            || read_files(session, self.id, &self.revision, Output::Multipart),
        )?;
        if inventory(&files) != self.files || !current() {
            return Err(denied());
        }
        // Publish the directory in one rename. Windows refuses an existing
        // destination directory. A failed or cancelled export drops the stage.
        let stage = tempfile::tempdir_in(parent)?;
        files::windows::private(stage.path())?;
        for (name, data) in files {
            session.write_attachment(&stage.path().join(name), &data)?;
        }
        private_parent(parent)?;
        files::windows::private(stage.path())?;
        access.check(session)?;
        if !current() || self.directory.try_exists()? {
            return Err(denied());
        }
        fs::rename(stage.path(), self.directory)?;
        let _ = stage.keep();
        Ok(())
    }
}

pub(crate) fn safe_name(name: &str) -> bool {
    presentation::share_filename(name).as_deref() == Ok(name)
        && crate::display(name) == name
        && name.trim() == name
        && !name.contains(['\u{2028}', '\u{2029}'])
}

fn ssh_private(db: &Session, id: Uuid, revision: &str) -> io::Result<Zeroizing<Vec<u8>>> {
    let (_, key) = read_files(db, id, revision, Output::Ssh)?
        .into_iter()
        .next()
        .ok_or_else(denied)?;
    // Match DeveloperKey.isSSH. The installed OpenSSH tools own decoding
    // and passphrase handling. Reject bundles and non-key input here.
    let mut lines = std::str::from_utf8(&key).map_err(|_| denied())?.lines();
    let kind = lines
        .next()
        .and_then(|s| s.strip_prefix("-----BEGIN "))
        .and_then(|s| s.strip_suffix("-----"))
        .ok_or_else(denied)?;
    if !matches!(
        kind,
        "OPENSSH PRIVATE KEY"
            | "RSA PRIVATE KEY"
            | "EC PRIVATE KEY"
            | "PRIVATE KEY"
            | "ENCRYPTED PRIVATE KEY"
    ) || lines.next_back() != Some(format!("-----END {kind}-----").as_str())
        || !lines.clone().any(|line| !line.trim().is_empty())
        || lines.any(|line| line.starts_with("-----") || line.contains('\0'))
    {
        return Err(denied());
    }
    Ok(key)
}

fn read_files(db: &Session, id: Uuid, revision: &str, output: Output<'_>) -> io::Result<Contents> {
    let item = db.record(id)?;
    record::require_user_record(&item).map_err(|_| denied())?;
    let app = item
        .metadata
        .get("chain")
        .and_then(Value::as_object)
        .ok_or_else(denied)?;
    // Ordinary file imports with recognized key names can be included in an
    // explicit batch. They have no provenance and cannot be restored in place.
    let kind = match app.get("keySourceV1") {
        Some(value) => {
            let source = value.as_object().ok_or_else(denied)?;
            if source.get("provider").and_then(Value::as_str).is_none()
                || source.get("path").and_then(Value::as_str).is_none()
            {
                return Err(denied());
            }
            source
                .get("kind")
                .and_then(Value::as_str)
                .ok_or_else(denied)?
        }
        None if matches!(output, Output::Batch) => "",
        None => return Err(denied()),
    };
    let name = item
        .field("value")
        .filter(|n| safe_name(n))
        .ok_or_else(denied)?;
    if item.summary.revision_token() != revision
        || presentation::note_kind(&item) != presentation::NoteKind::KeyFile
        || item.metadata.contains("openPGPSignerV1")
        || app.get("kind").and_then(Value::as_str) != Some("file")
        || name.eq_ignore_ascii_case("chain-profile-1.part")
    {
        return Err(denied());
    }
    let native = presentation::native_file(&item);
    if let Output::Restore(folder) = output {
        let path = restore::origin(&item, revision)?;
        if folder.join(name).as_os_str() != path.as_os_str() {
            return Err(denied());
        }
    }
    let single = !matches!(output, Output::Multipart)
        && !app.contains("keyFilesV1")
        && !item
            .field_types
            .0
            .iter()
            .any(|(field, kind)| field != "attachment" && *kind == FieldType::Attachment)
        && !item
            .fields
            .keys()
            .any(|f| f == "chainPublicKey" || f.starts_with("chainPart"));
    if matches!(output, Output::Aws) && (kind != "aws" || !single) {
        return Err(denied());
    }
    if matches!(output, Output::Ssh) && kind != "ssh" {
        return Err(denied());
    }
    let profile = ["attachment", "chainPart2", "chainPart3", "chainPart4"];
    let index = match app.get("keyFilesV1") {
        Some(Value::Array(fields)) if native.is_none() => fields
            .iter()
            .map(|v| v.as_str().ok_or_else(denied))
            .collect::<io::Result<Vec<_>>>()?,
        None if single && native == Some(name) => vec![],
        None if single && native.is_none() => vec!["attachment"],
        None if native == Some(name) && kind == "ssh" => vec!["chainPublicKey"],
        _ => return Err(denied()),
    };
    let attachments = db.attachments(id)?;
    if attachments.len() != index.len() + usize::from(native.is_some())
        || item.fields.keys().any(|field| {
            (item.field_type(field) == FieldType::Attachment
                || field.starts_with("chainPart")
                || matches!(field, "chainPublicKey" | "attachment"))
                && !index.contains(&field)
        })
    {
        return Err(denied());
    }
    // The descriptor alone is insufficient: verify that each binding names
    // one distinct KeePass binary with exactly the reviewed bytes.
    let part = |field: &str, expected: &str| {
        if item.field_type(field) != FieldType::Attachment {
            return Err(denied());
        }
        let (filename, data) = record::validate::attachment(item.field(field).ok_or_else(denied)?)
            .map_err(|_| denied())?;
        let data = Zeroizing::new(data);
        if filename != expected
            || data.is_empty()
            || db.attachment_bytes(id, revision, expected)? != data
        {
            return Err(denied());
        }
        Ok(data)
    };
    if single {
        let bytes = if native.is_some() {
            db.attachment_bytes(id, revision, name)?
        } else {
            part("attachment", name)?
        };
        if bytes.is_empty() || bytes.len() as u64 > crate::kdbx::MAX_ATTACHMENT {
            return Err(denied());
        }
        return Ok(vec![(name.to_owned(), bytes)]);
    }
    match kind {
        "apple"
            if (2..=4).contains(&index.len())
                && index == profile[..index.len()]
                && (name.ends_with(".mobileprovision") || name.ends_with(".provisionprofile")) =>
        {
            let mut data = Zeroizing::new(Vec::with_capacity(8192 * index.len()));
            for (i, field) in index.iter().enumerate() {
                let bytes = part(field, &format!("chain-profile-{}.part", i + 1))?;
                if bytes.len() > 8192 || (i + 1 != index.len() && bytes.len() != 8192) {
                    return Err(denied());
                }
                data.extend_from_slice(&bytes);
            }
            Ok(vec![(name.into(), data)])
        }
        "ssh" if native.is_some() || index == ["attachment", "chainPublicKey"] => {
            let public_name = format!("{name}.pub");
            if !safe_name(&public_name)
                || attachments
                    .iter()
                    .any(|(_, n)| *n as u64 > crate::kdbx::MAX_ATTACHMENT)
            {
                return Err(denied());
            }
            let key = match native {
                Some(_) => db.attachment_bytes(id, revision, name)?,
                None => part("attachment", name)?,
            };
            let public = part("chainPublicKey", &public_name)?;
            if !ssh_companion(&key, &public) {
                return Err(denied());
            }
            Ok(vec![(name.into(), key), (public_name, public)])
        }
        _ => Err(denied()),
    }
}

// Compare only public data in the OpenSSH envelope, including encrypted keys.
// This does not unlock the key, validate the private component or grant its use.
pub(crate) fn ssh_companion(key: &[u8], public: &[u8]) -> bool {
    fn word(input: &mut &[u8]) -> Option<usize> {
        let (bytes, rest) = input.split_first_chunk::<4>()?;
        *input = rest;
        Some(u32::from_be_bytes(*bytes) as usize)
    }
    fn field<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
        let size = word(input)?;
        input.split_off(..size)
    }
    fn check(key: &[u8], public: &[u8]) -> Option<bool> {
        let line = std::str::from_utf8(public)
            .ok()?
            .trim_end_matches(['\r', '\n']);
        if line.contains(['\0', '\r', '\n', '\u{0085}', '\u{2028}', '\u{2029}']) {
            return None;
        }
        let mut tokens = line.split_ascii_whitespace();
        let algorithm = tokens.next()?;
        if !["ssh-", "ecdsa-", "sk-"]
            .iter()
            .any(|p| algorithm.starts_with(p))
        {
            return None;
        }
        let blob = STANDARD.decode(tokens.next()?).ok()?;
        let mut contents = blob.as_slice();
        let mut lines = std::str::from_utf8(key).ok()?.lines();
        if lines.next()? != "-----BEGIN OPENSSH PRIVATE KEY-----"
            || lines.next_back()? != "-----END OPENSSH PRIVATE KEY-----"
        {
            return None;
        }
        let mut encoded = Zeroizing::new(String::with_capacity(key.len()));
        encoded.extend(lines);
        let envelope = Zeroizing::new(STANDARD.decode(encoded.as_bytes()).ok()?);
        let mut rest = envelope.strip_prefix(b"openssh-key-v1\0")?;
        for _ in 0..3 {
            field(&mut rest)?;
        }
        Some(
            word(&mut rest)? == 1
                && field(&mut rest)? == blob
                && field(&mut contents)? == algorithm.as_bytes()
                && !contents.is_empty()
                && !field(&mut rest)?.is_empty()
                && rest.is_empty(),
        )
    }
    check(key, public) == Some(true)
}
