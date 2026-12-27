//! Human display and clipboard values. Agent reads use their own disclosure policy.
use super::{date, field_type_name, json, text, validate, Code, Item, Json, Result};
use crate::policy::{Category, FieldType};

/// Owner display only. A matching filename or header never authorizes key use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoteKind {
    Note,
    File,
    BinaryFile,
    Environment,
    KeyFile,
    SigningLink,
}

fn file_kind(name: &str, bytes: &[u8], has_source: bool) -> NoteKind {
    let name = name.to_ascii_lowercase();
    if name == ".env" || name.starts_with(".env.") {
        return NoteKind::Environment;
    }
    // .key is also a Keynote document; .pem can contain just a certificate.
    let pem_key = (name.ends_with(".key") || name.ends_with(".pem"))
        && matches!(
            bytes.split(|&c| c == b'\r' || c == b'\n').next(),
            Some(
                b"-----BEGIN ENCRYPTED PRIVATE KEY-----"
                    | b"-----BEGIN PRIVATE KEY-----"
                    | b"-----BEGIN OPENSSH PRIVATE KEY-----"
                    | b"-----BEGIN RSA PRIVATE KEY-----"
                    | b"-----BEGIN EC PRIVATE KEY-----"
                    | b"-----BEGIN PUBLIC KEY-----"
            )
        );
    if has_source
        || pem_key
        || [
            ".p8",
            ".mobileprovision",
            ".provisionprofile",
            ".pub",
            ".ppk",
            ".ssh",
            ".asc",
            ".pgp",
            ".gpg",
        ]
        .iter()
        .any(|suffix| name.ends_with(suffix))
        || matches!(
            name.as_str(),
            "id_ed25519" | "id_ed25519_sk" | "id_ecdsa" | "id_ecdsa_sk" | "id_rsa" | "id_dsa"
        )
    {
        NoteKind::KeyFile
    } else if std::str::from_utf8(bytes).is_err() {
        NoteKind::BinaryFile
    } else if name.ends_with(".md") || name.ends_with(".markdown") {
        NoteKind::Note
    } else {
        NoteKind::File
    }
}

/// A KeePass binary locator is scoped to this entry. Never use it as a path.
pub fn native_file(item: &Item) -> Option<&str> {
    let app = item.metadata.get("chain")?.as_object()?;
    let name = app.get("nativeFileV1")?.as_str()?;
    (app.get("kind")?.as_str()? == "file"
        && item.field("value") == Some(name)
        && item.field("attachment").is_none()
        && !app.contains("keyFilesV1"))
        .then_some(name)
}

pub fn note_kind(item: &Item) -> NoteKind {
    if item.summary.category != Category::SecureNote {
        return NoteKind::Note;
    }
    if let Some(name) = native_file(item) {
        let source = item.metadata.get("chain").and_then(|v| v.as_object())
            .is_some_and(|m| m.contains("keySourceV1"));
        return file_kind(name, &[], source);
    }
    if item.field_type("attachment") == FieldType::Attachment {
        if let Some((name, bytes)) = item
            .field("attachment")
            .and_then(|s| validate::attachment(s).ok())
        {
            let has_source = item
                .metadata
                .get("chain")
                .and_then(|v| v.as_object())
                .and_then(|m| m.get("keySourceV1"))
                .is_some();
            return file_kind(&name, &bytes, has_source);
        }
    }
    if item.summary.storage_policy == Some(super::StoragePolicy::LocalOnly)
        && item
            .metadata
            .get("openPGPSignerV1")
            .and_then(|v| v.as_object())
            .is_some()
    {
        return NoteKind::SigningLink;
    }
    NoteKind::Note
}

#[test]
fn distinguish_key_backups_from_documents_and_dotenv() {
    let header = b"-----BEGIN ENCRYPTED PRIVATE KEY-----\r\nsynthetic";
    assert_eq!(
        file_kind("backup.asc", b"fixture", false),
        NoteKind::KeyFile
    );
    assert_eq!(file_kind("signing.KEY", header, false), NoteKind::KeyFile);
    assert_eq!(file_kind("signing.pem", header, false), NoteKind::KeyFile);
    assert_eq!(
        file_kind("slides.key", &[0xff], false),
        NoteKind::BinaryFile
    );
    assert_eq!(file_kind("other.key", b"fixture", false), NoteKind::File);
    assert_eq!(file_kind("other.key.txt", header, false), NoteKind::File);
    assert_eq!(
        file_kind(".env.test.gpg", header, false),
        NoteKind::Environment
    );
    assert_eq!(file_kind(".env.KEY", header, true), NoteKind::Environment);
}

pub struct PresentedField<'a> {
    pub key: &'a str,
    pub kind: FieldType,
    pub value: Option<String>,
    pub concealed: bool,
    pub expires_at: Option<f64>,
}

impl PresentedField<'_> {
    fn encode(&self) -> String {
        let mut fields = vec![
            ("key".into(), json::encode_string(self.key)),
            (
                "type".into(),
                json::encode_string(field_type_name(self.kind)),
            ),
            ("concealed".into(), self.concealed.to_string()),
        ];
        if let Some(value) = &self.value {
            fields.push(("value".into(), json::encode_string(value)));
        }
        if let Some(expiry) = self.expires_at {
            fields.push((
                "expiresAt".into(),
                json::encode_string(&date::encode(expiry)),
            ));
        }
        json::encode_object(fields)
    }
}

fn present<'a>(item: &Item, key: &'a str, reveal: bool, time: f64) -> Result<PresentedField<'a>> {
    let raw = item.field(key).ok_or(Code::NotFound)?;
    let kind = item.field_type(key);
    let concealed = (kind.concealed() && !reveal)
        || (item.summary.category == Category::Passkey && key == "privateKey");
    let mut expires_at = None;
    let value = match kind {
        _ if concealed => None,
        FieldType::Mfa => {
            let otp = if item.summary.category == Category::Totp && key == "value" {
                validate::totp_from_item(item)?
            } else if raw.starts_with("otpauth://") {
                validate::totp_from_uri(raw)?
            } else {
                validate::OtpProfile::new(raw, "SHA1", 6, 30, "", "")?
            };
            let code =
                validate::otp_code(&otp.secret, otp.algorithm, otp.digits, otp.period, time)?;
            let period = otp.period as f64;
            expires_at = Some(((time / period).floor() + 1.0) * period);
            Some(code)
        }
        FieldType::Attachment => {
            let (name, bytes) = validate::attachment(raw)?;
            Some(format!("{name} · {} bytes", bytes.len()))
        }
        _ => Some(raw.to_owned()),
    };
    Ok(PresentedField {
        key,
        kind,
        value,
        concealed,
        expires_at,
    })
}

pub fn copyable<'a>(item: &Item, key: &'a str, time: f64) -> Result<PresentedField<'a>> {
    if item.summary.category == Category::Passkey {
        return Err(Code::Unsupported);
    }
    if key.is_empty() || key.len() > 64 {
        return Err(Code::InvalidInput);
    }
    if item.field(key).is_none() {
        return Err(Code::NotFound);
    }
    if item.field_type(key) == FieldType::Attachment {
        return Err(Code::Unsupported);
    }
    present(item, key, true, time)
}

#[test]
fn signing_material_stays_concealed_even_in_revealed_reports() {
    use super::{Interchange, Map, StoragePolicy};
    use base64::{engine::general_purpose::STANDARD, Engine};
    let item = Interchange::new(
        "example.test",
        Category::Passkey,
        Map(vec![
            ("privateKey".into(), STANDARD.encode([7; 32])),
            ("credentialID".into(), STANDARD.encode(b"synthetic")),
            ("userHandle".into(), STANDARD.encode(b"fixture")),
            ("username".into(), "fixture".into()),
            ("relyingParty".into(), "example.test".into()),
        ]),
        vec![],
        Map::default(),
        Map::default(),
        StoragePolicy::ICloud,
    )
    .unwrap()
    .item(
        "88d36811-4466-476e-88c1-0a18a54b3c7f",
        "4de02c18-7a20-4696-a1cc-9ad355d822cf",
        1.,
    )
    .unwrap();
    assert!(copyable(&item, "privateKey", 1.).is_err());
    let field = present(&item, "privateKey", true, 1.).unwrap();
    assert!(field.concealed && field.value.is_none());
}

/// A portable suggested share name, never a destination path. Preserve the
/// stored name where safe. Some valid Keychain names are reserved on Windows.
pub fn share_filename(name: &str) -> Result<String> {
    if name.is_empty()
        || name.len() > 128
        || text::has_control(name)
        || name.contains(['/', '\\'])
        || matches!(name, "." | "..")
    {
        return Err(Code::InvalidInput);
    }
    let leaf: String = name
        .chars()
        .map(|c| if "<>:\"|?*".contains(c) { '_' } else { c })
        .collect();
    let leaf = leaf.trim_end_matches(['.', ' ']);
    if leaf.is_empty() {
        return Ok("Attachment".to_owned());
    }
    let stem = leaf
        .split('.')
        .next()
        .unwrap_or(leaf)
        .trim_end()
        .to_uppercase();
    let device = matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || ["COM", "LPT"].iter().any(|p| {
        stem.strip_prefix(p).is_some_and(|n| {
            matches!(
                n,
                "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        })
    });
    Ok(if device {
        format!("_{leaf}")
    } else {
        leaf.to_owned()
    })
}

pub(super) fn request(args: &Json) -> Result<String> {
    args.only_keys(&["item", "reveal", "time", "field"])?;
    let item = Item::from_json(args.get("item").ok_or(Code::InvalidInput)?)?;
    let time = args.get("time").ok_or(Code::InvalidInput)?.double()?;
    match (args.get("field"), args.get("reveal")) {
        (Some(key), None) => Ok(copyable(&item, key.str()?, time)?.encode()),
        (None, Some(Json::Bool(reveal))) => {
            let mut keys: Vec<_> = item.fields.keys().collect();
            keys.sort_by_cached_key(|key| text::canonical(key));
            let fields = keys
                .into_iter()
                .map(|key| present(&item, key, *reveal, time).map(|f| f.encode()))
                .collect::<Result<Vec<_>>>()?;
            Ok(json::encode_object(vec![
                ("item".into(), item.summary.encode()),
                ("fields".into(), json::encode_array(fields)),
                (
                    "tags".into(),
                    json::encode_array(item.tags.iter().map(|tag| json::encode_string(tag))),
                ),
            ]))
        }
        _ => Err(Code::InvalidInput),
    }
}
