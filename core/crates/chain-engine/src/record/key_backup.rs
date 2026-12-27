//! Owner-selected backups. Format recognition supplies display metadata only.
use super::{text, validate, Code, Interchange, Map, Result, StoragePolicy, Value};
use crate::policy::{Category, FieldType};
use std::path::Path;

// Recognize a complete, definite-length OpenPGP primary packet header. This
// does not validate key material, passphrase protection, signatures or trust.
fn pgp_private(bytes: &[u8]) -> Option<bool> {
    let (&tag, rest) = bytes.split_first()?;
    let (private, length, body) = match tag {
        0xc5 | 0xc6 => {
            let (&first, rest) = rest.split_first()?;
            let (len, body) = match first {
                0..=191 => (usize::from(first), rest),
                192..=223 => {
                    let (&second, body) = rest.split_first()?;
                    (192 + (usize::from(first - 192) << 8) + usize::from(second), body)
                }
                255 => (u32::from_be_bytes(rest.get(..4)?.try_into().ok()?) as usize, &rest[4..]),
                _ => return None,
            };
            (tag == 0xc5, len, body)
        }
        0x94..=0x96 | 0x98..=0x9a => {
            let size = 1 << (tag & 3);
            let length = rest.get(..size)?.iter().fold(0usize, |n, &b| (n << 8) | usize::from(b));
            (tag < 0x98, length, &rest[size..])
        }
        _ => return None,
    };
    let packet = body.get(..length)?;
    (packet.len() >= 6 && matches!(packet[0], 4..=6) && packet[5] != 0).then_some(private)
}

fn provider(bytes: &[u8]) -> Option<(&'static str, &'static str)> {
    if pgp_private(bytes).is_some() {
        return Some(("openPGP", "OpenPGP"));
    }
    let mut lines = std::str::from_utf8(bytes).ok()?.trim_end().lines();
    let (end, private) = match lines.next()? {
        "-----BEGIN PGP PRIVATE KEY BLOCK-----" => ("-----END PGP PRIVATE KEY BLOCK-----", Some(true)),
        "-----BEGIN PGP PUBLIC KEY BLOCK-----" => ("-----END PGP PUBLIC KEY BLOCK-----", Some(false)),
        "-----BEGIN OPENSSH PRIVATE KEY-----" => ("-----END OPENSSH PRIVATE KEY-----", None),
        _ => return None,
    };
    if lines.next_back()? != end {
        return None;
    }
    let mut body = lines.peekable();
    if private.is_some() {
        while body.peek()?.contains(':') {
            body.next();
        }
        if !body.next()?.is_empty() {
            return None;
        }
    }
    let mut encoded = String::new();
    while let Some(line) = body.next() {
        if private.is_some() && line.starts_with('=') && body.peek().is_none() {
            if validate::base64(&line[1..])?.len() != 3 {
                return None;
            }
            break;
        }
        encoded.push_str(line);
    }
    let decoded = validate::base64(&encoded)?;
    match private {
        Some(secret) if pgp_private(&decoded) == Some(secret) => Some(("openPGP", "OpenPGP")),
        None if decoded.starts_with(b"openssh-key-v1\0") && decoded.len() > 31 => Some(("ssh", "SSH")),
        _ => None,
    }
}

pub fn record(label: &str, path: &str, attachment: &str) -> Result<Interchange> {
    let (name, bytes) = validate::attachment(attachment)?;
    let source = source(label, path, &name, &bytes)?;
    let app = Value::Object(Map(vec![
        ("kind".into(), Value::String("file".into())),
        ("fileType".into(), Value::String("public.data".into())),
        ("keySourceV1".into(), source),
    ]));
    Interchange::new(
        label,
        Category::SecureNote,
        Map(vec![
            ("value".into(), name),
            ("attachment".into(), attachment.into()),
        ]),
        vec![],
        Map(vec![("attachment".into(), FieldType::Attachment)]),
        Map(vec![("chain".into(), app)]),
        StoragePolicy::ICloud,
    )
}

/// KeePass can inspect an owner-selected binary without embedding it in JSON.
pub fn source(label: &str, path: &str, name: &str, bytes: &[u8]) -> Result<Value> {
    let lower = name.to_ascii_lowercase();
    if !Path::new(path).is_absolute()
        || Path::new(path).file_name().and_then(|s| s.to_str()) != Some(name)
        || path.len() > 4096
        || text::has_control(path)
        || text::has_control(label)
        || text::blank(label)
        || label.len() > 256
        || lower == "chain-profile-1.part"
        || lower == ".env"
        || lower.starts_with(".env.")
    {
        return Err(Code::InvalidInput);
    }
    let (kind, title) = provider(bytes).ok_or(Code::InvalidInput)?;
    Ok(Value::Object(Map(vec![
        ("kind".into(), Value::String(kind.into())),
        ("provider".into(), Value::String(title.into())),
        ("path".into(), Value::String(path.into())),
    ])))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine};

    #[test]
    fn format_hints_require_matching_headers_and_a_bounded_packet() {
        let pgp = b"\x99\0\x06\x04\0\0\0\0\x01";
        let armor = format!(
            "-----BEGIN PGP PUBLIC KEY BLOCK-----\nVersion: Synthetic\n\n{}\n-----END PGP PUBLIC KEY BLOCK-----\n",
            STANDARD.encode(pgp)
        );
        assert_eq!(provider(armor.as_bytes()), Some(("openPGP", "OpenPGP")));
        assert!(provider(armor.replace("PUBLIC", "PRIVATE").as_bytes()).is_none());
        assert!(provider(&pgp[..pgp.len() - 1]).is_none());
        assert!(provider(b"\xc5\xff\xff\xff\xff\xff\x04\0").is_none());
        assert!(provider(b"\xc2\x06\x04\0\0\0\0\x01").is_none());
        let ssh = format!(
            "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----",
            STANDARD.encode(b"openssh-key-v1\0synthetic format fixture")
        );
        assert_eq!(provider(ssh.as_bytes()), Some(("ssh", "SSH")));
        assert!(provider(ssh.repeat(2).as_bytes()).is_none());
    }
}
