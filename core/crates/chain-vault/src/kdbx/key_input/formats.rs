//! Match ChainKit's KeySource kinds for backups only. Never evaluate a
//! configuration, follow references, unlock an encrypted key or install it.
use super::KeyFormat;
use base64::{engine::general_purpose::STANDARD, Engine};
use openssl_sys as ssl;
use std::{collections::HashSet, path::Path, ptr, str};
use zeroize::Zeroizing;

pub(super) fn recognize(
    format: KeyFormat,
    path: &Path,
    bytes: &[u8],
) -> Option<(&'static str, &'static str)> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let text = || str::from_utf8(bytes).ok().filter(|s| !s.contains('\0'));
    match format {
        KeyFormat::Aws if aws(text()?) => Some(("aws", "AWS")),
        KeyFormat::GoogleCloud if google(bytes) => Some(("googleCloud", "Google Cloud")),
        KeyFormat::Kubernetes => {
            let config = text()?;
            let has = |key: &str| {
                config
                    .lines()
                    .any(|line| line.trim_start().starts_with(key))
            };
            (has("clusters:") && has("users:")).then_some(("kubernetes", "Kubernetes"))
        }
        KeyFormat::GnuPgAgent if ext == "key" => {
            let prefix = &bytes[..bytes.len().min(1024)];
            [
                "(protected-private-key",
                "(private-key",
                "(shadowed-private-key",
            ]
            .iter()
            .any(|s| prefix.windows(s.len()).any(|w| w == s.as_bytes()))
            .then_some(("openPGP", "OpenPGP"))
        }
        KeyFormat::SshPem => {
            pem(text()?, false)?;
            Some(("ssh", "SSH"))
        }
        KeyFormat::AppStoreConnect if ext == "p8" && bytes.len() <= 16_384 => {
            p256(&pem(text()?, true)?).then_some(("apple", "App Store Connect"))
        }
        KeyFormat::ProvisioningProfile
            if matches!(ext.as_str(), "mobileprovision" | "provisionprofile") =>
        {
            let has = |s: &str| bytes.windows(s.len()).any(|w| w == s.as_bytes());
            (bytes.first() == Some(&0x30)
                && has("<key>UUID</key>")
                && has("<key>Entitlements</key>"))
            .then_some(("apple", "App Store Connect"))
        }
        _ => None,
    }
}

fn google(bytes: &[u8]) -> bool {
    // Ignore every field except the type, including any credential source.
    #[derive(serde::Deserialize)]
    struct Header<'a> {
        r#type: &'a str,
    }
    matches!(
        serde_json::from_slice::<Header>(bytes),
        Ok(Header {
            r#type: "authorized_user"
                | "service_account"
                | "external_account"
                | "impersonated_service_account"
        })
    ) && bytes.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{')
}

// Match DeveloperKey.awsProfiles. Track presence only. The original bytes,
// including comments, order and line endings, are the only backup payload.
fn aws(text: &str) -> bool {
    let mut profiles = HashSet::new();
    let mut seen = 0;
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            if (!profiles.is_empty() && seen & 3 != 3)
                || !(1..=128).contains(&name.len())
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
                || !profiles.insert(name)
            {
                return false;
            }
            seen = 0;
            continue;
        }
        let Some((field, value)) = line.split_once('=') else {
            return false;
        };
        let value = value.trim();
        if profiles.is_empty() || value.is_empty() || !value.bytes().all(|b| b.is_ascii_graphic()) {
            return false;
        }
        let field = field.trim();
        let bit = if field.eq_ignore_ascii_case("aws_access_key_id") {
            1
        } else if field.eq_ignore_ascii_case("aws_secret_access_key") {
            2
        } else if field.eq_ignore_ascii_case("aws_session_token") {
            4
        } else {
            return false;
        };
        if seen & bit != 0 {
            return false;
        }
        seen |= bit;
    }
    seen & 3 == 3
}

fn pem(text: &str, apple: bool) -> Option<Zeroizing<Vec<u8>>> {
    let mut lines = text.trim_end().lines();
    let kind = lines
        .next()?
        .strip_prefix("-----BEGIN ")?
        .strip_suffix("-----")?;
    if !(kind == "PRIVATE KEY"
        || !apple
            && matches!(
                kind,
                "RSA PRIVATE KEY" | "EC PRIVATE KEY" | "ENCRYPTED PRIVATE KEY"
            ))
        || lines.next_back()? != format!("-----END {kind}-----")
    {
        return None;
    }
    let mut body = lines.peekable();
    if matches!(kind, "RSA PRIVATE KEY" | "EC PRIVATE KEY")
        && body.peek() == Some(&"Proc-Type: 4,ENCRYPTED")
    {
        body.next();
        if !body.next()?.starts_with("DEK-Info: ") || !body.next()?.is_empty() {
            return None;
        }
    }
    let mut encoded = Zeroizing::new(String::new());
    for line in body {
        encoded.push_str(line);
    }
    if encoded.is_empty() {
        return None;
    }
    let mut decoded = Zeroizing::new(Vec::new());
    STANDARD.decode_vec(encoded.as_bytes(), &mut decoded).ok()?;
    Some(decoded)
}

// Use the existing OpenSSL build for unencrypted PKCS#8. This decoder cannot
// prompt for a password. Require exactly one complete P-256 private key.
fn p256(der: &[u8]) -> bool {
    ssl::init();
    let mut cursor = der.as_ptr();
    // SAFETY: DER comes from at most 16 KiB of PEM. OpenSSL advances the
    // input cursor on success. Free each owned reference before returning.
    unsafe {
        let info = ssl::d2i_PKCS8_PRIV_KEY_INFO(ptr::null_mut(), &mut cursor, der.len() as _);
        let mut valid = false;
        if !info.is_null() {
            let key = ssl::EVP_PKCS82PKEY(info);
            ssl::PKCS8_PRIV_KEY_INFO_free(info);
            if !key.is_null() {
                let ec = ssl::EVP_PKEY_get1_EC_KEY(key);
                ssl::EVP_PKEY_free(key);
                if !ec.is_null() {
                    let group = ssl::EC_KEY_get0_group(ec);
                    valid = cursor == der.as_ptr_range().end
                        && !group.is_null()
                        && ssl::EC_GROUP_get_curve_name(group) == ssl::NID_X9_62_prime256v1
                        && !ssl::EC_KEY_get0_private_key(ec).is_null()
                        && ssl::EC_KEY_check_key(ec) == 1;
                    ssl::EC_KEY_free(ec);
                }
            }
        }
        ssl::ERR_clear_error();
        valid
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configuration_checks_never_follow_references() {
        let profile = "[A-2]\r\nAWS_ACCESS_KEY_ID = example\r\naws_secret_access_key = a=b\r\n";
        assert!(aws(&format!(
            "; header\n{profile}# end\naws_session_token=abc\n{}",
            profile.replace("A-2", "B")
        )));
        for extra in [
            "[A-2]\n",
            "[B]\n",
            "aws_access_key_id=again",
            "credential_process=example",
            "source_profile=other",
            "aws_session_token=has spaces",
            "aws_session_token=",
        ] {
            assert!(!aws(&format!("{profile}{extra}")));
        }
        assert!(!aws(&profile.replace("A-2", "a b")));
        assert!(!aws(&profile.replace("[A-2]", "")));
        for kind in [
            "authorized_user",
            "service_account",
            "external_account",
            "impersonated_service_account",
        ] {
            assert!(google(
                format!(r#"{{"type":"{kind}","credential_source":{{"file":"missing"}}}}"#)
                    .as_bytes()
            ));
        }
        assert!(!google(br#"{"type":"unknown","type":"service_account"}"#));
        assert!(!google(br#"["service_account"]"#));
        assert!(!google(br#"{"type":"example"}"#));
        assert!(!google(br#"{"type":"service_account"}{}"#));
    }

    #[test]
    fn pem_and_profile_are_distinct() {
        let pem_text = "-----BEGIN ENCRYPTED PRIVATE KEY-----\r\nYWJj\r\n-----END ENCRYPTED PRIVATE KEY-----\r\n";
        assert!(pem(pem_text, false).is_some());
        assert!(pem(pem_text, true).is_none());
        assert!(pem(&pem_text.repeat(2), false).is_none());
        assert!(pem(&pem_text.replace("YWJj", "!!"), false).is_none());
        let check = |format, name: &str, bytes| recognize(format, Path::new(name), bytes).is_some();
        assert!(!check(
            KeyFormat::AppStoreConnect,
            "fixture.p8",
            b"-----BEGIN PRIVATE KEY-----\nYWJj\n-----END PRIVATE KEY-----"
        ));
        let profile = b"\x30\x00<key>UUID</key><key>Entitlements</key>";
        assert!(check(
            KeyFormat::ProvisioningProfile,
            "fixture.mobileprovision",
            profile
        ));
        assert!(!check(
            KeyFormat::ProvisioningProfile,
            "fixture.p8",
            profile
        ));
        assert!(!check(
            KeyFormat::ProvisioningProfile,
            "fixture.mobileprovision",
            &profile[1..]
        ));
    }
}
