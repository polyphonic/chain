//! Category rules from the Swift record model. Each function mirrors the Swift
//! implementation it names; the shared parity fixtures pin the behavior.
use super::json::{self, Json};
use super::{text, url, Code, Item, Map, Result, StoragePolicy, Value};
use crate::policy::{Category, FieldType};

/// Swift `Int(String)`: optional sign, ASCII digits, no whitespace.
pub fn swift_int(value: &str) -> Option<i64> {
    let digits = value.strip_prefix(['+', '-']).unwrap_or(value);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}
fn ascii_digits(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit())
}
fn hex(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_hexdigit())
}
/// Character-wise `contains` for the single-scalar Characters Swift checks.
fn contains_any(value: &str, characters: &[&str]) -> bool {
    text::characters(value).any(|c| characters.contains(&c))
}

/// Foundation `Data(base64Encoded:)` with default options.
pub fn base64(value: &str) -> Option<Vec<u8>> {
    let bytes = value.as_bytes();
    if bytes.len() % 4 != 0 {
        return None;
    }
    let symbol = |b: u8| -> Option<u32> {
        Some(match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32)
    };
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for (index, chunk) in bytes.chunks(4).enumerate() {
        let last = index + 1 == bytes.len() / 4;
        let padding = chunk.iter().rev().take_while(|&&b| b == b'=').count();
        if padding > 2 || (padding > 0 && !last) {
            return None;
        }
        let mut acc = 0u32;
        for &b in &chunk[..4 - padding] {
            acc = (acc << 6) | symbol(b)?;
        }
        acc <<= 6 * padding as u32;
        let decoded = [(acc >> 16) as u8, (acc >> 8) as u8, acc as u8];
        out.extend_from_slice(&decoded[..3 - padding]);
    }
    Some(out)
}

/// `TOTP.decodeKey`.
pub fn base32(value: &str) -> Result<Vec<u8>> {
    let source: String = value.to_uppercase().replace(' ', "");
    if source.is_empty() || source.len() > 1024 {
        return Err(Code::InvalidInput);
    }
    let (mut acc, mut bits, mut padding, mut characters) = (0u32, 0u32, 0usize, 0usize);
    let mut key = Vec::new();
    for b in source.bytes() {
        if b == b'=' {
            padding += 1;
            continue;
        }
        let value = match b {
            b'A'..=b'Z' if padding == 0 => b - b'A',
            b'2'..=b'7' if padding == 0 => b - b'2' + 26,
            _ => return Err(Code::InvalidInput),
        };
        characters += 1;
        acc = (acc << 5) | u32::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            key.push((acc >> bits) as u8);
        }
    }
    if key.len() < 10
        || ![0, 2, 4, 5, 7].contains(&(characters % 8))
        || !(padding == 0 || padding == (8 - characters % 8) % 8)
        || !(bits == 0 || acc & ((1 << bits) - 1) == 0)
    {
        return Err(Code::InvalidInput);
    }
    Ok(key)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OtpProfile {
    pub secret: String,
    pub algorithm: &'static str,
    pub digits: i64,
    pub period: i64,
    pub issuer: String,
    pub account: String,
}
impl OtpProfile {
    /// `TOTPCredential.init(secret:algorithm:digits:period:issuer:account:)`.
    pub fn new(
        secret: &str,
        algorithm: &str,
        digits: i64,
        period: i64,
        issuer: &str,
        account: &str,
    ) -> Result<Self> {
        let algorithm = match algorithm {
            "SHA1" => "SHA1",
            "SHA256" => "SHA256",
            "SHA512" => "SHA512",
            _ => return Err(Code::InvalidInput),
        };
        if ![6, 8].contains(&digits) || !(1..=300).contains(&period) {
            return Err(Code::InvalidInput);
        }
        base32(secret)?;
        if issuer.len() > 256
            || account.len() > 256
            || text::has_control(issuer)
            || text::has_control(account)
        {
            return Err(Code::InvalidInput);
        }
        Ok(OtpProfile {
            secret: secret.into(),
            algorithm,
            digits,
            period,
            issuer: issuer.into(),
            account: account.into(),
        })
    }
    /// `TOTPCredential.uri`; owner-only interchange.
    pub fn uri(&self) -> String {
        let colon = if text::contains_character(&self.account, ":") {
            ":"
        } else {
            ""
        };
        let mut uri = format!(
            "otpauth://totp{}?secret={}&algorithm={}&digits={}&period={}",
            url::encode_path(&format!("/{colon}{}", self.account)),
            url::encode_query_item(&self.secret),
            self.algorithm,
            self.digits,
            self.period
        );
        if !self.issuer.is_empty() {
            uri.push_str(&format!("&issuer={}", url::encode_query_item(&self.issuer)));
        }
        uri
    }
    pub fn algorithm_id(&self) -> u32 {
        match self.algorithm {
            "SHA256" => 2,
            "SHA512" => 3,
            _ => 1,
        }
    }
}

pub fn otp_code(
    secret: &str,
    algorithm: &str,
    digits: i64,
    period: i64,
    seconds: f64,
) -> Result<String> {
    let key = base32(secret)?;
    let algorithm = match algorithm {
        "SHA1" => 1,
        "SHA256" => 2,
        "SHA512" => 3,
        _ => return Err(Code::InvalidInput),
    };
    let value = crate::totp(
        &key,
        seconds,
        period.try_into().map_err(|_| Code::InvalidInput)?,
        digits.try_into().map_err(|_| Code::InvalidInput)?,
        algorithm,
    )
    .map_err(|_| Code::InvalidInput)?;
    Ok(format!("{value:0width$}", width = digits as usize))
}

/// `TOTPCredential(uri:)`.
pub fn totp_from_uri(uri: &str) -> Result<OtpProfile> {
    if uri.len() > 8192 || !url::valid_utf8_escapes(uri) {
        return Err(Code::InvalidInput);
    }
    let parts = url::parse(uri).ok_or(Code::InvalidInput)?;
    if parts.scheme.as_deref() != Some("otpauth")
        || parts.host.as_deref() != Some("totp")
        || parts.user.is_some()
        || parts.password.is_some()
        || parts.port.is_some()
        || parts.fragment.is_some()
    {
        return Err(Code::InvalidInput);
    }
    let items = parts.query_items.ok_or(Code::InvalidInput)?;
    let mut values: Map<String> = Map::default();
    for (name, value) in items {
        let allowed = ["secret", "algorithm", "digits", "period", "issuer"]
            .iter()
            .any(|n| text::same(n, &name));
        let value = value.filter(|v| !v.is_empty());
        match value {
            Some(value) if allowed && !values.contains(&name) => values.insert(&name, value),
            _ => return Err(Code::InvalidInput),
        }
    }
    let mut chars = text::characters(&parts.path);
    chars.next();
    let label: String = chars.collect();
    let components: Vec<String> = match text::characters(&label).position(|c| c == ":") {
        Some(index) => {
            let mut chars: Vec<&str> = text::characters(&label).collect();
            let rest = chars.split_off(index + 1);
            chars.pop();
            vec![chars.concat(), rest.concat()]
        }
        None => vec![label.clone()],
    };
    let label_issuer = if components.len() == 2 {
        components[0].as_str()
    } else {
        ""
    };
    let issuer = values.get("issuer").map_or(label_issuer, String::as_str);
    let secret = values.get("secret");
    let digits = swift_int(values.get("digits").map_or("6", String::as_str));
    let period = swift_int(values.get("period").map_or("30", String::as_str));
    let algorithm = values.get("algorithm").map_or("SHA1", String::as_str);
    match (secret, digits, period) {
        (Some(secret), Some(digits), Some(period))
            if label_issuer.is_empty() || text::same(label_issuer, issuer) =>
        {
            if !["SHA1", "SHA256", "SHA512"].contains(&algorithm) {
                return Err(Code::InvalidInput);
            }
            OtpProfile::new(
                secret,
                algorithm,
                digits,
                period,
                issuer,
                components.last().map_or("", String::as_str),
            )
        }
        _ => Err(Code::InvalidInput),
    }
}
/// `TOTPCredential(item:)`.
pub fn totp_from_item(item: &Item) -> Result<OtpProfile> {
    if item.summary.category != Category::Totp {
        return Err(Code::InvalidInput);
    }
    let secret = item.field("value").ok_or(Code::InvalidInput)?;
    let algorithm = item.field("algorithm").unwrap_or("SHA1");
    if !["SHA1", "SHA256", "SHA512"].contains(&algorithm) {
        return Err(Code::InvalidInput);
    }
    let digits = swift_int(item.field("digits").unwrap_or("6")).ok_or(Code::InvalidInput)?;
    let period = swift_int(item.field("period").unwrap_or("30")).ok_or(Code::InvalidInput)?;
    OtpProfile::new(
        secret,
        algorithm,
        digits,
        period,
        item.field("issuer").unwrap_or(""),
        item.field("account").unwrap_or(""),
    )
}

/// `LoginCredential.validateWebsite`.
pub fn validate_website(website: &str) -> Result<()> {
    let parts = (website.len() <= 2048)
        .then(|| url::parse(website))
        .flatten()
        .ok_or(Code::InvalidInput)?;
    let scheme_ok = parts
        .scheme
        .as_deref()
        .is_some_and(|s| ["http", "https"].contains(&s.to_lowercase().as_str()));
    if !scheme_ok
        || parts.host.as_deref().is_none_or(|h| h.is_empty())
        || parts.user.is_some()
        || parts.password.is_some()
        || website
            .chars()
            .any(|c| text::is_space(c) || text::is_control(c))
    {
        return Err(Code::InvalidInput);
    }
    Ok(())
}

fn login(item: &Item) -> Result<()> {
    let password = item.field("password").ok_or(Code::InvalidInput)?;
    let username = item.field("username").unwrap_or("");
    login_fields(username, password, item.field("url"))
}

pub fn login_fields(username: &str, password: &str, website: Option<&str>) -> Result<()> {
    if username.len() > 256
        || text::has_control(username)
        || password.is_empty()
        || password.len() > 4096
        || contains_any(password, &["\0", "\r", "\n"])
    {
        return Err(Code::InvalidInput);
    }
    website.map_or(Ok(()), validate_website)
}

fn card(item: &Item) -> Result<()> {
    if !matches!(item.field("cardType"), None | Some("credit" | "debit" | "check")) {
        return Err(Code::InvalidInput);
    }
    let number = item.field("number").unwrap_or("");
    let (month, year) = item.field("expiry").and_then(|s| s.split_once('/')).ok_or(Code::InvalidInput)?;
    let month_ok = month.len() == 2 && ascii_digits(month) && swift_int(month).is_some_and(|m| (1..=12).contains(&m));
    let year_ok = ascii_digits(year)
        && year.len() == 4
        && swift_int(year).is_some_and(|y| (2000..=9999).contains(&y));
    if !(12..=19).contains(&number.len()) || !ascii_digits(number) || !month_ok || !year_ok {
        return Err(Code::InvalidInput);
    }
    match item.field("securityCode") {
        Some(code) if !([3, 4].contains(&code.len()) && ascii_digits(code)) => {
            Err(Code::InvalidInput)
        }
        _ => Ok(()),
    }
}

pub const WALLET_PROTECTED: [&str; 3] = ["recoveryPhrase", "mnemonicPassphrase", "privateKey"];
const WALLET_FIELDS: [&str; 12] = [
    "recoveryPhrase",
    "phraseFormat",
    "mnemonicPassphrase",
    "privateKey",
    "value",
    "keyFormat",
    "network",
    "address",
    "ens",
    "sns",
    "wallet",
    "notes",
];

fn wallet(item: &Item) -> Result<()> {
    if item.field("value").is_some() && item.field("recoveryPhrase").is_some() {
        return Err(Code::InvalidInput);
    }
    let phrase = item.field("recoveryPhrase").or(item.field("value"));
    let key = item.field("privateKey");
    if phrase.is_none_or(|p| p.is_empty()) && key.is_none_or(|k| k.is_empty()) {
        return Err(Code::InvalidInput);
    }
    if let Some(format) = item.field("phraseFormat") {
        let phrase = phrase.filter(|p| !p.is_empty()).ok_or(Code::InvalidInput)?;
        let assessment = super::mnemonic::assess(phrase, format)?;
        if format != "opaque" && assessment.status != "valid" {
            return Err(Code::InvalidInput);
        }
    }
    for field in WALLET_PROTECTED {
        if item.fields.contains(field) && item.field_types.get(field) != Some(&FieldType::Password)
        {
            return Err(Code::InvalidInput);
        }
    }
    if item.fields.contains("mnemonicPassphrase") && phrase.is_none_or(|p| p.is_empty()) {
        return Err(Code::InvalidInput);
    }
    if let Some(key) = key {
        if key.is_empty() {
            return Err(Code::InvalidInput);
        }
        match item.field("keyFormat").unwrap_or("opaque") {
            "opaque" => {}
            "hex" => {
                let digits = key.strip_prefix("0x").unwrap_or(key);
                if digits.len() % 2 != 0 || !hex(digits) {
                    return Err(Code::InvalidInput);
                }
            }
            "base58" => {
                const ALPHABET: &[u8] =
                    b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
                if !key.bytes().all(|b| ALPHABET.contains(&b)) {
                    return Err(Code::InvalidInput);
                }
            }
            "json-bytes" => {
                let rows = json::parse(key.as_bytes())?;
                let count = rows
                    .array()?
                    .iter()
                    .map(|b| {
                        b.int()
                            .ok()
                            .filter(|v| (0..=255).contains(v))
                            .ok_or(Code::InvalidInput)
                    })
                    .collect::<Result<Vec<_>>>()?
                    .len();
                if count != 32 && count != 64 {
                    return Err(Code::InvalidInput);
                }
            }
            _ => return Err(Code::InvalidInput),
        }
    } else if item.fields.contains("keyFormat") {
        return Err(Code::InvalidInput);
    }
    for field in ["network", "address", "ens", "sns", "wallet"] {
        if let Some(value) = item.field(field) {
            if value.is_empty() || value.len() > 512 || text::has_control(value) {
                return Err(Code::InvalidInput);
            }
        }
    }
    Ok(())
}

/// NIST P-256 group order. A raw private scalar is valid when 0 < k < n.
const P256_ORDER: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
];
/// Swift `Double(String)`: decimal/exponent forms, `inf`/`nan` spellings.
fn swift_double(value: &str) -> Option<f64> {
    if value.is_empty() || value.bytes().any(|b| b.is_ascii_whitespace()) {
        return None;
    }
    value.parse().ok()
}
pub(super) fn valid_relying_party(rp: &str) -> bool {
    !rp.is_empty()
        && rp.len() <= 253
        && !text::characters(rp).any(|c| text::character_is_whitespace(c) || c == "/" || c == ":")
}

fn passkey(item: &Item) -> Result<()> {
    let decoded = |key| item.field(key).and_then(base64);
    let credential = decoded("credentialID").filter(|v| (1..=1023).contains(&v.len()));
    let handle = decoded("userHandle").filter(|v| (1..=64).contains(&v.len()));
    let key = decoded("privateKey").filter(|v| v.len() == 32);
    let rp = item.field("relyingParty").unwrap_or("");
    let rp_ok = valid_relying_party(rp);
    let username_ok = item.field("username").is_some_and(|u| u.len() <= 256);
    if credential.is_none()
        || handle.is_none()
        || !rp_ok
        || !username_ok
        || item.field_types.get("privateKey") != Some(&FieldType::Password)
        || item.storage_policy() != StoragePolicy::ICloud
    {
        return Err(Code::InvalidInput);
    }
    let key = key.ok_or(Code::InvalidInput)?;
    if key.iter().all(|&b| b == 0) || key.as_slice() >= P256_ORDER.as_slice() {
        return Err(Code::InvalidInput);
    }
    for name in [
        "passkey.createdAtReferenceSeconds",
        "passkey.lastUsedAtReferenceSeconds",
    ] {
        if let Some(value) = item.metadata.get(name) {
            if !value
                .as_str()
                .and_then(swift_double)
                .is_some_and(f64::is_finite)
            {
                return Err(Code::InvalidInput);
            }
        }
    }
    Ok(())
}

/// Owner-only ZXing payload for a validated Wi-Fi record.
pub fn wifi_payload(item: &Item) -> Result<String> {
    if item.summary.category != Category::Wifi {
        return Err(Code::InvalidInput);
    }
    wifi(item)?;
    let escape = |text: &str, quoted: bool| {
        let mut out = String::new();
        if quoted {
            out.push('"');
        }
        for c in text::characters(text) {
            if matches!(c, "\\" | ";" | "," | ":" | "\"") {
                out.push('\\');
            }
            out.push_str(c);
        }
        if quoted {
            out.push('"');
        }
        out
    };
    let ssid = item.field("ssid").ok_or(Code::InvalidInput)?;
    let auth = item.field("authentication").ok_or(Code::InvalidInput)?;
    let mut value = format!("WIFI:T:{auth};S:{};", escape(ssid, hex(ssid)));
    if auth != "nopass" {
        let password = item.field("password").ok_or(Code::InvalidInput)?;
        let quoted = auth == "WEP" && [5, 13].contains(&password.len()) && hex(password);
        value.push_str(&format!("P:{};", escape(password, quoted)));
    }
    Ok(format!(
        "{value}H:{};;",
        item.field("hidden") == Some("true")
    ))
}

fn wifi(item: &Item) -> Result<()> {
    let ssid = item.field("ssid").unwrap_or("");
    let authentication = item.field("authentication");
    if ssid.is_empty()
        || ssid.len() > 32
        || text::has_control(ssid)
        || !matches!(authentication, Some("WPA" | "WEP" | "nopass"))
        || !matches!(item.field("hidden"), None | Some("true" | "false"))
    {
        return Err(Code::InvalidInput);
    }
    let password = item.field("password").unwrap_or("");
    let length = password.len();
    let ok = !text::has_control(password)
        && match authentication {
            Some("nopass") => password.is_empty(),
            Some("WPA") => (8..=63).contains(&length) || (length == 64 && hex(password)),
            _ => [5, 13].contains(&length) || ([10, 26].contains(&length) && hex(password)),
        };
    if ok {
        Ok(())
    } else {
        Err(Code::InvalidInput)
    }
}

pub(super) fn recovery_code(item: &Item) -> Result<()> {
    if let Some(name) = item.field("sourceFile") {
        if name.len() > 255 || text::blank(name) || text::has_control(name) || name.contains(['/', '\\']) {
            return Err(Code::InvalidInput);
        }
    }
    let value = item.field("value").ok_or(Code::InvalidInput)?;
    if text::blank(value)
        || value.len() > 1024
        || text::has_control(value)
        || !matches!(item.field("state"), None | Some("available" | "used"))
    {
        return Err(Code::InvalidInput);
    }
    for key in ["service", "account"] {
        if let Some(text) = item.field(key) {
            if text.len() > 256 || super::text::has_control(text) {
                return Err(Code::InvalidInput);
            }
        }
    }
    Ok(())
}

pub const INLINE_BYTES: usize = 16 * 1024;
// Base64, a JSON wrapper and the escaped filename. Ordinary fields keep
// their original bound; the decoded byte count is checked independently.
pub const ATTACHMENT_FIELD_BYTES: usize = 23 * 1024;

/// `CredentialAttachment(value:)`.
pub fn attachment(value: &str) -> Result<(String, Vec<u8>)> {
    if value.len() > ATTACHMENT_FIELD_BYTES {
        return Err(Code::InvalidInput);
    }
    let json = json::parse(value.as_bytes())?;
    json.object()?;
    let name = json
        .get("name")
        .ok_or(Code::InvalidInput)?
        .str()?
        .to_owned();
    let data =
        base64(json.get("data").ok_or(Code::InvalidInput)?.str()?).ok_or(Code::InvalidInput)?;
    if name.is_empty()
        || name.len() > 128
        || name.contains('/')
        || name.contains('\\')
        || text::has_control(&name)
        || data.len() > INLINE_BYTES
    {
        return Err(Code::InvalidInput);
    }
    Ok((name, data))
}

/// `SecretItem.validateFieldTypes`.
pub fn field_types(item: &Item) -> Result<()> {
    if !item.field_types.keys().all(|k| item.fields.contains(k)) {
        return Err(Code::InvalidInput);
    }
    for (key, value) in &item.fields.0 {
        if !item.field_types.contains(key) {
            continue;
        }
        let kind = item.field_type(key);
        let standard = item.default_field_type(key);
        let legacy = item.summary.category == Category::Login
            && text::same(key, "value")
            && matches!(kind, FieldType::Mfa | FieldType::Attachment);
        if standard.concealed() && kind != standard && !legacy {
            return Err(Code::InvalidInput);
        }
        match kind {
            FieldType::Number => {
                let (whole, fraction) = value
                    .strip_prefix(['+', '-'])
                    .unwrap_or(value)
                    .split_once('.')
                    .map_or(
                        (value.strip_prefix(['+', '-']).unwrap_or(value), None),
                        |(w, f)| (w, Some(f)),
                    );
                if !ascii_digits(whole) || fraction.is_some_and(|f| !ascii_digits(f)) {
                    return Err(Code::InvalidInput);
                }
            }
            FieldType::Mfa => {
                if value.starts_with("otpauth://") {
                    totp_from_uri(value)?;
                } else {
                    base32(value)?;
                }
            }
            FieldType::Attachment => {
                attachment(value)?;
            }
            _ => {}
        }
    }
    Ok(())
}

/// `RecordMetadata.validate`.
pub fn metadata(metadata: &Map<Value>) -> Result<()> {
    fn visit(value: &Value, depth: usize) -> Result<()> {
        if depth > 8 {
            return Err(Code::InvalidInput);
        }
        match value {
            Value::Object(rows) => {
                if rows.len() > 128
                    || rows
                        .keys()
                        .any(|k| k.is_empty() || k.len() > 128 || text::has_control(k))
                {
                    return Err(Code::InvalidInput);
                }
                rows.0.iter().try_for_each(|(_, v)| visit(v, depth + 1))
            }
            Value::Array(rows) => {
                if rows.len() > 128 {
                    return Err(Code::InvalidInput);
                }
                rows.iter().try_for_each(|v| visit(v, depth + 1))
            }
            Value::Number(v) if !v.is_finite() => Err(Code::InvalidInput),
            _ => Ok(()),
        }
    }
    visit(&Value::Object(metadata.clone()), 0)?;
    if metadata.encode_with(Value::encode).len() > 16_384 {
        return Err(Code::InvalidInput);
    }
    Ok(())
}

/// `CredentialRecord.validate`.
pub fn record(item: &Item) -> Result<()> {
    // Swift validates the canonical stored bytes, not only the in-memory value.
    let item = &Item::decode(item.encode().as_bytes())?;
    let template_names: Vec<&str>;
    let template_required: Vec<&str>;
    let (required, allowed): (&[&str], &[&str]) = match item.summary.category {
        Category::Login => {
            login(item)?;
            (&["password"], &["username", "password", "url", "notes"])
        }
        Category::ApiKey => {
            if let Some(url) = item.field("url") {
                validate_website(url)?;
            }
            if ["accessKeyID", "secretKey"].iter().any(|name| {
                item.field(name).is_some() && item.field_type(name) != FieldType::Password
            }) {
                return Err(Code::InvalidInput);
            }
            (&["value"], &["value", "accessKeyID", "secretKey", "username", "url", "notes"])
        }
        Category::Secret => (&["value"], &["value", "variableName", "notes"]),
        Category::SecureNote => (&["value"], &["value", "notes"]),
        Category::Card => {
            card(item)?;
            if let Some(id) = item.field("bankAccountID") {
                super::uuid(id)?;
            }
            (
                &["number", "expiry"],
                &[
                    "cardType",
                    "number",
                    "expiry",
                    "cardholder",
                    "securityCode",
                    "bankAccountID",
                    "notes",
                ],
            )
        }
        Category::LoyaltyCard
        | Category::DriversLicense
        | Category::IdentityDocument
        | Category::Passport
        | Category::BankAccount
        | Category::ServerConnection
        | Category::DatabaseConnection
        | Category::SoftwareLicense => {
            if item.summary.category == Category::BankAccount {
                if let Some(url) = item.field("url") {
                    validate_website(url)?;
                }
            }
            let template = super::edit::template(item.summary.category);
            if template.iter().any(|(name, _, _)| {
                item.field(name).is_some()
                    && crate::policy::default_field_type(item.summary.category, name)
                        == FieldType::Password
                    && item.field_type(name) != FieldType::Password
            }) || item
                .field("port")
                .is_some_and(|s| !s.parse::<u16>().is_ok_and(|port| port > 0))
            {
                return Err(Code::InvalidInput);
            }
            template_names = template.iter().map(|(name, _, _)| *name).collect();
            template_required = template
                .iter()
                .filter(|(_, required, _)| *required)
                .map(|(name, _, _)| *name)
                .collect();
            (&template_required, &template_names)
        }
        Category::WalletRecovery => {
            wallet(item)?;
            (&[], &WALLET_FIELDS)
        }
        Category::Passkey => {
            passkey(item)?;
            (
                &["credentialID", "relyingParty", "userHandle", "privateKey"],
                &[
                    "credentialID",
                    "relyingParty",
                    "username",
                    "userHandle",
                    "privateKey",
                    "notes",
                ],
            )
        }
        Category::Totp => {
            totp_from_item(item)?;
            (
                &["value"],
                &[
                    "value",
                    "algorithm",
                    "digits",
                    "period",
                    "issuer",
                    "account",
                    "notes",
                ],
            )
        }
        Category::Wifi => {
            wifi(item)?;
            (
                &["ssid", "authentication"],
                &["ssid", "authentication", "password", "hidden", "notes"],
            )
        }
        Category::RecoveryCode => {
            recovery_code(item)?;
            (
                &["value"],
                &["value", "service", "account", "state", "notes", "sourceFile"],
            )
        }
        Category::EnvironmentKey | Category::VaultPassword | Category::Deleted | Category::Archived => {
            return Err(Code::Unsupported)
        }
    };
    let keys_ok = required
        .iter()
        .all(|k| item.field(k).is_some_and(|v| !v.is_empty()))
        && item
            .fields
            .keys()
            .all(|k| allowed.iter().any(|a| text::same(a, k)) || item.field_types.contains(k));
    let label = &item.summary.label;
    if !keys_ok
        || text::blank(label)
        || text::has_control(label)
        || item
            .tags
            .iter()
            .any(|t| t.is_empty() || text::has_control(t))
    {
        return Err(Code::InvalidInput);
    }
    Ok(())
}

/// `CryptomatorVault(item:)` plus the exact stored field set.
fn vault_password(item: &Item) -> Result<()> {
    let item = &Item::decode(item.encode().as_bytes())?;
    let path = item.field("directory").filter(|p| p.starts_with('/'));
    let password = item.field("value");
    match (item.field("engine"), path, password) {
        (Some("cryptomator"), Some(_), Some(password))
            if !password.is_empty()
                && password.len() <= 16_384
                && !contains_any(password, &["\n", "\r", "\0"]) => {}
        _ => return Err(Code::InvalidInput),
    }
    let mut keys: Vec<String> = item.fields.keys().map(text::canonical).collect();
    keys.sort();
    if keys != ["directory", "engine", "value"] {
        return Err(Code::InvalidInput);
    }
    Ok(())
}

/// `CredentialRecord.validateMutation`.
pub fn mutation(item: &Item) -> Result<()> {
    super::require_user_record(item)?;
    if item.summary.category == Category::VaultPassword {
        vault_password(item)
    } else {
        record(item)
    }
}

/// Interchange record (`CredentialRecord`) decoding, for owner create/replace.
pub fn interchange(json: &Json) -> Result<super::Interchange> {
    json.only_keys(&[
        "version",
        "label",
        "category",
        "fields",
        "tags",
        "fieldTypes",
        "metadata",
        "storagePolicy",
    ])?;
    let field = |key| json.get(key).ok_or(Code::InvalidInput);
    let version = field("version")?.int()?;
    let label = field("label")?.str()?.to_owned();
    let category = super::parse_category(field("category")?.str()?)?;
    let fields = Map(field("fields")?
        .object()?
        .iter()
        .map(|(k, v)| Ok((k.clone(), v.str()?.to_owned())))
        .collect::<Result<_>>()?);
    let tags = match json.present("tags") {
        Some(v) => v
            .array()?
            .iter()
            .map(|t| Ok(t.str()?.to_owned()))
            .collect::<Result<_>>()?,
        None => Vec::new(),
    };
    let field_types = match json.present("fieldTypes") {
        Some(v) => Map(v
            .object()?
            .iter()
            .map(|(k, t)| Ok((k.clone(), super::parse_field_type(t.str()?)?)))
            .collect::<Result<_>>()?),
        None => Map::default(),
    };
    let metadata = match json.present("metadata") {
        Some(v) => Map(v
            .object()?
            .iter()
            .map(|(k, x)| Ok((k.clone(), Value::decode(x)?)))
            .collect::<Result<_>>()?),
        None => Map::default(),
    };
    let storage_policy = match json.present("storagePolicy").map(Json::str).transpose()? {
        None | Some("iCloud") => StoragePolicy::ICloud,
        Some("localOnly") => StoragePolicy::LocalOnly,
        Some(_) => return Err(Code::InvalidInput),
    };
    Ok(super::Interchange {
        version,
        label,
        category,
        fields,
        tags,
        field_types,
        metadata,
        storage_policy,
    })
}
