//! Bounded RFC 4180-style credential import (`CredentialImport`). Explicit,
//! bounded exports only; credential bytes are never normalized.
use super::{text, url, validate, Code, Interchange, Item, Map, Result, StoragePolicy};
use crate::policy::Category;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Apple,
    Chrome,
    Firefox,
    Generic,
}
impl Format {
    pub fn parse(name: &str) -> Option<Format> {
        Some(match name {
            "apple-csv" => Format::Apple,
            "chrome-csv" => Format::Chrome,
            "firefox-csv" => Format::Firefox,
            "generic-csv" => Format::Generic,
            _ => return None,
        })
    }
}

pub struct Import {
    /// One-based source row and the record it produced (logins, then any OTP).
    pub records: Vec<(usize, Interchange)>,
    pub invalid: Vec<usize>,
}

fn rows(data: &[u8], drafts: bool) -> Result<Vec<Vec<String>>> {
    if data.len() > 16 * 1024 * 1024 || data.contains(&0) || std::str::from_utf8(data).is_err() {
        return Err(Code::InvalidInput);
    }
    let bytes = data.strip_prefix(&[0xEF, 0xBB, 0xBF][..]).unwrap_or(data);
    let header = bytes.split(|b| matches!(b, b'\r' | b'\n')).next().unwrap_or_default();
    let delimiter = if drafts && header.contains(&b'\t') && !header.contains(&b',') { b'\t' } else { b',' };
    let mut rows: Vec<Vec<String>> = Vec::new();
    let (mut row, mut field): (Vec<String>, Vec<u8>) = (Vec::new(), Vec::new());
    let (mut quoted, mut closed, mut at_start, mut index) = (false, false, true, 0);
    fn append_field(
        limit: usize,
        row: &mut Vec<String>,
        field: &mut Vec<u8>,
        closed: &mut bool,
        at_start: &mut bool,
    ) -> Result<()> {
        if field.len() > 16_384 || row.len() >= limit {
            return Err(Code::InvalidInput);
        }
        row.push(String::from_utf8(std::mem::take(field)).map_err(|_| Code::InvalidInput)?);
        *closed = false;
        *at_start = true;
        Ok(())
    }
    macro_rules! append_row {
        () => {{
            append_field(
                if drafts {
                    128
                } else {
                    rows.first().map_or(12, Vec::len)
                },
                &mut row,
                &mut field,
                &mut closed,
                &mut at_start,
            )?;
            if row != [""] {
                rows.push(std::mem::take(&mut row));
            }
            row.clear();
            if rows.len() > 10_001 {
                return Err(Code::InvalidInput);
            }
        }};
    }
    while index < bytes.len() {
        let byte = bytes[index];
        index += 1;
        if quoted {
            if byte == b'"' {
                if bytes.get(index) == Some(&b'"') {
                    field.push(b'"');
                    index += 1;
                } else {
                    quoted = false;
                    closed = true;
                }
            } else {
                field.push(byte);
            }
        } else if byte == delimiter {
            append_field(
                if drafts {
                    128
                } else {
                    rows.first().map_or(12, Vec::len)
                },
                &mut row,
                &mut field,
                &mut closed,
                &mut at_start,
            )?;
        } else if byte == b'\n' {
            append_row!();
        } else if byte == b'\r' {
            if bytes.get(index) == Some(&b'\n') {
                index += 1;
            } else if !drafts {
                return Err(Code::InvalidInput);
            }
            append_row!();
        } else if byte == b'"' && at_start && !closed {
            quoted = true;
            at_start = false;
        } else {
            if closed || byte == b'"' {
                return Err(Code::InvalidInput);
            }
            field.push(byte);
            at_start = false;
        }
        if field.len() > 16_384 {
            return Err(Code::InvalidInput);
        }
    }
    if quoted {
        return Err(Code::InvalidInput);
    }
    if !field.is_empty() || !row.is_empty() || closed {
        append_row!();
    }
    Ok(rows)
}

/// Project an explicitly selected password CSV into editable app drafts.
pub fn password_drafts(data: &[u8]) -> Result<String> {
    password_projection(data, false)
}

pub fn password_review(data: &[u8]) -> Result<String> {
    password_projection(data, true)
}

fn password_projection(data: &[u8], review: bool) -> Result<String> {
    use super::json::{encode_array, encode_object, encode_string};
    let mut rows = rows(data, true)?
        .into_iter()
        .filter(|row| row.iter().any(|v| !v.is_empty()));
    let header = rows.next().ok_or(Code::NotFound)?;
    let columns: Vec<_> = header
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .collect();
    let index = |names: &[&str]| {
        names
            .iter()
            .find_map(|name| columns.iter().position(|h| h == name))
    };
    let password = index(&["password", "login_password"]).ok_or(Code::Unsupported)?;
    if review && columns.iter().filter(|c| matches!(c.as_str(), "password" | "login_password")).count() != 1 {
        return Err(Code::InvalidInput);
    }
    let username = index(&["username", "login", "login_username", "email"]);
    let fields = [
        ("title", index(&["title", "name"])),
        ("website", index(&["url", "website", "login_uri", "location"])),
        ("username", username),
        ("password", Some(password)),
        ("notes", index(&["notes", "note", "extra"])),
        ("otp", index(&["otpauth", "otp", "totp", "login_totp", "one-time password", "one time password"])),
    ];
    let archived = index(&["archived"]);
    let favorite = index(&["favorite", "fav"]);
    let kind = index(&["type"]);
    let tags = index(&["tags"]);
    let group = index(&["folder", "grouping"]);
    let custom = index(&["fields"]);
    let bitwarden = columns[password] == "login_password";
    let lastpass = index(&["grouping"]).is_some() && index(&["extra"]).is_some();
    let format = if bitwarden { "Bitwarden CSV" } else if lastpass { "LastPass CSV" }
        else if index(&["otpauth"]).is_some() && tags.is_none() { "Apple Passwords CSV" }
        else if data.split(|b| matches!(b, b'\r' | b'\n')).next().is_some_and(|h| h.contains(&b'\t') && !h.contains(&b',')) { "Tab-delimited text" }
        else { "CSV" };
    let mut skipped = 0usize;
    let mut ignored = 0usize;
    let drafts = encode_array(rows.filter_map(|row| {
        let value = |i: Option<usize>| i.and_then(|n| row.get(n)).map_or("", String::as_str);
        let inactive = !matches!(value(archived).trim().to_ascii_lowercase().as_str(), "" | "false" | "no" | "0");
        let kind_value = value(kind).trim().to_ascii_lowercase();
        let note = review && ((bitwarden && kind_value == "note") ||
            (lastpass && matches!(value(fields[1].1), "http://sn" | "http://sn/")));
        let unsupported = if note {
            value(fields[4].1).is_empty() || !value(Some(password)).is_empty() || !value(username).is_empty()
        } else {
            (value(username).is_empty() && value(Some(password)).is_empty())
                || (bitwarden && !matches!(kind_value.as_str(), "" | "login"))
        };
        if inactive || unsupported || (review && row.len() > columns.len()) {
            skipped += 1;
            return None;
        }
        let mut out: Vec<_> = fields.iter()
            .map(|(name, i)| ((*name).to_owned(), encode_string(value(*i))))
            .collect();
        if review {
            let starred = matches!(value(favorite).trim().to_ascii_lowercase().as_str(), "true" | "yes" | "1");
            out.push(("favorite".into(), starred.to_string()));
            out.push(("tags".into(), encode_string(value(tags))));
            out.push(("secureNote".into(), note.to_string()));
            out.push(("group".into(), encode_string(value(group))));
            out.push(("custom".into(), encode_string(value(custom))));
            ignored += row.iter().enumerate().filter(|(i, v)| {
                !v.is_empty() && ![favorite, archived, tags, kind, group, custom].contains(&Some(*i))
                    && !fields.iter().any(|(_, field)| *field == Some(*i))
            }).count();
        }
        Some(encode_object(out))
    }));
    if !review { return Ok(drafts); }
    Ok(encode_object(vec![
        ("drafts".into(), drafts),
        ("format".into(), encode_string(format)),
        ("skipped".into(), skipped.to_string()),
        ("ignored".into(), ignored.to_string()),
    ]))
}

#[test]
fn manager_review_retains_notes_groups_and_password_bytes() {
    let review = |text: &str| -> serde_json::Value {
        serde_json::from_str(&password_review(text.as_bytes()).unwrap()).unwrap()
    };
    let lastpass = review("url,username,password,totp,extra,name,grouping,fav\nhttp://sn,,,,\"first\nsecond\",Note,Lab,1");
    assert_eq!(lastpass["drafts"][0]["secureNote"], true);
    assert_eq!(lastpass["drafts"][0]["notes"], "first\nsecond");
    assert_eq!(lastpass["drafts"][0]["group"], "Lab");
    let tab = review("Title\tLocation\tUsername\tPassword\r\nTest\thttps://example.invalid\tuser\t\" x,\ty \"");
    assert_eq!(tab["drafts"][0]["password"], " x,\ty ");
    assert_eq!(tab["drafts"][0]["website"], "https://example.invalid");
    assert!(password_review(b"Username,Password,PASSWORD\nu,p,q").is_err());
}

/// `CredentialImport(data:format:)`.
pub fn import(data: &[u8], format: Format) -> Result<Import> {
    let rows = rows(data, false)?;
    let header = rows.first().ok_or(Code::Unsupported)?;
    let canonical: Vec<String> = header.iter().map(|h| text::canonical(h)).collect();
    let mut unique = canonical.clone();
    unique.sort();
    unique.dedup();
    if unique.len() != header.len() {
        return Err(Code::Unsupported);
    }
    let (mapping, required, extra): (&[(&str, &str)], &[&str], &[&str]) = match format {
        Format::Apple => (
            &[
                ("Title", "Title"),
                ("URL", "URL"),
                ("Username", "Username"),
                ("Password", "Password"),
                ("Notes", "Notes"),
                ("OTPAuth", "OTPAuth"),
            ],
            &["Title", "URL", "Username", "Password"],
            &[],
        ),
        Format::Chrome => (
            &[
                ("name", "Title"),
                ("url", "URL"),
                ("username", "Username"),
                ("password", "Password"),
                ("note", "Notes"),
            ],
            &["name", "url", "username", "password"],
            &[],
        ),
        Format::Firefox => (
            &[
                ("url", "URL"),
                ("username", "Username"),
                ("password", "Password"),
            ],
            &["url", "username", "password"],
            &[
                "httpRealm",
                "formActionOrigin",
                "guid",
                "timeCreated",
                "timeLastUsed",
                "timePasswordChanged",
            ],
        ),
        Format::Generic => (
            &[
                ("title", "Title"),
                ("url", "URL"),
                ("username", "Username"),
                ("password", "Password"),
                ("notes", "Notes"),
                ("otpauth", "OTPAuth"),
            ],
            &["title", "password"],
            &[],
        ),
    };
    let has = |name: &str| canonical.iter().any(|h| h == name);
    let allowed = |name: &str| mapping.iter().any(|(k, _)| *k == name) || extra.contains(&name);
    if !required.iter().all(|r| has(r)) || !canonical.iter().all(|h| allowed(h)) {
        return Err(Code::Unsupported);
    }
    let (mut records, mut invalid) = (Vec::new(), Vec::new());
    for (offset, row) in rows.iter().enumerate().skip(1) {
        let index = offset + 1;
        let attempt = || -> Result<Vec<(usize, Interchange)>> {
            if row.len() != header.len() {
                return Err(Code::InvalidInput);
            }
            let mut columns: Map<String> = Map::default();
            for (name, value) in canonical.iter().zip(row) {
                if let Some((_, mapped)) = mapping.iter().find(|(k, _)| k == name) {
                    columns.insert(mapped, value.clone());
                }
            }
            if format == Format::Firefox {
                let title = columns
                    .get("URL")
                    .and_then(|u| url::parse(u))
                    .and_then(|p| p.host)
                    .unwrap_or_else(|| "Imported login".into());
                columns.insert("Title", title);
            }
            let mut fields: Map<String> = Map::default();
            fields.insert(
                "username",
                columns.get("Username").cloned().unwrap_or_default(),
            );
            fields.insert(
                "password",
                columns.get("Password").cloned().unwrap_or_default(),
            );
            if let Some(u) = columns.get("URL").filter(|u| !u.is_empty()) {
                fields.insert("url", u.clone());
            }
            if let Some(n) = columns.get("Notes").filter(|n| !n.is_empty()) {
                fields.insert("notes", n.clone());
            }
            let title = columns.get("Title").cloned().unwrap_or_default();
            let login = checked(Interchange::new(
                &title,
                Category::Login,
                fields,
                vec![],
                Map::default(),
                Map::default(),
                StoragePolicy::ICloud,
            )?)?;
            let mut batch = vec![(index, login)];
            if let Some(uri) = columns.get("OTPAuth").filter(|u| !u.is_empty()) {
                let otp = validate::totp_from_uri(uri)?;
                let mut fields: Map<String> = Map::default();
                for (k, v) in [
                    ("value", otp.secret.clone()),
                    ("algorithm", otp.algorithm.into()),
                    ("digits", otp.digits.to_string()),
                    ("period", otp.period.to_string()),
                    ("issuer", otp.issuer.clone()),
                    ("account", otp.account.clone()),
                ] {
                    fields.insert(k, v);
                }
                let label = format!("{title} TOTP");
                // Swift first builds a SecretItem with this label, applying its bounds.
                Item::new(super::NewItem {
                    id: PROBE_ID,
                    revision: PROBE_ID,
                    label: &label,
                    category: Category::Totp,
                    fields: fields.clone(),
                    tags: vec![],
                    now: 0.0,
                    field_types: Map::default(),
                    metadata: Map::default(),
                    storage_policy: StoragePolicy::ICloud,
                })?;
                batch.push((
                    index,
                    checked(Interchange::new(
                        &label,
                        Category::Totp,
                        fields,
                        vec![],
                        Map::default(),
                        Map::default(),
                        StoragePolicy::ICloud,
                    )?)?,
                ));
            }
            Ok(batch)
        };
        match attempt() {
            Ok(batch) => records.extend(batch),
            Err(_) => invalid.push(index),
        }
    }
    Ok(Import { records, invalid })
}

const PROBE_ID: &str = "00000000-0000-0000-0000-000000000000";
/// The memberwise initializer validates by building an item.
fn checked(record: Interchange) -> Result<Interchange> {
    record.item(PROBE_ID, PROBE_ID, 0.0)?;
    Ok(record)
}

/// Compare the portable content before treating a same-category, same-title
/// import as a retry. Credential field keys and values must match byte-for-byte.
pub fn same_import(existing: &Item, candidate: &Item) -> bool {
    existing
        .fields
        .encode_with(|s| super::json::encode_string(s))
        == candidate
            .fields
            .encode_with(|s| super::json::encode_string(s))
        && existing.tags.len() == candidate.tags.len()
        && existing
            .tags
            .iter()
            .zip(&candidate.tags)
            .all(|(a, b)| text::same(a, b))
        && existing.field_types == candidate.field_types
        && existing.metadata == candidate.metadata
        && existing.storage_policy() == candidate.storage_policy()
        && existing.summary.linked_login_id == candidate.summary.linked_login_id
}

pub fn account_title(candidate: &Item, existing: &Item) -> Option<String> {
    let user = candidate.field("username")?;
    if candidate.summary.category != Category::Login
        || existing.summary.category != Category::Login
        || user.is_empty()
        || existing
            .field("username")
            .is_some_and(|other| text::same(other, user))
    {
        return None;
    }
    let title = format!("{} ({user})", candidate.summary.label);
    (title.len() <= 256).then_some(title)
}

pub fn title_key(title: &str) -> String {
    text::canonical(&caseless::default_case_fold_str(&text::canonical(title)))
}

pub(super) fn compare_request(input: &[u8]) -> Result<String> {
    let args = super::json::parse(input)?;
    args.only_keys(&["previous", "candidate"])?;
    let previous = Item::from_json(args.get("previous").ok_or(Code::InvalidInput)?)?;
    let candidate = Item::from_json(args.get("candidate").ok_or(Code::InvalidInput)?)?;
    let mut result = vec![(
        "identical".into(),
        same_import(&previous, &candidate).to_string(),
    )];
    if let Some(title) = account_title(&candidate, &previous) {
        result.push(("title".into(), super::json::encode_string(&title)));
    }
    Ok(super::json::encode_object(result))
}

/// A short-lived owner-side comparison key. Encode a tuple so embedded
/// separators are ordinary data and compare the password's original bytes.
pub(super) fn exchange_login(row: &super::json::Json) -> Result<String> {
    let field = |key| row.get(key).ok_or(Code::InvalidInput)?.str();
    let website = field("website")?;
    let host = super::autofill::host(website)
        .unwrap_or_else(|| text::canonical(&website.trim().to_lowercase()));
    let username = text::canonical(&field("username")?.to_lowercase());
    let password = field("password")?;
    if password.is_empty() {
        return Ok(String::new());
    }
    Ok(super::json::encode_array(
        [host.as_str(), &username, password]
            .into_iter()
            .map(super::json::encode_string),
    ))
}
