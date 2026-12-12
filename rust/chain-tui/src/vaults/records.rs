//! Interactive owner commands. Collect input before unlocking the file.
use super::{hidden_password, prompt};
use chain_engine::{
    policy::{Category, FieldType},
    record::{self, edit::Mutation, lifecycle::Action, Interchange, Map, StoragePolicy},
};
use chain_vault::{access::Access, catalog::Store, kdbx::Session};
use std::io;
use uuid::Uuid;

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, reason)
}

pub(super) fn generate() -> io::Result<zeroize::Zeroizing<String>> {
    use chain_engine::generate;
    let kinds = [
        ("Password".into(), "Random characters".into()),
        ("Passphrase".into(), "Random words".into()),
        ("PIN".into(), "Random digits".into()),
    ];
    let kind = crate::workspace::menu("Generate a credential", &kinds, 0)?
        .ok_or_else(crate::workspace::lifecycle::relock)?;
    let (label, default) = [
        ("Characters [24]: ", 24),
        ("Words [6]: ", 6),
        ("Digits [6]: ", 6),
    ][kind];
    let size = prompt(label)?;
    let size = if size.is_empty() {
        default
    } else {
        size.parse().map_err(|_| invalid("Enter a number"))?
    };
    let value = match kind {
        1 => generate::passphrase(size, "-"),
        2 => generate::pin(size),
        _ => generate::password(size, true, true),
    }
    .map_err(|_| invalid("Use 4–128 password characters, 6–12 words or 4–12 PIN digits"))?;
    Ok(zeroize::Zeroizing::new(value))
}

pub(super) fn enroll_otp() -> io::Result<Interchange> {
    let label = prompt("Authenticator title: ")?;
    let uri = hidden_password("otpauth URI (hidden): ")?;
    let profile =
        record::totp_from_uri(&uri).map_err(|_| invalid("Enter a supported otpauth://totp URI"))?;
    let fields = Map(vec![
        ("value".into(), profile.secret),
        ("algorithm".into(), profile.algorithm.into()),
        ("digits".into(), profile.digits.to_string()),
        ("period".into(), profile.period.to_string()),
        ("issuer".into(), profile.issuer),
        ("account".into(), profile.account),
    ]);
    Interchange::new(
        &label,
        Category::Totp,
        fields,
        vec![],
        Map::default(),
        Map::default(),
        StoragePolicy::ICloud,
    )
    .map_err(|_| invalid("Check the authenticator settings"))
}

pub(super) fn passkey() -> io::Result<Interchange> {
    let category = Category::Passkey;
    let label = prompt("Title: ")?;
    let mut values = Map::default();
    let mut types = Map::default();
    notice!("Fields: credentialID, relyingParty, userHandle, privateKey");
    loop {
        let name = prompt("Field name, or Enter to finish: ")?;
        if name.is_empty() {
            break;
        }
        if name.len() > 64 || values.len() >= 32 || values.contains(&name) {
            return Err(invalid(
                "Use up to 32 distinct field names of at most 64 bytes",
            ));
        }
        let kind =
            prompt("Field type (Enter for default, text, password, mfa, number, attachment): ")?;
        let kind = match kind.as_str() {
            "" => None,
            "text" => Some(FieldType::Plaintext),
            "password" => Some(FieldType::Password),
            "mfa" => Some(FieldType::Mfa),
            "number" => Some(FieldType::Number),
            "attachment" => Some(FieldType::Attachment),
            _ => return Err(invalid("Unknown field type")),
        };
        let value = if kind == Some(FieldType::Attachment) {
            chain_vault::kdbx::read_attachment(std::path::Path::new(&prompt("Attachment path: ")?))?
        } else {
            hidden_password("Field value (hidden): ")?.to_string()
        };
        values.insert(&name, value);
        if let Some(kind) = kind {
            types.insert(&name, kind);
        }
    }
    Interchange::new(
        &label,
        category,
        values,
        vec![],
        types,
        Map::default(),
        StoragePolicy::ICloud,
    )
    .map_err(|_| invalid("Check the record type and fields"))
}

pub(super) fn pick(
    access: &Access,
    session: &Session,
    filter: &str,
    query: Option<&str>,
    title: &str,
) -> io::Result<Option<(Uuid, String)>> {
    let (rows, mut records) = access.owner_metadata(session, None, || {
        let mut rows = Vec::new();
        let mut records = Vec::new();
        for (id, title) in session.entries() {
            let item = match session.record(id) {
                Ok(item) => item,
                Err(_) => continue,
            };
            if (item.summary.category == Category::Deleted) != matches!(filter, "t" | "u" | "D")
                || (matches!(filter, "k" | "g") && item.summary.category != Category::Totp)
                || (matches!(filter, "p" | "P" | "login")
                    && item.summary.category != Category::Password)
                || (filter == "x" && item.summary.category != Category::RecoveryCode)
                || (filter == "favorites" && !record::is_favorite(&item).unwrap_or(false))
                || query.is_some_and(|q| !record::search::matches(&item, q).unwrap_or(false))
            {
                continue;
            }
            records.push((id, item.summary.revision_token()));
            let favorite = if record::is_favorite(&item).unwrap_or(false) {
                " ★"
            } else {
                ""
            };
            rows.push((
                format!("{}{favorite}", chain_vault::display(&title)),
                format!("{} · {id}", record::category_name(item.summary.category)),
            ));
        }
        Ok((rows, records))
    })?;
    if rows.is_empty() {
        notice!("No matching records.");
        return Ok(None);
    }
    Ok(crate::workspace::menu(title, &rows, 0)?.map(|i| records.swap_remove(i)))
}

pub(super) fn field(item: &record::Item) -> io::Result<String> {
    let rows = item
        .fields
        .0
        .iter()
        .map(|(key, _)| {
            (
                key.clone(),
                record::field_type_name(item.field_type(key)).into(),
            )
        })
        .collect::<Vec<_>>();
    let index = crate::workspace::menu(&item.summary.label, &rows, 0)?
        .ok_or_else(crate::workspace::lifecycle::relock)?;
    Ok(rows[index].0.clone())
}

pub(super) enum Change {
    Password(zeroize::Zeroizing<String>),
    Field(String, zeroize::Zeroizing<String>),
    Title(String),
    Tags(Vec<String>),
    Attachment(std::path::PathBuf),
    Purge,
    Lifecycle(Action, &'static str),
}

impl Change {
    pub(super) fn prompt(
        action: &str,
        access: &Access,
        session: &Session,
        item: &record::Item,
    ) -> io::Result<Self> {
        Ok(match action {
            "p" => Self::Password(hidden_password("Entry password (hidden): ")?),
            "P" => Self::Password(generate()?),
            "e" => Self::Field(field(item)?, hidden_password("New field value (hidden): ")?),
            "B" => Self::Attachment(prompt("File to attach (up to 16 MiB): ")?.into()),
            "#" => {
                let line = prompt("Tags separated by commas, or Enter to clear: ")?;
                let tags = if line.is_empty() {
                    vec![]
                } else {
                    line.split(',').map(|t| t.trim().to_owned()).collect()
                };
                record::edit::validate_tags(&tags)
                    .map_err(|_| invalid("Use up to 32 non-empty tags of up to 128 bytes"))?;
                Self::Tags(tags)
            }
            "n" => Self::Title(prompt("New title: ")?),
            "*" => Self::Lifecycle(Action::Favorite(true), "favorite.set"),
            "-" => Self::Lifecycle(Action::Favorite(false), "favorite.set"),
            "D" => Self::Purge,
            "d" => Self::Lifecycle(Action::Trash, "trash.move"),
            "u" => Self::Lifecycle(Action::Restore, "trash.restore"),
            "x" => Self::Lifecycle(Action::ConsumeRecoveryCode, "recovery.consume"),
            "k" => {
                let choices = [
                    ("Choose login".into(), String::new()),
                    ("Unlink authenticator".into(), String::new()),
                ];
                let login = match crate::workspace::menu("Authenticator link", &choices, 0)? {
                    Some(0) => Some(
                        pick(access, session, "login", None, "Link to login")?
                            .ok_or_else(crate::workspace::lifecycle::relock)?
                            .0
                            .to_string(),
                    ),
                    Some(1) => None,
                    _ => return Err(crate::workspace::lifecycle::relock()),
                };
                Self::Lifecycle(Action::LinkOtp(login), "otp.link")
            }
            _ => return Err(invalid("Unknown record operation")),
        })
    }

    /// Only disclose a consumed code after both the conditional save and the
    /// device-local completion receipt. The display is cleared on dismissal.
    pub(super) fn save(
        self,
        store: &mut Store,
        vault: Uuid,
        session: Session,
        id: Uuid,
        revision: &str,
    ) -> io::Result<()> {
        match self {
            Self::Purge => store.update_record(vault, session, id, "trash.purge", |db| {
                db.purge(id, revision)
            }),
            Self::Password(password) => {
                store.edit_password(vault, session, id, revision, &password)
            }
            Self::Field(name, value) => {
                store.update_record(vault, session, id, "record.edit", |db| {
                    let fields = Map(vec![(name, value.to_string())]);
                    db.edit(
                        id,
                        revision,
                        Mutation::Fields {
                            values: fields,
                            label: None,
                        },
                    )
                    .map(drop)
                })
            }
            Self::Attachment(source) => {
                store.update_record(vault, session, id, "attachment.add", |db| {
                    db.attach(id, revision, &source)
                })
            }
            Self::Tags(tags) => store.update_record(vault, session, id, "record.tags", |db| {
                db.edit(id, revision, Mutation::Tags(&tags)).map(drop)
            }),
            Self::Title(label) => store.update_record(vault, session, id, "record.edit", |db| {
                db.edit(
                    id,
                    revision,
                    Mutation::Fields {
                        values: Map::default(),
                        label: Some(&label),
                    },
                )
                .map(drop)
            }),
            Self::Lifecycle(action, op) => {
                let code = store.update_record(vault, session, id, op, |db| {
                    let code = if matches!(action, Action::ConsumeRecoveryCode) {
                        db.record(id)?
                            .field("value")
                            .map(|s| zeroize::Zeroizing::new(s.to_owned()))
                    } else {
                        None
                    };
                    db.transition(id, revision, action)?;
                    Ok(code)
                })?;
                if let Some(code) = code {
                    show(&code)?;
                }
                Ok(())
            }
        }
    }
}

pub(super) fn inspect(item: &record::Item, attachments: &[(String, usize)]) -> io::Result<()> {
    record::require_user_record(item).map_err(|_| invalid("Choose an active record"))?;
    let mut lines = vec![format!(
        "{}  [{}]",
        chain_vault::display(&item.summary.label),
        record::category_name(item.summary.category)
    )];
    if !item.tags.is_empty() {
        lines.push(format!(
            "Tags  {}",
            item.tags
                .iter()
                .map(|tag| chain_vault::display(tag))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    for (name, _) in &item.fields.0 {
        lines.push(format!(
            "  {}  ({})",
            chain_vault::display(name),
            record::field_type_name(item.field_type(name))
        ));
    }
    lines.extend(
        attachments.iter().map(|(name, size)| {
            format!("{} (attachment, {size} bytes)", chain_vault::display(name))
        }),
    );
    crate::workspace::dialog::message("Fields", &lines.join("\n"), false)
}

pub(super) fn health(session: Session, path: &std::path::Path, breaches: bool) -> io::Result<()> {
    let mut rows = Vec::new();
    let mut labels = std::collections::HashMap::new();
    for (id, title) in session.entries() {
        let Ok(item) = session.record(id) else {
            continue;
        };
        if item.summary.category != Category::Password
            || record::require_user_record(&item).is_err()
        {
            continue;
        }
        if let Some(value) = item.field("password").or_else(|| item.field("value")) {
            labels.insert(id.to_string(), title);
            rows.push((id.to_string(), zeroize::Zeroizing::new(value.to_owned())));
        }
    }
    let passwords = || rows.iter().map(|(id, value)| (id.as_str(), value.as_str()));
    let mut report = record::health::inspect(passwords())
        .map_err(|_| invalid("Could not check passwords in this vault"))?;
    let plan = breaches
        .then(|| record::health::range_plan(passwords()))
        .transpose()
        .map_err(|_| invalid("Breach lookup exceeds the scan limit"))?;
    drop(rows);
    if let Some(plan) = plan {
        let original = session.fingerprint();
        drop(session);
        for id in super::breach::check(plan, || {
            if chain_vault::kdbx::check_format(path)? != original {
                return Err(invalid(
                    "Vault changed. Review the current records before checking again",
                ));
            }
            Ok(())
        })? {
            report.findings.entry(id).or_default().push("knownBreach");
        }
        notice!("Padded breach lookup complete.");
    }

    let mut lines = vec![format!(
        "Checked {} logins locally. {} with findings.",
        report.checked,
        report.findings.len()
    )];
    for (id, reasons) in report.findings {
        let reasons = reasons
            .into_iter()
            .map(|reason| match reason {
                "shortLength" => "under 12 characters",
                "lowVariety" => "two or fewer distinct characters",
                "commonPattern" => "common pattern",
                "knownBreach" => "found in the Pwned Passwords dataset",
                _ => "reused password",
            })
            .collect::<Vec<_>>();
        lines.push(format!(
            "{}  {}",
            labels.get(&id).map_or(id.as_str(), String::as_str),
            reasons.join(", ")
        ));
    }
    crate::workspace::dialog::message("Password health", &lines.join("\n"), false)
}

pub(super) fn show(value: &str) -> io::Result<()> {
    show_until(value, None)
}
pub(super) fn show_field(field: chain_vault::access::OwnerField) -> io::Result<()> {
    show_until(&field.value, field.expires_at)
}
fn show_until(value: &str, expires: Option<f64>) -> io::Result<()> {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    let mut escaped = zeroize::Zeroizing::new(String::new());
    for ch in value.chars() {
        if ch == '\\' {
            escaped.push_str("\\\\");
        } else if ch.is_control()
            || record::text::is_control(ch)
            || matches!(ch, '\u{2028}' | '\u{2029}')
        {
            escaped.extend(ch.escape_unicode());
        } else {
            escaped.push(ch);
        }
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs_f64();
    let remaining = (expires.unwrap_or(now + 20.) - now).clamp(0., 20.);
    if remaining == 0. {
        return Err(io::Error::other("Verification code expired"));
    }
    crate::workspace::dialog::timed_message(
        "Revealed field",
        &escaped,
        true,
        Duration::from_secs_f64(remaining),
    )
}
