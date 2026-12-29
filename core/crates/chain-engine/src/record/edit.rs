//! Owner edit planning. The authenticated host supplies time and randomness and
//! conditionally writes the result against the exact record used here.
use super::{uuid, Code, Interchange, Item, Map, NewItem};
use crate::policy::{Category, FieldType};

/// Fields presented by the owner forms: name, required on creation, initial value.
/// Validation of the completed record is authoritative (some requirements are conditional).
pub fn template(category: Category) -> Vec<(&'static str, bool, &'static str)> {
    match category {
        Category::Login => vec![
            ("username", false, ""),
            ("password", true, ""),
            ("url", false, ""),
            ("notes", false, ""),
        ],
        Category::ApiKey => vec![
            ("value", true, ""),
            ("accessKeyID", false, ""),
            ("secretKey", false, ""),
            ("username", false, ""),
            ("url", false, ""),
            ("notes", false, ""),
        ],
        Category::SecureNote => vec![("value", true, "")],
        Category::Secret => vec![("variableName", false, ""), ("value", true, ""), ("notes", false, "")],
        Category::Card => vec![
            ("cardType", false, "credit"),
            ("cardholder", false, ""),
            ("number", true, ""),
            ("expiry", true, ""),
            ("securityCode", false, ""),
            ("bankAccountID", false, ""),
            ("notes", false, ""),
        ],
        Category::LoyaltyCard => vec![
            ("program", false, ""),
            ("memberNumber", true, ""),
            ("pin", false, ""),
            ("notes", false, ""),
        ],
        Category::DriversLicense | Category::IdentityDocument | Category::Passport => vec![
            ("fullName", false, ""),
            ("documentNumber", true, ""),
            ("issuer", false, ""),
            ("birthDate", false, ""),
            ("issuedOn", false, ""),
            ("expiresOn", false, ""),
            ("notes", false, ""),
        ],
        Category::BankAccount => vec![
            ("bank", false, ""),
            ("url", false, ""),
            ("accountHolder", false, ""),
            ("accountNumber", true, ""),
            ("routingNumber", false, ""),
            ("iban", false, ""),
            ("swiftCode", false, ""),
            ("notes", false, ""),
        ],
        Category::ServerConnection | Category::DatabaseConnection => {
            let mut fields = vec![
                ("host", true, ""),
                ("port", false, ""),
                ("username", false, ""),
                ("password", false, ""),
            ];
            if category == Category::DatabaseConnection {
                fields.extend([("database", false, ""), ("connectionString", false, "")]);
            }
            fields.push(("notes", false, ""));
            fields
        }
        Category::SoftwareLicense => vec![
            ("product", false, ""),
            ("licenseKey", true, ""),
            ("licensedTo", false, ""),
            ("expiresOn", false, ""),
            ("notes", false, ""),
        ],
        Category::WalletRecovery => vec![
            ("recoveryPhrase", false, ""),
            ("phraseFormat", false, ""),
            ("mnemonicPassphrase", false, ""),
            ("privateKey", false, ""),
            ("keyFormat", false, ""),
            ("network", false, ""),
            ("address", false, ""),
            ("ens", false, ""),
            ("sns", false, ""),
            ("wallet", false, ""),
            ("notes", false, ""),
        ],
        Category::Totp => vec![
            ("value", true, ""),
            ("issuer", false, ""),
            ("account", false, ""),
            ("algorithm", true, "SHA1"),
            ("digits", true, "6"),
            ("period", true, "30"),
            ("notes", false, ""),
        ],
        Category::Wifi => vec![
            ("ssid", true, ""),
            ("authentication", true, "WPA"),
            ("password", false, ""),
            ("hidden", false, "false"),
            ("notes", false, ""),
        ],
        Category::RecoveryCode => vec![
            ("value", true, ""),
            ("sourceFile", false, ""),
            ("service", false, ""),
            ("account", false, ""),
            ("state", true, "available"),
            ("notes", false, ""),
        ],
        _ => vec![],
    }
}

pub enum Mutation<'a> {
    Password(&'a str),
    Tags(&'a [String]),
    /// A storage-native change (attachment or group) advances the reviewed record.
    Touch,
    Replace(&'a Interchange),
    Fields {
        values: Map<String>,
        label: Option<&'a str>,
    },
}

pub fn prepare(
    previous: &Item,
    expected: Option<&str>,
    mutation: Mutation<'_>,
    revision: &str,
    now: f64,
) -> Result<Item, Code> {
    if matches!(previous.summary.category, Category::Deleted | Category::Archived) {
        return Err(Code::NotFound);
    }
    let current = previous.summary.revision_token();
    if expected.is_some_and(|expected| expected != current) {
        return Err(Code::Conflict);
    }
    let revision = uuid(revision)?;
    if revision.eq_ignore_ascii_case(&current) || !now.is_finite() {
        return Err(Code::InvalidInput);
    }
    let mut next = match mutation {
        Mutation::Touch => {
            super::require_user_record(previous)?;
            let mut next = previous.clone();
            next.summary.revision = Some(revision);
            next
        }
        Mutation::Tags(tags) => {
            super::require_user_record(previous)?;
            validate_tags(tags)?;
            let mut next = previous.clone();
            next.tags = tags.to_vec();
            next.summary.revision = Some(revision);
            next
        }
        Mutation::Password(value) => {
            if previous.summary.category != Category::Login || expected.is_none() {
                return Err(Code::InvalidInput);
            }
            let field = "password";
            if !previous.fields.contains(field) || previous.field_type(field) != FieldType::Password
            {
                return Err(Code::Unsupported);
            }
            let mut next = previous.clone();
            next.fields.insert(field, value.to_owned());
            next.summary.revision = Some(revision);
            next
        }
        Mutation::Fields { values, label } => {
            let mut fields = previous.fields.clone();
            for (name, value) in values.0 {
                fields.insert(&name, value);
            }
            Item::new(NewItem {
                id: &previous.summary.id,
                revision: &revision,
                label: label.unwrap_or(&previous.summary.label),
                category: previous.summary.category,
                fields,
                tags: previous.tags.clone(),
                now: previous.summary.created_at,
                field_types: previous.field_types.clone(),
                metadata: previous.metadata.clone(),
                storage_policy: previous.storage_policy(),
            })?
        }
        Mutation::Replace(record) => {
            record.item(&previous.summary.id, &revision, previous.summary.created_at)?
        }
    };
    if previous.summary.category == Category::RecoveryCode {
        fn state(item: &Item) -> &str {
            item.field("state").unwrap_or("available")
        }
        if next.summary.category != Category::RecoveryCode
            || state(previous) != state(&next)
            || (state(previous) == "used"
                && (previous.fields.get("value").is_none()
                    || previous.fields.get("value") != next.fields.get("value")))
        {
            return Err(Code::Conflict);
        }
    }
    next.validate_mutation()?;
    if next.summary.category == Category::Totp {
        next.summary
            .linked_login_id
            .clone_from(&previous.summary.linked_login_id);
    }
    next.summary.updated_at = previous.summary.updated_at.max(now);
    Ok(next)
}

/// Shared by the native owner client and the file editor before submitting a tag edit.
pub fn validate_tags(tags: &[String]) -> super::Result<()> {
    if tags.len() > 32
        || tags
            .iter()
            .any(|tag| tag.is_empty() || tag.len() > 128 || super::text::has_control(tag))
    {
        Err(Code::InvalidInput)
    } else {
        Ok(())
    }
}
