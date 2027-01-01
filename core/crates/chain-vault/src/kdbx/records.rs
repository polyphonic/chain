//! Keep the credential values in native KeePass fields and binaries. The
//! protected descriptor carries Chain types, links, metadata and field bindings.
use super::{edit_error, invalid};
use base64::{engine::general_purpose::STANDARD, Engine};
use chain_engine::{
    policy::{Category, FieldType},
    record::{self, Item, StoragePolicy},
};
use keepass::db::{EntryMut, EntryRef, Value};
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;
use std::{collections::BTreeMap, io};

pub(super) const DESCRIPTOR: &str = "chain.v1.keepass.record";
// A native entry may only have attachments, or no usable credential at all.
// Never invent field bindings for it. An owner edit can assign a concrete type.
pub(super) const NATIVE: &str = r#"{"schemaVersion":1,"nativeEntry":true,"fields":{}}"#;
// This property travels with the Keychain record and wire format only.
// KDBX has one authoritative pair: Times/Expires and Times/ExpiryTime.
pub(super) const ENTRY_EXPIRY: &str = "entryExpiryV1";
pub(super) const STANDARD_FIELDS: [&str; 4] = ["Password", "UserName", "URL", "Notes"];
#[derive(Serialize, Deserialize, PartialEq, Eq)]
enum Binding {
    Text(String),
    Binary(String),
    Otp,
}

#[derive(PartialEq, Eq)]
pub(super) struct Image {
    pub(super) wallet: bool,
    pub(super) expiry: Option<i64>,
    pub(super) descriptor: String,
    pub(super) fields: BTreeMap<String, Value<String>>,
    pub(super) binaries: BTreeMap<String, Vec<u8>>,
    pub(super) tags: Vec<String>,
}

fn custom_name(metadata: &record::Map<record::Value>, key: &str) -> Option<String> {
    let id = uuid::Uuid::parse_str(key.strip_prefix("cf_")?).ok()?;
    let app = metadata.get("chain")?.as_object()?;
    let record::Value::Array(labels) = app.get("customFieldsV1")? else { return None };
    let label = labels.iter().find_map(|field| {
        let field = field.as_object()?;
        if uuid::Uuid::parse_str(field.get("id")?.as_str()?).ok()? != id {
            return None;
        }
        field.get("label")?.as_str()
    })?.trim();
    if label.is_empty() || label.len() > 64 || label.chars().any(char::is_control) {
        return None;
    }
    Some(safe_name(label))
}

// A label must never turn a custom field into an instruction for another client.
fn safe_name(name: &str) -> String {
    let lower = name.to_lowercase();
    if matches!(lower.as_str(), "title" | "username" | "password" | "url" | "notes" | "otp")
        || ["chain.", "kpex_", "keepass", "timeotp-", "hmacotp-", "totp ", "autotype", "custom: "]
            .iter().any(|prefix| lower.starts_with(prefix))
    {
        format!("Custom: {name}")
    } else {
        name.to_owned()
    }
}

fn field_name(category: Category, key: &str, metadata: &record::Map<record::Value>) -> String {
    let file = || metadata.get("chain").and_then(record::Value::as_object)
        .and_then(|app| app.get("kind")).and_then(record::Value::as_str) == Some("file");
    match (category, key) {
        (Category::Login, "otp") => "otp".into(),
        (_, "username") => "UserName".into(),
        (_, "password")
        | (Category::Secret | Category::ApiKey | Category::RecoveryCode | Category::VaultPassword, "value") => {
            "Password".into()
        }
        (_, "url") => "URL".into(),
        (Category::SecureNote, "value") if file() => "File name".into(),
        (Category::SecureNote, "value") => "Notes".into(),
        (Category::SecureNote, "notes") if !file() => "Additional notes".into(),
        (_, "notes") => "Notes".into(),
        (Category::Card, "number") => "Card number".into(),
        (Category::Card, "cardType") => "Card type".into(),
        (Category::Card, "cardholder") => "Name on card".into(),
        (_, "expiry") => "Expiry".into(),
        (_, "securityCode") => "Security code".into(),
        (_, "bankAccountID") => "Bank account UUID".into(),
        (_, "variableName") => "Variable name".into(),
        (_, "accountNumber") => "Account number".into(),
        (_, "routingNumber") => "Routing number".into(),
        (_, "licenseKey") => "License key".into(),
        (_, "accessKeyID") => "Access key ID".into(),
        (_, "secretKey") => "Secret key".into(),
        (Category::WalletRecovery, field) => match field {
            "value" | "recoveryPhrase" => "Recovery phrase",
            "mnemonicPassphrase" => "Mnemonic passphrase",
            "privateKey" => "Private key",
            "phraseFormat" => "Recovery phrase format",
            "keyFormat" => "Private key format",
            "network" => "Blockchain",
            "address" => "Wallet address",
            "wallet" => "Wallet",
            "ens" => "ENS",
            "sns" => "SNS",
            _ => return custom_name(metadata, key).unwrap_or_else(|| safe_name(key)),
        }.into(),
        _ => custom_name(metadata, key).unwrap_or_else(|| safe_name(key)),
    }
}

impl Image {
    // An existing V1 wallet may use the logical key as its native attribute
    // name. Keep those bindings on ordinary edits, including Archive moves.
    pub(super) fn keep_wallet_bindings(&mut self, original: &str) -> io::Result<()> {
        let old: Json = serde_json::from_str(original).map_err(|_| invalid_descriptor())?;
        let mut body: Json = serde_json::from_str(&self.descriptor)?;
        for key in ["value", "recoveryPhrase", "mnemonicPassphrase", "privateKey", "phraseFormat",
                    "keyFormat", "network", "address", "wallet", "ens", "sns"] {
            if old["fields"][key]["Text"].as_str() != Some(key) { continue; }
            let Some(native) = body["fields"][key]["Text"].as_str() else { continue };
            if native == key { continue; }
            let value = self.fields.remove(native).ok_or_else(invalid_descriptor)?;
            if self.fields.insert(key.to_owned(), value).is_some() { return Err(invalid_descriptor()); }
            body["fields"][key]["Text"] = key.into();
        }
        self.descriptor = serde_json::to_string(&body)?;
        Ok(())
    }

    pub(super) fn new(item: &Item) -> io::Result<Self> {
        if item.storage_policy() == StoragePolicy::LocalOnly {
            return Err(invalid("This record requires device-only custody"));
        }
        let category = if item.summary.category == Category::Deleted {
            record::trash_marker(item).map_err(edit_error)?.category
        } else if item.summary.category == Category::Archived {
            record::lifecycle::archive_marker(item).map_err(edit_error)?.0
        } else {
            item.summary.category
        };
        let mut fields = BTreeMap::new();
        fields.insert(
            "Title".into(),
            Value::unprotected(item.summary.label.clone()),
        );
        let mut binaries = BTreeMap::new();
        let mut bindings = BTreeMap::new();
        let is_otp = |k: &str| {
            category == Category::Totp
                && matches!(
                    k,
                    "value" | "algorithm" | "digits" | "period" | "issuer" | "account"
                )
        };
        for (name, value) in &item.fields.0 {
            let kind = item.field_type(name);
            let binding = if is_otp(name) {
                Binding::Otp
            } else if kind == FieldType::Attachment {
                let (filename, bytes) = record::validate::attachment(value).map_err(edit_error)?;
                if binaries.insert(filename.clone(), bytes).is_some() {
                    return Err(invalid("Give each attachment a distinct filename"));
                }
                Binding::Binary(filename)
            } else {
                let native = field_name(category, name, &item.metadata);
                // Keep the native Password field protected even for categories
                // whose presentation rules allow the owner to display a value.
                let field = if kind.concealed() || chain_engine::policy::default_field_type(category, name).concealed()
                    || matches!(native.as_str(), "Password" | "Notes" | "Additional notes") {
                    Value::protected(value.clone())
                } else {
                    Value::unprotected(value.clone())
                };
                if fields.insert(native.clone(), field).is_some() || native == DESCRIPTOR {
                    return Err(invalid("Record fields share a reserved KeePass name"));
                }
                Binding::Text(native)
            };
            bindings.insert(name, binding);
        }
        if category == Category::Totp {
            let mut active = item.clone();
            active.summary.category = category;
            let profile = record::validate::totp_from_item(&active).map_err(edit_error)?;
            fields.insert("otp".into(), Value::protected(profile.uri()));
        }
        // The wire schema is shared with the Apple adapter. Replace credential
        // values with locators before serializing the descriptor into the entry.
        let mut descriptor: Json = serde_json::from_str(&item.encode())?;
        descriptor["fields"] = serde_json::to_value(bindings)?;
        let obj = descriptor.as_object_mut().ok_or_else(invalid_descriptor)?;
        obj.remove("tags");
        let expiry = match item.metadata.get(ENTRY_EXPIRY) {
            None => None,
            Some(record::Value::Integer(s @ -62_135_596_800..=253_402_300_799)) => Some(*s),
            _ => return Err(invalid("Invalid entry expiry")),
        };
        if let Some(metadata) = obj.get_mut("metadata").and_then(Json::as_object_mut) {
            metadata.remove(ENTRY_EXPIRY);
            if metadata.is_empty() { obj.remove("metadata"); }
        }
        let summary = obj["summary"]
            .as_object_mut()
            .ok_or_else(invalid_descriptor)?;
        for native in ["label", "id", "revision", "createdAt", "updatedAt"] {
            summary.remove(native);
        }
        Ok(Self {
            wallet: category == Category::WalletRecovery,
            expiry,
            descriptor: serde_json::to_string(&descriptor)?,
            fields,
            binaries,
            tags: item.tags.clone(),
        })
    }

    fn apply(self, mut entry: EntryMut<'_>) {
        if let Some(seconds) = self.expiry {
            let epoch = keepass::db::Times::epoch();
            let delta = std::time::Duration::from_secs(seconds.unsigned_abs());
            entry.times.expiry = if seconds < 0 { epoch - delta } else { epoch + delta };
            entry.times.expires = Some(true);
        }
        for (name, value) in self.fields {
            entry.set(name, value);
        }
        for (name, bytes) in self.binaries {
            entry.add_attachment(name, Value::protected(bytes));
        }
        entry.tags = self.tags;
        entry.set_protected(DESCRIPTOR, self.descriptor);
    }
}

fn invalid_descriptor() -> io::Error {
    invalid("This entry has no readable Chain record descriptor")
}

pub(super) fn is_managed(entry: &EntryRef<'_>) -> bool {
    (entry.fields.contains_key(DESCRIPTOR) && entry.get(DESCRIPTOR) != Some(NATIVE)) || future_descriptor(entry)
}

/// Only for records already validated by the owner library. External attributes
/// are not record fields: a name alone cannot give them a type or grant scope.
pub(super) fn extra_names(entry: &EntryRef<'_>) -> io::Result<Vec<String>> {
    let mut names = entry.fields.keys().filter(|key| {
        let name = key.trim();
        !name.is_empty() && name == key.as_str() && name.len() <= 256
            && !name.chars().any(char::is_control) && safe_name(name) == name
    }).cloned().collect::<std::collections::BTreeSet<_>>();
    if !names.is_empty() && is_managed(entry) {
        let body: Json = serde_json::from_str(entry.get(DESCRIPTOR).ok_or_else(invalid_descriptor)?)?;
        for binding in body["fields"].as_object().ok_or_else(invalid_descriptor)?.values() {
            if let Some(key) = binding["Text"].as_str() {
                names.remove(key);
            }
        }
    }
    Ok(names.into_iter().collect())
}

pub(super) fn future_descriptor(entry: &EntryRef<'_>) -> bool {
    entry.fields.keys().any(|name| {
        name != DESCRIPTOR && name.strip_prefix("chain.v")
            .and_then(|suffix| suffix.strip_suffix(".keepass.record"))
            .is_some_and(|version| !version.is_empty() && version.bytes().all(|b| b.is_ascii_digit()))
    })
}

pub(super) fn read(entry: &EntryRef<'_>) -> io::Result<Item> {
    read_with_revision(entry, super::revision_of(entry)?)
}

/// A damaged sibling must not block an unrelated login. If the descriptor
/// still points at this login, leave both records untouched for repair.
pub(super) fn read_sibling(entry: &EntryRef<'_>, login: &str) -> io::Result<Option<Item>> {
    match read(entry) {
        Ok(item) => Ok(Some(item)),
        Err(error) => {
            for (key, value) in &entry.fields {
                if !key.starts_with("chain.v") || !key.ends_with(".keepass.record") {
                    continue;
                }
                let text = value.get();
                if text.to_ascii_lowercase().contains(&login.to_ascii_lowercase())
                    || serde_json::from_str::<Json>(text).ok().is_some_and(|data| {
                        data["summary"]["linkedLoginID"].as_str()
                            .is_some_and(|id| id.eq_ignore_ascii_case(login))
                    })
                {
                    return Err(error);
                }
            }
            Ok(None)
        }
    }
}

pub(super) fn read_for_setup(entry: &EntryRef<'_>) -> io::Result<Item> {
    read_with_revision(entry, &entry.id().uuid().to_string())
}

fn read_with_revision(entry: &EntryRef<'_>, revision: &str) -> io::Result<Item> {
    if future_descriptor(entry) {
        return Err(invalid("Open this entry with a compatible version of Chain"));
    }
    let mut body: Json =
        serde_json::from_str(entry.get(DESCRIPTOR).ok_or_else(invalid_descriptor)?)
            .map_err(|_| invalid_descriptor())?;
    if !body["summary"].is_object()
        || ["metadata", "fieldTypes"].iter().any(|key| body.get(key).is_some_and(|v| !v.is_object()))
    {
        return Err(invalid_descriptor());
    }
    let bindings: BTreeMap<String, Binding> = serde_json::from_value(
        body.get_mut("fields")
            .ok_or_else(invalid_descriptor)?
            .take(),
    )
    .map_err(|_| invalid_descriptor())?;
    let mut fields = serde_json::Map::new();
    let owns_notes = bindings.values().any(|b| matches!(b, Binding::Text(key) if key == "Notes"));
    let otp = if bindings.values().any(|b| *b == Binding::Otp) {
        Some(
            record::totp_from_uri(entry.get("otp").ok_or_else(invalid_descriptor)?)
                .map_err(edit_error)?,
        )
    } else {
        None
    };
    for (name, binding) in bindings {
        let value = match binding {
            Binding::Text(key) => {
                // Other editors can remove optional native strings completely.
                if matches!((name.as_str(), key.as_str()), ("notes", "Notes") | ("otp", "otp") |
                    ("url", "URL") | ("username", "UserName"))
                    && entry.get(&key).is_none() {
                    if let Some(types) = body["fieldTypes"].as_object_mut() { types.remove(&name); }
                    continue;
                }
                // Another editor can protect an account field without updating
                // Chain's descriptor. Its native protection takes precedence.
                if matches!(name.as_str(), "username" | "url" | "relyingParty")
                    && entry.fields.get(&key).is_some_and(|field| field.is_protected())
                    && body["fieldTypes"].get(&name).is_none_or(|kind| kind == "plaintext")
                {
                    body["fieldTypes"][&name] = "password".into();
                }
                entry.get(&key).ok_or_else(invalid_descriptor)?.to_owned()
            }
            Binding::Binary(filename) => {
                let data = entry
                    .attachment_by_name(&filename)
                    .ok_or_else(invalid_descriptor)?;
                // Another editor may have replaced a small managed file with
                // a larger one. Project it as a native file, never truncate it.
                if name == "attachment" && data.data.get().len() > record::validate::INLINE_BYTES
                    && body["metadata"]["chain"]["kind"] == "file"
                    && body["metadata"]["chain"]["keyFilesV1"].is_null()
                {
                    body["metadata"]["chain"]["nativeFileV1"] = filename.into();
                    body["fieldTypes"].as_object_mut().ok_or_else(invalid_descriptor)?.remove(&name);
                    continue;
                }
                serde_json::to_string(
                    &serde_json::json!({"name":filename,"data":STANDARD.encode(data.data.get())}),
                )?
            }
            Binding::Otp => {
                let p = otp.as_ref().ok_or_else(invalid_descriptor)?;
                match name.as_str() {
                    "value" => p.secret.clone(),
                    "algorithm" => p.algorithm.into(),
                    "digits" => p.digits.to_string(),
                    "period" => p.period.to_string(),
                    "issuer" => p.issuer.clone(),
                    "account" => p.account.clone(),
                    _ => return Err(invalid_descriptor()),
                }
            }
        };
        fields.insert(name, Json::String(value));
    }
    // A descriptor says which fields Chain last wrote. It is not an inventory
    // of the fields that may exist after a save in another editor.
    if !owns_notes && !fields.contains_key("notes") {
        if let Some(notes) = entry.get("Notes").filter(|s| !s.is_empty()) {
            fields.insert("notes".into(), notes.into());
        }
    }
    if body["summary"]["category"] == "login" {
        for (name, key) in [("username", "UserName"), ("url", "URL"), ("otp", "otp")] {
            if fields.contains_key(name) { continue; }
            let Some(value) = entry.get(key).filter(|s| !s.is_empty()) else { continue };
            if name == "otp" {
                if record::totp_from_uri(value).is_err() { continue; }
                body["fieldTypes"][name] = "mfa".into();
            } else if entry.fields[key].is_protected() {
                body["fieldTypes"][name] = "password".into();
            }
            fields.insert(name.into(), value.into());
        }
    }
    if body["fieldTypes"].as_object().is_some_and(|t| t.is_empty()) {
        body.as_object_mut().ok_or_else(invalid_descriptor)?.remove("fieldTypes");
    }
    let created = entry.times.creation.ok_or_else(invalid_descriptor)?;
    let modified = entry.times.last_modification.unwrap_or(created);
    body["summary"]["label"] = entry.get_title().ok_or_else(invalid_descriptor)?.into();
    body["summary"]["id"] = entry.id().uuid().to_string().into();
    body["summary"]["revision"] = revision.into();
    body["summary"]["createdAt"] =
        record::date::encode(created.and_utc().timestamp() as f64).into();
    body["summary"]["updatedAt"] =
        record::date::encode(modified.and_utc().timestamp() as f64).into();
    body["fields"] = Json::Object(fields);
    body["tags"] = serde_json::to_value(&entry.tags)?;
    if let Some(metadata) = body.get_mut("metadata").and_then(Json::as_object_mut) {
        metadata.remove(ENTRY_EXPIRY);
    }
    if entry.times.expires == Some(true) {
        body["metadata"][ENTRY_EXPIRY] = entry.times.expiry.and_utc().timestamp().into();
    }
    // A native edit can add or remove the only metadata or typed field.
    // Never coerce an unknown version or a device-only schema.
    if matches!(body["schemaVersion"].as_i64(), Some(1..=3)) {
        body["schemaVersion"] = if body["metadata"].as_object().is_some_and(|m| !m.is_empty()) {
            3
        } else if body.get("fieldTypes").is_some() { 2 } else { 1 }.into();
    }
    let item = Item::decode(&serde_json::to_vec(&body)?).map_err(edit_error)?;
    if item.metadata.get("chain").and_then(|m| m.as_object()).is_some_and(|m| m.contains("nativeFileV1")) {
        let name = record::presentation::native_file(&item).ok_or_else(invalid_descriptor)?;
        if entry.attachments_named().filter(|(n, _)| *n == name).count() != 1 {
            return Err(invalid_descriptor());
        }
    }
    if item.storage_policy() == StoragePolicy::LocalOnly {
        return Err(invalid("Device-only record in a portable database"));
    }
    Ok(item)
}

pub(super) fn insert(db: &mut keepass::Database, item: &Item) -> io::Result<()> {
    let image = Image::new(item)?;
    let id = uuid::Uuid::parse_str(&item.summary.id).map_err(|_| invalid_descriptor())?;
    let mut root = db.root_mut();
    let mut entry = root
        .add_entry_with_id(keepass::db::EntryId::from_uuid(id))
        .map_err(|_| invalid("Entry UUID conflict"))?;
    super::set_revision(&mut entry, item.summary.revision_token());
    image.apply(entry);
    Ok(())
}

/// Include KeePass fields added in a compatible application, even after a
/// record acquired a Chain descriptor. Refuse ambiguous names or oversized
/// attachments before writing anything to the destination.
pub(super) fn transfer_fields(
    entry: &EntryRef<'_>,
    mut out: record::Interchange,
) -> io::Result<record::Interchange> {
    let known = out
        .fields
        .0
        .iter()
        .map(|(name, _)| (field_name(out.category, name, &out.metadata), name.clone()))
        .collect::<std::collections::HashMap<_, _>>();
    for (key, value) in &entry.fields {
        if let Some(name) = known.get(key) {
            if key != "Notes" && value.is_protected()
                && !out
                    .field_types
                    .get(name)
                    .is_some_and(|kind| kind.concealed())
            {
                let kind = chain_engine::policy::default_field_type(out.category, name);
                if !kind.concealed() {
                    out.field_types.insert(name, FieldType::Password);
                }
            }
            continue;
        }
        if key == DESCRIPTOR || key == "Title" {
            continue;
        }
        if STANDARD_FIELDS.contains(&key.as_str()) && value.get().is_empty() {
            continue;
        }
        if out.fields.contains(key) {
            return Err(invalid("An external field collides with a Chain field. Rename it in the original editor before transfer"));
        }
        out.fields.insert(key, value.get().clone());
        out.field_types.insert(
            key,
            if key == "otp" {
                FieldType::Mfa
            } else if value.is_protected() {
                FieldType::Password
            } else {
                FieldType::Plaintext
            },
        );
    }
    // Rebuild native attachment bindings from the actual entry. Referenced
    // attachments already present in the descriptor have been read by record().
    let mut names = std::collections::HashSet::new();
    for (field, value) in &out.fields.0 {
        if out.field_types.get(field) == Some(&FieldType::Attachment) {
            names.insert(record::validate::attachment(value).map_err(edit_error)?.0);
        }
    }
    for (i, (name, data)) in entry.attachments_named().enumerate() {
        if names.contains(name) {
            continue;
        }
        if data.data.get().len() > record::validate::INLINE_BYTES {
            return Err(invalid("Keychain accepts files up to 16 KiB. Keep this attachment in KeePass."));
        }
        let key = format!("attachment{}", i + 1);
        if out.fields.contains(&key) {
            return Err(invalid(
                "An attachment field name collides. Rename the field before transfer",
            ));
        }
        let encoded = serde_json::to_string(
            &serde_json::json!({"name":name,"data":STANDARD.encode(data.data.get())}),
        )?;
        out.fields.insert(&key, encoded);
        out.field_types.insert(&key, FieldType::Attachment);
    }
    let candidate = record::Interchange::new(
        &out.label,
        out.category,
        out.fields,
        out.tags,
        out.field_types,
        out.metadata,
        out.storage_policy,
    )
    .map_err(edit_error)?;
    candidate
        .item(
            &entry.id().uuid().to_string(),
            &entry.id().uuid().to_string(),
            0.,
        )
        .and_then(|i| i.validate_mutation())
        .map_err(edit_error)?;
    Ok(candidate)
}
