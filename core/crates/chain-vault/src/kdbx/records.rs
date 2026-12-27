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
pub(super) const STANDARD_FIELDS: [&str; 4] = ["Password", "UserName", "URL", "Notes"];
#[derive(Serialize, Deserialize, PartialEq, Eq)]
enum Binding {
    Text(String),
    Binary(String),
    Otp,
}

#[derive(PartialEq, Eq)]
pub(super) struct Image {
    pub(super) descriptor: String,
    pub(super) fields: BTreeMap<String, Value<String>>,
    pub(super) binaries: BTreeMap<String, Vec<u8>>,
    pub(super) tags: Vec<String>,
}

// Preserve the native names of standard fields. Namespace every other
// name so a Chain custom field named "Title" cannot overwrite the entry title.
fn field_name(category: Category, key: &str) -> String {
    match (category, key) {
        (Category::Password, "otp") => "otp".into(),
        (_, "username") => "UserName".into(),
        (_, "password")
        | (Category::ApiKey | Category::RecoveryCode | Category::VaultPassword, "value") => {
            "Password".into()
        }
        (_, "url") => "URL".into(),
        (Category::SecureNote, "value") => "Notes".into(),
        (Category::SecureNote, "notes") => "Chain.notes".into(),
        (_, "notes") => "Notes".into(),
        _ => format!("Chain.{key}"),
    }
}

impl Image {
    pub(super) fn new(item: &Item) -> io::Result<Self> {
        if item.storage_policy() == StoragePolicy::LocalOnly {
            return Err(invalid("This record requires device-only custody"));
        }
        let category = if item.summary.category == Category::Deleted {
            record::trash_marker(item).map_err(edit_error)?.category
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
                let native = field_name(category, name);
                // Keep the native Password field protected even for categories
                // whose presentation rules allow the owner to display a value.
                let field = if kind.concealed() || native == "Password" {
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
        let summary = obj["summary"]
            .as_object_mut()
            .ok_or_else(invalid_descriptor)?;
        for native in ["label", "id", "revision", "createdAt", "updatedAt"] {
            summary.remove(native);
        }
        Ok(Self {
            descriptor: serde_json::to_string(&descriptor)?,
            fields,
            binaries,
            tags: item.tags.clone(),
        })
    }

    fn apply(self, mut entry: EntryMut<'_>) {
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
    entry.fields.contains_key(DESCRIPTOR)
}

pub(super) fn read(entry: &EntryRef<'_>) -> io::Result<Item> {
    let mut body: Json =
        serde_json::from_str(entry.get(DESCRIPTOR).ok_or_else(invalid_descriptor)?)
            .map_err(|_| invalid_descriptor())?;
    let bindings: BTreeMap<String, Binding> = serde_json::from_value(
        body.get_mut("fields")
            .ok_or_else(invalid_descriptor)?
            .take(),
    )
    .map_err(|_| invalid_descriptor())?;
    let mut fields = serde_json::Map::new();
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
            Binding::Text(key) => entry.get(&key).ok_or_else(invalid_descriptor)?.to_owned(),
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
    let created = entry.times.creation.ok_or_else(invalid_descriptor)?;
    let modified = entry.times.last_modification.unwrap_or(created);
    body["summary"]["label"] = entry.get_title().ok_or_else(invalid_descriptor)?.into();
    body["summary"]["id"] = entry.id().uuid().to_string().into();
    body["summary"]["revision"] = super::revision_of(entry)?.into();
    body["summary"]["createdAt"] =
        record::date::encode(created.and_utc().timestamp() as f64).into();
    body["summary"]["updatedAt"] =
        record::date::encode(modified.and_utc().timestamp() as f64).into();
    body["fields"] = Json::Object(fields);
    body["tags"] = serde_json::to_value(&entry.tags)?;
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
        .map(|(name, _)| (field_name(Category::Password, name), name.clone()))
        .collect::<std::collections::HashMap<_, _>>();
    for (key, value) in &entry.fields {
        if let Some(name) = known.get(key) {
            if value.is_protected()
                && !out
                    .field_types
                    .get(name)
                    .is_some_and(|kind| kind.concealed())
            {
                let kind = chain_engine::policy::default_field_type(Category::Password, name);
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
